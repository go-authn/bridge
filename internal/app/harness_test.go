// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-authn/saml/samltest"
)

// The world these tests run in: a federation that signs its metadata, an IdP
// that signs its responses and encrypts their assertions, and this provider
// between them.
//
// Two producers make the SAML side (go-authn/bridge#81):
//
//   - go-authn/saml/samltest, pure Go, by default. Every lane runs these
//     tests, macOS and Windows included, where xmlsec1 is not installed.
//     samltest is itself judged by xmlsec1 in its own module.
//   - xmlsec1, which nobody here wrote, for the tests whose point is that an
//     independent implementation's XML is read correctly
//     (newFixtureJudged), and for the hand-built attack documents
//     (attack_test.go). Every assertionOpts is written by both producers
//     (samltest v0.7.0 added status, NameID elements and AuthnInstant,
//     go-authn/saml#28).
//
// BRIDGE_REQUIRE_JUDGE=1 makes a missing xmlsec1 a failure rather than a
// skip, in the CI lanes that install it.

const (
	idpEntity = "https://idp.univ-ex.example/idp/shibboleth"
	// RFC 2606 .example, never registrable, and exactly as long as the
	// univ-example.fr it replaces: TestES256AccessTokens measures a token
	// against OpenSSH's 1023-character limit, and a longer placeholder would
	// measure a different case.
	idpScope = "univ-ex.example"
)

type party struct {
	key      *rsa.PrivateKey
	cert     *x509.Certificate
	keyFile  string
	certFile string
}

// partyKeys holds one RSA key and certificate per party name for the whole
// package run. Every fixture used to generate four 2048-bit keys; once the
// fixture tests stopped skipping without xmlsec1, that alone took the 386
// lane past go test's ten minutes, and the emulated lanes with it. Names stay
// distinct within a fixture (federation, idp, other-idp, sp), so no test sees
// one role signing for another; fixtures run separate servers, so sharing a
// role's key between them shares nothing a test observes.
var partyKeys = struct {
	sync.Mutex
	m map[string]*party
}{m: map[string]*party{}}

func partyKey(t *testing.T, name string) *party {
	t.Helper()
	partyKeys.Lock()
	defer partyKeys.Unlock()
	if p := partyKeys.m[name]; p != nil {
		return p
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	p := &party{key: k, cert: c}
	partyKeys.m[name] = p
	return p
}

func newParty(t *testing.T, dir, name string) *party {
	t.Helper()
	kc := partyKey(t, name)
	p := &party{key: kc.key, cert: kc.cert, keyFile: filepath.Join(dir, name+".key"), certFile: filepath.Join(dir, name+".crt")}
	os.WriteFile(p.keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(p.key)}), 0o600)
	os.WriteFile(p.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.cert.Raw}), 0o644)
	return p
}

// samltest is the same key and certificate, for samltest to sign with.
func (p *party) samltest() *samltest.Party { return &samltest.Party{Key: p.key, Cert: p.cert} }

func fingerprint(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}

type xmlsec struct {
	t    *testing.T
	path string
	lax  []string
	dir  string
}

func judge(t *testing.T, dir string) *xmlsec {
	t.Helper()
	p, err := exec.LookPath("xmlsec1")
	if err != nil {
		if os.Getenv("BRIDGE_REQUIRE_JUDGE") != "" {
			t.Fatal("xmlsec1 is required here and is not installed")
		}
		t.Skip("xmlsec1 is not installed")
	}
	x := &xmlsec{t: t, path: p, dir: dir}
	// 1.3 finds no key through a template's empty KeyInfo without this; 1.2,
	// which Ubuntu ships, does not know the flag.
	if out, _ := exec.Command(p, "--help-sign").CombinedOutput(); strings.Contains(string(out), "--lax-key-search") {
		x.lax = []string{"--lax-key-search"}
	}
	return x
}

func (x *xmlsec) run(cmd string, args ...string) string {
	x.t.Helper()
	all := append(append([]string{cmd}, x.lax...), args...)
	out, err := exec.Command(x.path, all...).CombinedOutput()
	if err != nil {
		x.t.Fatalf("xmlsec1 %s: %v\n%s", strings.Join(all, " "), err, out)
	}
	s := strings.TrimSpace(string(out))
	if strings.HasPrefix(s, "<?xml") {
		s = strings.TrimSpace(s[strings.Index(s, "?>")+2:])
	}
	return s
}

// xmlsecKeyNotFound is the one xmlsec1 failure the callers of runAllowFail may
// skip on: the library cannot use the key it was handed (OpenSSL 4).
const xmlsecKeyNotFound = "key is not found"

// runAllowFail is run, except that an exit whose stderr says "key is not found"
// answers keyNotFound (the caller skips); any other failure is fatal and shows
// xmlsec1's stderr.
func (x *xmlsec) runAllowFail(cmd string, args ...string) (body string, keyNotFound bool) {
	x.t.Helper()
	all := append(append([]string{cmd}, x.lax...), args...)
	c := exec.Command(x.path, all...)
	var stdout, stderr strings.Builder
	c.Stdout, c.Stderr = &stdout, &stderr
	err := c.Run()
	body, keyNotFound, ferr := classifyXmlsec(stdout.String(), stderr.String(), err)
	if ferr != nil {
		x.t.Fatalf("xmlsec1 %s: %v", strings.Join(all, " "), ferr)
	}
	return body, keyNotFound
}

// classifyXmlsec decides what an xmlsec1 run means: its output without the XML
// declaration, a skippable "key is not found", or a fatal error that keeps
// stderr.
func classifyXmlsec(stdout, stderr string, err error) (body string, keyNotFound bool, fatal error) {
	if err != nil {
		if strings.Contains(stderr, xmlsecKeyNotFound) {
			return "", true, nil
		}
		return "", false, fmt.Errorf("%w\n%s", err, stderr)
	}
	s := strings.TrimSpace(stdout)
	if strings.HasPrefix(s, "<?xml") {
		s = strings.TrimSpace(s[strings.Index(s, "?>")+2:])
	}
	if s == "" {
		// Exit 0 and no document on stdout is no answer, and never a pass.
		return "", false, fmt.Errorf("xmlsec1 exited 0 with no output\n%s", stderr)
	}
	return s, false, nil
}

// requireRSAKey fails for a certificate that does not hold an RSA key. xmlsec1
// answers "key is not found" for a key it cannot wrap a session key with, so a
// wrong-type key would read as the OpenSSL 4 case and skip the lane; the
// fixture's service provider key must be RSA, and this is what says so.
func requireRSAKey(c *x509.Certificate) error {
	if _, ok := c.PublicKey.(*rsa.PublicKey); !ok {
		return fmt.Errorf("the service provider certificate holds a %T key, not an RSA one: xmlsec1 would report \"key is not found\" and the judge would skip", c.PublicKey)
	}
	return nil
}

func (x *xmlsec) file(name, content string) string {
	p := filepath.Join(x.dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		x.t.Fatal(err)
	}
	return p
}

const sigTemplate = `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#%s"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature>`

// fixture is a whole deployment: files on disk, the federation, the IdP.
type fixture struct {
	t        *testing.T
	dir      string
	x        *xmlsec // nil until judged() is first asked
	judgeAll bool    // newFixtureJudged: xmlsec1 makes every SAML document
	fedKey   *party  // signs the federation's metadata
	idp      *party  // the university's IdP
	other    *party  // the other university's IdP, also in the federation
	sp       *party  // this provider's SAML key
	metadata *httptest.Server
	srv      *httptest.Server
	log      *testLog // what the server logged
	s        *server
	cfgFile  string
	redirect string // the test client's redirect URI
	// setHandler puts another provider behind the same URL: a restart.
	setHandler func(http.Handler)
}

// newFixture writes a configuration and starts the provider. extra is HCL
// appended to the configuration; idps is how many other IdPs the federation
// lists besides the university's, so that a login has to choose.
func newFixture(t *testing.T, extra string) *fixture {
	dir, err := os.MkdirTemp("", "bridge")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := &fixture{t: t, dir: dir, judgeAll: fixtureJudged}
	if f.judgeAll {
		f.judged() // skips now, before anything is started, when xmlsec1 is missing
	}
	f.fedKey = newParty(t, dir, "federation")
	f.idp = newParty(t, dir, "idp")
	f.other = newParty(t, dir, "other-idp")
	f.sp = newParty(t, dir, "sp")

	var md string
	if f.judgeAll {
		md = f.x.run("--sign", "--privkey-pem", f.fedKey.keyFile+","+f.fedKey.certFile,
			"--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:metadata:EntitiesDescriptor", "--output", "/dev/stdout",
			f.x.file("md.xml", f.federationMetadata()))
	} else {
		fed := &samltest.Federation{Signer: f.fedKey.samltest(), IdPs: []*samltest.IdP{
			{EntityID: idpEntity, Scope: idpScope, SSO: "https://" + idpScope + "/SSO", Name: idpScope, Signer: f.idp.samltest()},
			{EntityID: otherIdP, Scope: "other-univ.example", SSO: "https://other-univ.example/SSO", Name: "other-univ.example", Signer: f.other.samltest()},
		}}
		b, err := fed.Metadata(24 * time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		md = string(b)
	}
	f.metadata = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, md)
	}))
	t.Cleanup(f.metadata.Close)

	// The provider's own URL is only known once it listens, so it listens
	// first and is handed its handler after.
	var handler atomic.Value // http.Handler; a test may swap it for a restarted provider
	f.setHandler = func(h http.Handler) { handler.Store(&h) }
	serve := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*handler.Load().(*http.Handler)).ServeHTTP(w, r) })
	if fixtureOverTLS {
		// An https issuer, for what refuses any other (an SSF receiver):
		// this process's clients trust it until the test ends.
		f.srv = httptest.NewTLSServer(serve)
		pool := x509.NewCertPool()
		pool.AddCert(f.srv.Certificate())
		old := http.DefaultTransport
		http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
		t.Cleanup(func() { http.DefaultTransport = old })
	} else {
		f.srv = httptest.NewServer(serve)
	}
	t.Cleanup(f.srv.Close)
	f.redirect = "http://127.0.0.1:9/callback"
	// A browser takes only a name as a WebAuthn RP ID, never an IP address, so
	// the real-browser lane serves the provider as localhost.
	issuer := f.srv.URL
	if fixtureAsLocalhost {
		issuer = "http://localhost:" + issuer[strings.LastIndex(issuer, ":")+1:]
	}

	if err := generateKey(filepath.Join(dir, "oidc.key"), 2048); err != nil {
		t.Fatal(err)
	}
	if err := generateSalt(filepath.Join(dir, "salt")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "web.secret"), []byte("a-secret-long-enough-to-pass"), 0o600)
	cfg := fmt.Sprintf(`
issuer            = %q
signing_key_file  = %q
subject_salt_file = %q

saml {
  key_file             = %q
  cert_file            = %q
  metadata_url         = %q
  metadata_cert_file   = %q
  metadata_fingerprint = %q
  names = { fr = "Passerelle", en = "Bridge" }
  technical_contact = "noc@example.org"
}

claims {
  username = "eppn"
  groups   = ["entitlement"]
}

client "web" {
  secret_file   = %q
  redirect_uris = [%q]
  audience      = ["fileshare"]
}

client "cli" {
  redirect_uris = ["http://127.0.0.1/callback"]
  subject       = "pairwise"
}
%s`, issuer, filepath.Join(dir, "oidc.key"), filepath.Join(dir, "salt"),
		f.sp.keyFile, f.sp.certFile, f.metadata.URL, f.fedKey.certFile, fingerprint(f.fedKey.cert),
		filepath.Join(dir, "web.secret"), f.redirect, extra)
	f.cfgFile = filepath.Join(dir, "bridge.hcl")
	os.WriteFile(f.cfgFile, []byte(cfg), 0o644)

	c, err := loadConfig([]string{f.cfgFile})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.close() })
	f.log = &testLog{t: t}
	f.s, err = newServer(c, f.log)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.fed.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.setHandler(f.s.handler())
	return f
}

// testLog forwards the server's log to the test, and keeps it, so that a test
// can assert the reason a request was refused for.
type testLog struct {
	t     *testing.T
	mu    sync.Mutex
	lines []string
}

func (l *testLog) Write(p []byte) (int, error) {
	line := strings.TrimSpace(string(p))
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
	l.t.Log(line)
	return len(p), nil
}

// last is the most recent line logged, "" if none.
func (l *testLog) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) == 0 {
		return ""
	}
	return l.lines[len(l.lines)-1]
}

func (f *fixture) federationMetadata() string {
	idp := func(id, scope string, key *party) string {
		return `<md:EntityDescriptor entityID="` + id + `"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
			`<md:Extensions><shibmd:Scope regexp="false">` + scope + `</shibmd:Scope><mdui:UIInfo><mdui:DisplayName xml:lang="fr">` + scope + `</mdui:DisplayName></mdui:UIInfo></md:Extensions>` +
			`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(key.cert.Raw) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
			`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://` + scope + `/SSO"/></md:IDPSSODescriptor></md:EntityDescriptor>`
	}
	return `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:shibmd="urn:mace:shibboleth:metadata:1.0" xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_fed" validUntil="` +
		time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339) + `">` + fmt.Sprintf(sigTemplate, "_fed") +
		idp(idpEntity, idpScope, f.idp) + idp(otherIdP, "other-univ.example", f.other) +
		`</md:EntitiesDescriptor>`
}

// browser is a person's browser: cookies, and redirects looked at one by
// one rather than followed.
type browser struct {
	t *testing.T
	c *http.Client
}

func newBrowser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
}

func (b *browser) get(u string) *http.Response {
	b.t.Helper()
	r, err := b.c.Get(u)
	if err != nil {
		b.t.Fatal(err)
	}
	return r
}

func (b *browser) post(u string, v url.Values) *http.Response {
	b.t.Helper()
	r, err := b.c.PostForm(u, v)
	if err != nil {
		b.t.Fatal(err)
	}
	return r
}

func location(t *testing.T, r *http.Response) *url.URL {
	t.Helper()
	if r.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(r.Body)
		t.Fatalf("status %d, want a redirect: %s", r.StatusCode, body)
	}
	u, err := url.Parse(r.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// authnRequest reads the AuthnRequest out of a redirect to the IdP.
func authnRequest(t *testing.T, u *url.URL) (id, relayState string) {
	t.Helper()
	z, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(z)))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	i := strings.Index(s, ` ID="`) + 5
	return s[i : i+strings.Index(s[i:], `"`)], u.Query().Get("RelayState")
}

// assertionOpts is what the IdP says.
type assertionOpts struct {
	eppn        string
	subjectID   string
	schac       string // schacHomeOrganization
	entitlement []string
	status      []string // the StatusCode then nested codes; Success when empty
	acr         string
	// issuer and signer, when set, are another IdP of the federation
	// answering in place of the university's.
	issuer string
	signer *party
	// authnAt, when set, is the AuthnInstant: when the IdP says the person
	// authenticated (now by default).
	authnAt time.Time
	// eptid and eptidNameID, when set, are released as eduPersonTargetedID:
	// a string value, or a value that is a saml:NameID element.
	eptid       string
	eptidNameID *samltest.NameID
	// nameID, when set, replaces the transient NameID of the Subject.
	nameID *samltest.NameID
	// audience and recipient, when set, replace this SP's entity ID and
	// ACS in an assertion built by assertionXML (attack_test.go).
	audience, recipient string
	// cbc has respondJudged encrypt the assertion with AES-128-CBC rather
	// than AES-128-GCM. samltest writes GCM only.
	cbc bool
}

// judged is xmlsec1, found on first use; a test that reaches it on a machine
// without xmlsec1 skips there (or fails, under BRIDGE_REQUIRE_JUDGE).
func (f *fixture) judged() *xmlsec {
	f.t.Helper()
	if f.x == nil {
		f.x = judge(f.t, f.dir)
	}
	return f.x
}

// eptidOID is eduPersonTargetedID.
const eptidOID = "urn:oid:1.3.6.1.4.1.5923.1.1.1.10"

// respond has the IdP answer a request: the assertion encrypted to the
// provider's key with AES-128-GCM, the Response signed -- a Shibboleth IdP
// v5's defaults. samltest makes it, or xmlsec1 (see the top of this file).
func (f *fixture) respond(requestID string, o assertionOpts) string {
	f.t.Helper()
	if f.judgeAll {
		return f.respondJudged(requestID, o)
	}
	issuer, signer := idpEntity, f.idp
	if o.issuer != "" {
		issuer, signer = o.issuer, o.signer
	}
	var attrs []samltest.Attribute
	add := func(name string, vals ...string) {
		if len(vals) == 0 || vals[0] == "" {
			return
		}
		attrs = append(attrs, samltest.Attribute{Name: name, Values: vals})
	}
	add(samltest.EPPN, o.eppn)
	add(samltest.SubjectID, o.subjectID)
	add("urn:oid:1.3.6.1.4.1.25178.1.2.9", o.schac)
	add(samltest.Entitlement, o.entitlement...)
	add(eptidOID, o.eptid)
	if o.eptidNameID != nil {
		attrs = append(attrs, samltest.Attribute{Name: eptidOID, NameIDs: []samltest.NameID{*o.eptidNameID}})
	}
	add(samltest.DisplayName, "Alice Martin")
	add(samltest.Mail, "alice@"+idpScope)
	idp := &samltest.IdP{EntityID: issuer, Signer: signer.samltest()}
	r, err := idp.Response(samltest.Assertion{InResponseTo: requestID, SP: f.s.cfg.SAML.EntityID,
		ACS: f.s.cfg.Issuer + "/saml/acs", Attributes: attrs, AuthnContext: o.acr, EncryptTo: f.sp.cert,
		Subject: o.nameID, AuthnInstant: o.authnAt, Status: o.status})
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// respondJudged is respond made by xmlsec1.
func (f *fixture) respondJudged(requestID string, o assertionOpts) string {
	f.t.Helper()
	f.judged()
	issuer, signer := idpEntity, f.idp
	if o.issuer != "" {
		issuer, signer = o.issuer, o.signer
	}
	acs := f.s.cfg.Issuer + "/saml/acs"
	now := time.Now().UTC()
	ts, later := now.Add(-time.Second).Format(time.RFC3339), now.Add(5*time.Minute).Format(time.RFC3339)
	authnAt := ts
	if !o.authnAt.IsZero() {
		authnAt = o.authnAt.UTC().Format(time.RFC3339)
	}
	if o.acr == "" {
		o.acr = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	}
	attr := func(name string, vals ...string) string {
		if len(vals) == 0 || vals[0] == "" {
			return ""
		}
		s := `<saml:Attribute Name="` + name + `" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri">`
		for _, v := range vals {
			s += `<saml:AttributeValue>` + v + `</saml:AttributeValue>`
		}
		return s + `</saml:Attribute>`
	}
	nameID := nameIDXML(samltest.NameID{Value: "t1"})
	if o.nameID != nil {
		nameID = nameIDXML(*o.nameID)
	}
	eptid := attr(eptidOID, o.eptid)
	if o.eptidNameID != nil {
		eptid += `<saml:Attribute Name="` + eptidOID + `" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:uri"><saml:AttributeValue>` +
			nameIDXML(*o.eptidNameID) + `</saml:AttributeValue></saml:Attribute>`
	}
	status := `<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>`
	if len(o.status) > 0 {
		status = ""
		for _, c := range o.status {
			status += `<samlp:StatusCode Value="` + html.EscapeString(c) + `">`
		}
		for range o.status {
			status += `</samlp:StatusCode>`
		}
	}
	body := ""
	if len(o.status) == 0 || o.status[0] == "urn:oasis:names:tc:SAML:2.0:status:Success" {
		assertion := `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a` + token()[:20] + `" Version="2.0" IssueInstant="` + ts + `">` +
			`<saml:Issuer>` + issuer + `</saml:Issuer>` +
			`<saml:Subject>` + nameID +
			`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="` + acs + `" InResponseTo="` + requestID + `" NotOnOrAfter="` + later + `"/></saml:SubjectConfirmation></saml:Subject>` +
			`<saml:Conditions NotBefore="` + ts + `" NotOnOrAfter="` + later + `"><saml:AudienceRestriction><saml:Audience>` + f.s.cfg.SAML.EntityID + `</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
			`<saml:AuthnStatement AuthnInstant="` + authnAt + `" SessionIndex="_s1"><saml:AuthnContext><saml:AuthnContextClassRef>` + o.acr + `</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
			`<saml:AttributeStatement>` +
			attr("urn:oid:1.3.6.1.4.1.5923.1.1.1.6", o.eppn) +
			attr("urn:oasis:names:tc:SAML:attribute:subject-id", o.subjectID) +
			attr("urn:oid:1.3.6.1.4.1.25178.1.2.9", o.schac) +
			attr("urn:oid:1.3.6.1.4.1.5923.1.1.1.7", o.entitlement...) +
			eptid +
			attr("urn:oid:2.16.840.1.113730.3.1.241", "Alice Martin") +
			attr("urn:oid:0.9.2342.19200300.100.1.3", "alice@"+idpScope) +
			`</saml:AttributeStatement></saml:Assertion>`
		cipher := "http://www.w3.org/2009/xmlenc11#aes128-gcm"
		if o.cbc {
			cipher = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
		}
		tmpl := f.x.file("enc.xml", `<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="`+cipher+`"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>`)
		data := f.x.file("data.xml", `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">`+assertion+`</saml:EncryptedAssertion>`)
		// xmlsec1 1.3.13 linked to OpenSSL 4.1.1 (Homebrew, macOS) cannot
		// wrap the session key: xmlSecKeysMngrGetKey "key is not found" for
		// rsa-oaep-mgf1p and rsa-1_5 alike, with --pubkey-pem too; and with
		// --enabled-key-data rsa it exits 0 leaving the EncryptedKey's
		// CipherValue EMPTY. That is the tool, not the bridge: skip, loudly,
		// rather than judge an assertion nobody can open. The CI lanes
		// (Linux, OpenSSL 3) never skip. --verbose is what makes xmlsec1 print
		// "key is not found" on stderr; without it only "failed to encrypt".
		if err := requireRSAKey(f.sp.cert); err != nil {
			f.t.Fatal(err)
		}
		var keyNotFound bool
		body, keyNotFound = f.x.runAllowFail("--encrypt", "--verbose", "--pubkey-cert-pem", f.sp.certFile, "--session-key", "aes-128",
			"--xml-data", data, "--node-name", "urn:oasis:names:tc:SAML:2.0:assertion:Assertion", "--output", "/dev/stdout", tmpl)
		if keyNotFound {
			if os.Getenv("BRIDGE_REQUIRE_JUDGE") != "" {
				f.t.Fatal("xmlsec1 is required here and cannot encrypt a session key")
			}
			f.t.Skip("xmlsec1 cannot encrypt a session key against this OpenSSL (xmlsec1 1.3.13 + OpenSSL 4.1.1: key is not found)")
		}
	}
	resp := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r` + token()[:20] + `" Version="2.0" IssueInstant="` + ts + `" Destination="` + acs + `" InResponseTo="` + requestID + `">` +
		`<saml:Issuer>` + issuer + `</saml:Issuer>` + fmt.Sprintf(sigTemplate, "_rID") + `<samlp:Status>` + status + `</samlp:Status>` + body + `</samlp:Response>`
	id := resp[strings.Index(resp, ` ID="`)+5:]
	id = id[:strings.Index(id, `"`)]
	resp = strings.Replace(resp, "#_rID", "#"+id, 1)
	signed := f.x.run("--sign", "--privkey-pem", signer.keyFile+","+signer.certFile,
		"--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:protocol:Response", "--output", "/dev/stdout", f.x.file("resp.xml", resp))
	return base64.StdEncoding.EncodeToString([]byte(signed))
}

// nameIDXML is n as xmlsec1's input: the same element samltest writes.
func nameIDXML(n samltest.NameID) string {
	if n.Format == "" {
		n.Format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	}
	s := `<saml:NameID Format="` + html.EscapeString(n.Format) + `"`
	if n.NameQualifier != "" {
		s += ` NameQualifier="` + html.EscapeString(n.NameQualifier) + `"`
	}
	if n.SPNameQualifier != "" {
		s += ` SPNameQualifier="` + html.EscapeString(n.SPNameQualifier) + `"`
	}
	return s + `>` + html.EscapeString(n.Value) + `</saml:NameID>`
}

// fixtureOverTLS makes newFixture serve the provider over https.
var fixtureOverTLS bool

// fixtureAsLocalhost makes newFixture name the provider http://localhost:PORT.
var fixtureAsLocalhost bool

// fixtureJudged makes newFixture have xmlsec1 make every SAML document.
var fixtureJudged bool

// newFixtureJudged is newFixture with xmlsec1 as the federation and the IdP,
// for a test whose point is that what an independent implementation wrote is
// read correctly.
func newFixtureJudged(t *testing.T, extra string) *fixture {
	t.Helper()
	fixtureJudged = true
	defer func() { fixtureJudged = false }()
	return newFixture(t, extra)
}

// newFixtureTLS is newFixture with an https issuer.
func newFixtureTLS(t *testing.T, extra string) *fixture {
	t.Helper()
	fixtureOverTLS = true
	defer func() { fixtureOverTLS = false }()
	return newFixture(t, extra)
}
