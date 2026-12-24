// SPDX-License-Identifier: BSD-3-Clause

// Command testidp is the SAML IdP the conformance run logs in through:
// crewjam/saml's IdentityProvider with one person always logged in, and
// its metadata published the way a federation does -- scoped, wrapped in
// an EntitiesDescriptor and signed by a federation key the bridge pins.
// Its assertions are signed, then encrypted with AES-128-GCM, as an IdP
// honouring the bridge's SP metadata encrypts them (gcmAssertions).
//
// It is test infrastructure for the OpenID Foundation conformance suite
// (see ../README.md), and nothing else: it authenticates nobody.
package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/beevik/etree"
	cj "github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
)

func main() {
	listen := flag.String("listen", ":8080", "address to listen on")
	base := flag.String("base", "http://idp:8080", "this IdP's base URL, as browsers reach it")
	idpKey := flag.String("idp-key", "", "the IdP's signing key (PEM)")
	idpCert := flag.String("idp-cert", "", "the IdP's certificate (PEM)")
	fedKey := flag.String("fed-key", "", "the federation's metadata signing key (PEM)")
	fedCert := flag.String("fed-cert", "", "the federation's certificate (PEM)")
	spMetadata := flag.String("sp-metadata", "https://bridge:8443/saml/metadata", "where the bridge publishes its SP metadata")
	scope := flag.String("scope", "univ-example.example", "the shibmd scope the federation grants")
	tlsCert := flag.String("tls-cert", "", "TLS certificate to serve with (PEM): the bridge reads metadata over https only")
	tlsKey := flag.String("tls-key", "", "its key (PEM)")
	flag.Parse()

	key, cert := loadPair(*idpKey, *idpCert)
	fk, fc := loadPair(*fedKey, *fedCert)
	b, err := url.Parse(*base)
	if err != nil {
		log.Fatal(err)
	}
	sps := &spFetcher{url: *spMetadata}
	idp := &cj.IdentityProvider{
		Key:                     key,
		Certificate:             cert,
		MetadataURL:             *b.JoinPath("metadata"),
		SSOURL:                  *b.JoinPath("sso"),
		SignatureMethod:         dsig.RSASHA256SignatureMethod,
		AssertionMaker:          gcmAssertions{base: cj.DefaultAssertionMaker{}, key: key, cert: cert},
		ServiceProviderProvider: sps,
		SessionProvider: &sessions{key: key, cert: cert, entity: b.JoinPath("metadata").String(), person: cj.Session{
			ID:                     "conformance",
			NameID:                 "alice",
			UserName:               "alice",
			UserEmail:              "alice@" + *scope,
			EduPersonPrincipalName: "alice@" + *scope,
			UserGivenName:          "Alice",
			UserSurname:            "Martin",
			UserCommonName:         "Alice Martin",
			SubjectID:              "a1b2c3@" + *scope,
		}},
	}
	md, err := xml.Marshal(idp.Metadata())
	if err != nil {
		log.Fatal(err)
	}
	federation, err := federate(md, *scope, fk, fc)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/sso", idp.ServeSSO)
	mux.HandleFunc("/metadata", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		w.Write(md)
	})
	mux.HandleFunc("/federation.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		w.Write(federation)
	})
	log.Printf("testidp: %s, entity %s", *listen, idp.MetadataURL.String())
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if *tlsCert != "" {
		log.Fatal(srv.ListenAndServeTLS(*tlsCert, *tlsKey))
	}
	log.Fatal(srv.ListenAndServe())
}

func loadPair(keyFile, certFile string) (*rsa.PrivateKey, *x509.Certificate) {
	kb, err := os.ReadFile(keyFile)
	if err != nil {
		log.Fatal(err)
	}
	cb, err := os.ReadFile(certFile)
	if err != nil {
		log.Fatal(err)
	}
	kp, _ := pem.Decode(kb)
	cp, _ := pem.Decode(cb)
	if kp == nil || cp == nil {
		log.Fatalf("%s or %s is not PEM", keyFile, certFile)
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(kp.Bytes); err == nil {
		key, _ = k.(*rsa.PrivateKey)
	} else if k, err := x509.ParsePKCS1PrivateKey(kp.Bytes); err == nil {
		key = k
	}
	if key == nil {
		log.Fatalf("%s is not an RSA key", keyFile)
	}
	cert, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	return key, cert
}

// spFetcher reads the bridge's SP metadata when a request first names it:
// the bridge starts after this IdP, since it reads this IdP's metadata.
type spFetcher struct {
	url string
	mu  sync.Mutex
	ed  *cj.EntityDescriptor
}

func (f *spFetcher) GetServiceProvider(_ *http.Request, id string) (*cj.EntityDescriptor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ed == nil {
		// The bridge's certificate here is a throwaway self-signed one.
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		res, err := c.Get(f.url)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err != nil {
			return nil, err
		}
		var ed cj.EntityDescriptor
		if err := xml.Unmarshal(b, &ed); err != nil {
			return nil, err
		}
		f.ed = &ed
	}
	if f.ed.EntityID != id {
		return nil, os.ErrNotExist
	}
	return f.ed, nil
}

// federate scopes the IdP's metadata, wraps it and signs it as a
// federation registry does.
func federate(entity []byte, scope string, key *rsa.PrivateKey, cert *x509.Certificate) ([]byte, error) {
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(entity); err != nil {
		return nil, err
	}
	ed := doc.Root()
	role := ed.FindElement("./IDPSSODescriptor")
	if role == nil {
		return nil, fmt.Errorf("no IDPSSODescriptor")
	}
	ext := etree.NewElement("Extensions")
	sc := ext.CreateElement("shibmd:Scope")
	sc.CreateAttr("xmlns:shibmd", "urn:mace:shibboleth:metadata:1.0")
	sc.CreateAttr("regexp", "false")
	sc.SetText(scope)
	role.InsertChildAt(0, ext)

	root := etree.NewElement("EntitiesDescriptor")
	root.CreateAttr("xmlns", "urn:oasis:names:tc:SAML:2.0:metadata")
	root.CreateAttr("ID", "_federation")
	root.CreateAttr("validUntil", time.Now().Add(7*24*time.Hour).UTC().Format(time.RFC3339))
	root.AddChild(ed)

	ctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}))
	ctx.Hash = crypto.SHA256
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signed, err := ctx.SignEnveloped(root)
	if err != nil {
		return nil, err
	}
	// The schema puts the Signature first; the enveloped transform removes
	// it wherever it is.
	last := len(signed.Child) - 1
	signed.Child = append([]etree.Token{signed.Child[last]}, signed.Child[:last]...)
	out := etree.NewDocument()
	out.SetRoot(signed)
	return out.WriteToBytes()
}

// sessions is the one person, logged in the way an IdP logs people in: a
// login page when the browser has no session or the request says
// ForceAuthn, a session cookie that keeps the time of that login (what
// AuthnInstant reports, so prompt=none sees the same auth_time), and
// NoPassive to an IsPassive request from a browser with no session.
type sessions struct {
	key    *rsa.PrivateKey
	cert   *x509.Certificate
	entity string
	person cj.Session
}

const sessionCookie = "testidp_auth"

func (s *sessions) GetSession(w http.ResponseWriter, r *http.Request, req *cj.IdpAuthnRequest) *cj.Session {
	now := time.Now()
	if r.Method == http.MethodPost && r.PostFormValue("testidp_login") == "yes" {
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: strconv.FormatInt(now.Unix(), 10),
			Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
		return s.at(now)
	}
	var at time.Time
	if c, err := r.Cookie(sessionCookie); err == nil {
		if n, err := strconv.ParseInt(c.Value, 10, 64); err == nil {
			at = time.Unix(n, 0)
		}
	}
	passive := req.Request.IsPassive != nil && *req.Request.IsPassive
	force := req.Request.ForceAuthn != nil && *req.Request.ForceAuthn
	switch {
	case at.IsZero() && passive:
		s.noPassive(w, req)
		return nil
	case at.IsZero() || force:
		loginPage.Execute(w, map[string]string{
			"Request": base64.StdEncoding.EncodeToString(req.RequestBuffer),
			"Relay":   req.RelayState,
		})
		return nil
	}
	return s.at(at)
}

func (s *sessions) at(t time.Time) *cj.Session {
	p := s.person
	p.CreateTime = t
	p.ExpireTime = t.Add(8 * time.Hour)
	return &p
}

var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html><head><title>Sign in to the test IdP</title></head><body>
<h1>Sign in to the test IdP</h1>
<form method="post" action="/sso">
<input type="hidden" name="SAMLRequest" value="{{.Request}}">
<input type="hidden" name="RelayState" value="{{.Relay}}">
<input type="hidden" name="testidp_login" value="yes">
<button id="testidp-login" type="submit">Sign in</button>
</form></body></html>`))

// noPassive answers an IsPassive request with no session: a signed
// Response, status Responder/NoPassive, posted back to the ACS.
func (s *sessions) noPassive(w http.ResponseWriter, req *cj.IdpAuthnRequest) {
	doc := etree.NewDocument()
	resp := doc.CreateElement("samlp:Response")
	resp.CreateAttr("xmlns:samlp", "urn:oasis:names:tc:SAML:2.0:protocol")
	resp.CreateAttr("xmlns:saml", "urn:oasis:names:tc:SAML:2.0:assertion")
	resp.CreateAttr("ID", fmt.Sprintf("id-%d", time.Now().UnixNano()))
	resp.CreateAttr("Version", "2.0")
	resp.CreateAttr("IssueInstant", time.Now().UTC().Format(time.RFC3339))
	resp.CreateAttr("Destination", req.ACSEndpoint.Location)
	resp.CreateAttr("InResponseTo", req.Request.ID)
	resp.CreateElement("saml:Issuer").SetText(s.entity)
	st := resp.CreateElement("samlp:Status").CreateElement("samlp:StatusCode")
	st.CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:Responder")
	st.CreateElement("samlp:StatusCode").CreateAttr("Value", "urn:oasis:names:tc:SAML:2.0:status:NoPassive")

	signed, err := signer(s.key, s.cert).SignEnveloped(resp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The schema puts the Signature right after the Issuer.
	last := len(signed.Child) - 1
	sig := signed.Child[last]
	rest := signed.Child[:last]
	signed.Child = append([]etree.Token{rest[0], sig}, rest[1:]...)
	out := etree.NewDocument()
	out.SetRoot(signed)
	b, err := out.WriteToBytes()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	postForm.Execute(w, map[string]string{
		"URL": req.ACSEndpoint.Location, "Response": base64.StdEncoding.EncodeToString(b), "Relay": req.RelayState,
	})
}

// signer signs as crewjam's IdP does with RSASHA256SignatureMethod:
// RSA-SHA256 over exclusive C14N with an empty prefix list.
func signer(key *rsa.PrivateKey, cert *x509.Certificate) *dsig.SigningContext {
	ctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key, Leaf: cert}))
	ctx.Hash = crypto.SHA256
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	return ctx
}

// gcmAssertions makes crewjam's assertion, signs it, and encrypts it to the
// SP the way a current IdP does: AES-128-GCM (XML Encryption 1.1) under an
// RSA-OAEP key. crewjam v0.5.1 encrypts assertions with AES-128-CBC only
// (identity_provider.go:892), which the bridge refuses, and its own GCM
// encrypter cannot stand in: it seals a zeroed buffer under a nil nonce.
type gcmAssertions struct {
	base cj.AssertionMaker
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

// Calls held here so a test can make them fail, or answer otherwise, and
// reach the path behind each; most cannot fail with what testidp gives them.
var (
	signEnveloped = (*dsig.SigningContext).SignEnveloped
	serialize     = (*etree.Document).WriteToBytes
	encrypt       = xmlenc.RSA.Encrypt
	newCipher     = aes.NewCipher
	newGCM        = cipher.NewGCM
	randRead      = rand.Read
)

func (g gcmAssertions) MakeAssertion(req *cj.IdpAuthnRequest, s *cj.Session) error {
	if err := g.base.MakeAssertion(req, s); err != nil {
		return err
	}
	signed, err := signEnveloped(signer(g.key, g.cert), req.Assertion.Element())
	if err != nil {
		return err
	}
	sig, ok := signed.Child[len(signed.Child)-1].(*etree.Element)
	if !ok {
		return errors.New("testidp: the signed assertion does not end with its Signature")
	}
	// Rendered again so the Signature sits where the schema puts it.
	req.Assertion.Signature = sig
	el := req.Assertion.Element()

	cert, err := encryptionCert(req.SPSSODescriptor)
	if err != nil {
		return err
	}
	if cert == nil {
		req.AssertionEl = el
		return nil
	}
	doc := etree.NewDocument()
	doc.SetRoot(el)
	plain, err := serialize(doc)
	if err != nil {
		return err
	}
	enc := xmlenc.OAEP()
	enc.BlockCipher = aes128GCM{}
	enc.DigestMethod = &xmlenc.SHA1
	data, err := encrypt(enc, cert, plain, nil)
	if err != nil {
		return err
	}
	data.CreateAttr("Type", "http://www.w3.org/2001/04/xmlenc#Element")
	ea := etree.NewElement("saml:EncryptedAssertion")
	ea.AddChild(data)
	req.AssertionEl = ea
	return nil
}

// encryptionCert is the SP's encryption certificate as crewjam picks it:
// the first KeyDescriptor for encryption, else the first with no use. It
// is nil when the SP publishes none, and the assertion then goes signed
// only.
func encryptionCert(sp *cj.SPSSODescriptor) (*x509.Certificate, error) {
	if sp == nil {
		return nil, nil
	}
	for _, use := range []string{"encryption", ""} {
		for _, kd := range sp.KeyDescriptors {
			if kd.Use != use || len(kd.KeyInfo.X509Data.X509Certificates) == 0 {
				continue
			}
			der, err := base64.StdEncoding.DecodeString(stripSpace(kd.KeyInfo.X509Data.X509Certificates[0].Data))
			if err != nil {
				return nil, fmt.Errorf("testidp: the SP's %q certificate: %w", use, err)
			}
			return x509.ParseCertificate(der)
		}
	}
	return nil, nil
}

func stripSpace(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			b = append(b, s[i])
		}
	}
	return string(b)
}

const aes128GCMAlgorithm = "http://www.w3.org/2009/xmlenc11#aes128-gcm"

// aes128GCM is the block cipher crewjam's RSA-OAEP encrypter wraps: XML
// Encryption 1.1 section 5.2.4, the CipherValue being a 96-bit IV followed
// by the ciphertext and its 128-bit tag, with no padding.
type aes128GCM struct{}

func (aes128GCM) Algorithm() string { return aes128GCMAlgorithm }
func (aes128GCM) KeySize() int      { return 16 }

func (aes128GCM) Encrypt(key interface{}, plaintext []byte, _ []byte) (*etree.Element, error) {
	k, ok := key.([]byte)
	if !ok || len(k) != 16 {
		return nil, errors.New("testidp: aes128-gcm wants a 16-byte key")
	}
	block, err := newCipher(k)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(block)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aead.NonceSize())
	if _, err := randRead(iv); err != nil {
		return nil, err
	}
	ed := etree.NewElement("xenc:EncryptedData")
	ed.CreateAttr("xmlns:xenc", "http://www.w3.org/2001/04/xmlenc#")
	ed.CreateElement("xenc:EncryptionMethod").CreateAttr("Algorithm", aes128GCMAlgorithm)
	ed.CreateElement("xenc:CipherData").CreateElement("xenc:CipherValue").SetText(
		base64.StdEncoding.EncodeToString(aead.Seal(iv, iv, plaintext, nil)))
	return ed, nil
}

func (aes128GCM) Decrypt(interface{}, *etree.Element) ([]byte, error) {
	return nil, errors.New("testidp: aes128-gcm here encrypts only")
}

var postForm = template.Must(template.New("post").Parse(`<!doctype html>
<html><body onload="document.forms[0].submit()">
<form method="post" action="{{.URL}}">
<input type="hidden" name="SAMLResponse" value="{{.Response}}">
<input type="hidden" name="RelayState" value="{{.Relay}}">
<input id="SAMLSubmitButton" type="submit" value="Continue">
</form></body></html>`))
