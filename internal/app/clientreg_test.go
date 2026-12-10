package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func regConfig(mail bool, admins ...string) *config {
	c := &config{State: &stateBlock{}, Local: &localBlock{adminSet: map[string]bool{}}}
	for _, a := range admins {
		c.Local.adminSet[a] = true
	}
	if mail {
		c.Mail = &mailBlock{}
	}
	return c
}

func TestTheCeilingBlockIsChecked(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  *config
		b    clientRegistrationBlock
		want string
	}{
		{"ok", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{"app.example.org", ".apps.example.org"}}, ""},
		{"one admin, no mail", regConfig(false, "alice"), clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}}, "mail block"},
		{"no admins", regConfig(true), clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}}, "admins"},
		{"no state", &config{Local: &localBlock{adminSet: map[string]bool{"a": true}}, Mail: &mailBlock{}}, clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}}, "state"},
		{"no hosts", regConfig(true, "alice"), clientRegistrationBlock{}, "redirect_hosts"},
		{"a public suffix", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{".github.io"}}, "public suffix"},
		{"a TLD", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{".org"}}, "public suffix"},
		{"localhost", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{"localhost"}}, "localhost"},
		{"an IP", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{"127.0.0.1"}}, "IP"},
		{"twice", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{"a.example.org", "a.example.org"}}, "twice"},
		{"ssh scope", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{"a.example.org"}, Scopes: []string{"openid", "ssh"}}, "cannot be registered"},
		{"no openid", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{"a.example.org"}, Scopes: []string{"email"}}, "openid"},
		{"max_clients", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{"a.example.org"}, MaxClients: -1}, "max_clients"},
		{"review_after", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: []string{"a.example.org"}, ReviewAfter: "soon"}, "review_after"},
	} {
		b := c.b
		lenient(&b)
		err := b.check(twoAdmins(c.cfg))
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want it to say %q", c.name, err, c.want)
		}
	}
}

// lenient gives a block the setting step 6e made required, so that a test of
// something else is not about it: notify_to. It never sets the single-admin
// opt-in: that is for the tests of the shortcut alone.
func lenient(b *clientRegistrationBlock) {
	if b.NotifyTo == nil {
		b.NotifyTo = []string{auditAddr}
	}
}

// twoAdmins gives a configuration that has exactly one administrator a second
// one, so that a test of something else meets the default two-admin rule.
func twoAdmins(c *config) *config {
	if c.Local != nil && len(c.Local.adminSet) == 1 {
		c.Local.adminSet["bob"] = true
	}
	return c
}

func TestTheCeilingDecidesWhatNeedsASecondAdmin(t *testing.T) {
	b := clientRegistrationBlock{RedirectHosts: []string{"app.example.org", ".apps.example.org"}}
	lenient(&b)
	if err := b.check(regConfig(true, "alice", "bob")); err != nil {
		t.Fatal(err)
	}
	ru := func(raw string) redirectURI {
		r, err := checkRedirectURI(raw, "idp.example.org")
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return r
	}
	in := []string{"local", "federated"}
	for _, c := range []struct {
		name     string
		redirect string
		scopes   []string
		accounts []string
		want     bool
	}{
		{"exact", "https://app.example.org/cb", []string{"openid"}, in, true},
		{"suffix", "https://x.apps.example.org/cb", []string{"openid"}, in, true},
		{"the suffix alone", "https://apps.example.org/cb", []string{"openid"}, in, false},
		{"a look-alike", "https://evilapps.example.org/cb", []string{"openid"}, in, false},
		{"another host", "https://other.example.org/cb", []string{"openid"}, in, false},
		{"a wider scope", "https://app.example.org/cb", []string{"openid", "groups"}, in, false},
		{"no accounts", "https://app.example.org/cb", []string{"openid"}, nil, false},
	} {
		if got := b.withinCeiling([]redirectURI{ru(c.redirect)}, c.scopes, c.accounts); got != c.want {
			t.Errorf("%s: within the ceiling = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAClientsScopesAreEnforced(t *testing.T) {
	none := &clientBlock{}
	if r := none.scopeRefused([]string{"openid", "groups", "ssh"}); r != "" {
		t.Errorf("a client with no scopes list is refused %q: that changes today's behaviour", r)
	}
	c := &clientBlock{Scopes: []string{"openid", "email"}}
	if r := c.scopeRefused([]string{"openid", "email"}); r != "" {
		t.Errorf("refused %q", r)
	}
	if r := c.scopeRefused([]string{"openid", "groups"}); r != "groups" {
		t.Errorf("refused %q, want groups", r)
	}
	for _, bad := range [][]string{{}, {"email"}, {"openid", "openid"}, {"openid", "a b"}, {"openid", ""}, {"openid", "a\"b"}} {
		if err := checkScopeList(bad); err == nil {
			t.Errorf("%q passed", bad)
		}
	}
}

func TestAnAuthorizeRequestOutsideTheClientsScopesIsRefused(t *testing.T) {
	f := newFixture(t, "")
	r := newRP(t, f, "web", "a-secret-long-enough-to-pass", f.redirect)
	cl, ok := f.s.cfg.client("web")
	if !ok {
		t.Fatal("no web client")
	}
	withScope := func(scope string) string {
		u, _ := url.Parse(r.authURL())
		q := u.Query()
		q.Set("scope", scope)
		u.RawQuery = q.Encode()
		return u.String()
	}
	// No list: today's behaviour, every scope the bridge offers.
	if resp := newBrowser(t).get(withScope("openid profile")); strings.Contains(resp.Header.Get("Location"), "invalid_scope") {
		t.Errorf("a client with no scopes list was refused: %v", resp.Header.Get("Location"))
	}
	cl.Scopes = []string{"openid", "email"}
	for _, c := range []struct {
		scope  string
		refuse bool
	}{{"openid profile", true}, {"openid email groups", true}, {"openid ssh", true}} {
		loc, _ := authorizeRefused(t, f, withScope(c.scope))
		if loc == nil || loc.Query().Get("error") != "invalid_scope" {
			t.Errorf("scope %q: not refused: %v", c.scope, loc)
			continue
		}
		if strings.Contains(loc.RawQuery, "groups") || strings.Contains(loc.RawQuery, "profile") {
			t.Errorf("the refused scope is echoed: %s", loc.RawQuery)
		}
	}
}

func TestTheDeviceGrantHonoursTheClientsScopes(t *testing.T) {
	f, _ := deviceFixture(t)
	cl, ok := f.s.cfg.client("rclone")
	if !ok {
		t.Fatal("no rclone client")
	}
	ask := func(scope string) (int, string) {
		r, err := http.PostForm(f.s.cfg.Issuer+"/device_authorization", url.Values{"client_id": {"rclone"}, "scope": {scope}})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	if st, body := ask("openid profile"); st == http.StatusBadRequest && strings.Contains(body, "invalid_scope") {
		t.Errorf("no scopes list, yet refused: %s", body)
	}
	cl.Scopes = []string{"openid", "email"}
	if st, body := ask("openid email"); st == http.StatusBadRequest {
		t.Errorf("a listed scope refused: %s", body)
	}
	st, body := ask("openid profile")
	if st != http.StatusBadRequest || !strings.Contains(body, "invalid_scope") || strings.Contains(body, "profile") {
		t.Errorf("%d %s", st, body)
	}
}

func TestAConfiguredClientCannotTakeTheReservedPrefix(t *testing.T) {
	for id, bad := range map[string]bool{
		"bc-abcdefghijklmnopqrstuvwxyz": true, "BC-x": true, "Bc-": true,
		"bc": false, "abc-x": false, "portal": false, "b-c-x": false,
	} {
		if err := checkReservedID(id); (err != nil) != bad {
			t.Errorf("%q: %v, want refused = %v", id, err, bad)
		}
	}
}

var redirectRejects = []string{
	"https:account/x", "https:/account/x", "https:///evil.example/cb", "https://app.example.org",
	"https://app.example.org:443/cb", "https://app.example.org:/cb", "https://app.example.org:0443/cb",
	"https://app.example.org:99999/cb", "https://app.example.org./cb", "https://APP.example.org/cb",
	"https://user@app.example.org/cb", "https://app.example.org/cb#x", "https://app.example.org/cb?",
	"https://app.example.org/a/../cb", "https://app.example.org/a//cb", "https://app.example.org/%2e%2e/cb",
	"https://app.example.org/%2f", "https://app.example.org/%7e", "https://app.example.org/%c3%a9",
	"https://app.example.org/\\cb", "https://app.example.org/c b", "https://app.example.org/*",
	"https://127.1/cb", "https://0x7f.1/cb", "https://2130706433/cb", "https://[::1]/cb", "https://localhost/cb",
	"http://localhost:8080/cb", "http://127.1:8080/cb", "http://[::ffff:127.0.0.1]:8080/cb",
	"http://app.example.org/cb", "http://127.0.0.1:80/cb", "http://0.0.0.0:8080/cb",
	"https://idp.example.org/cb", "ftp://app.example.org/cb", "javascript:alert(1)", "", "//app.example.org/cb",
	"https://xn--n3h.example.org/%zz", "https://app.example.org/\tcb", "https://xn--a.example.org/cb",
	"https://app.example.org/é", "https://app.example.org/a|b", "https://app.example.org/cb?x=%zz",
	"https://app.example.org/cb?x=%4", "https://app.example.org/cb?x=%", "https://app.example.org/%41",
	"https://app.example.org/%2F", "https://app.example.org/%5C", "https://app.example.org/%0A",
	"https://-a.example.org/cb", "https://a-.example.org/cb", "https://app.example.0x1f/cb", "https://app.0x/cb",
	"https://" + strings.Repeat("a.", 127) + "org/cb", "https://app.example.org:+80/cb", "https://app.example.org:1x/cb",
	"https://xn--bcher-kva.example.org./cb",
	// Loopback is configuration-only in phase 1 (design 5.5, L4): refused for
	// a registered client, whatever its spelling.
	"http://127.0.0.1:8080/cb", "http://127.0.0.1/cb", "http://[::1]:9000/cb", "http://[::1]/cb",
}

var redirectAccepts = []string{
	"https://app.example.org/cb", "https://app.example.org:8443/cb?x=1", "https://app.example.org/a/b%C3%A9",
	"https://xn--bcher-kva.example.org/cb",
}

func TestRedirectURIsAreCanonical(t *testing.T) {
	for _, raw := range redirectRejects {
		if r, err := checkRedirectURI(raw, "idp.example.org"); err == nil {
			t.Errorf("%q accepted as %+v", raw, r)
		} else if strings.Contains(err.Error(), raw) && len(raw) > 3 {
			t.Errorf("%q: the error echoes the input: %v", raw, err)
		}
	}
	for _, raw := range redirectAccepts {
		if _, err := checkRedirectURI(raw, "idp.example.org"); err != nil {
			t.Errorf("%q: %v", raw, err)
		}
	}
	long := "https://app.example.org/" + strings.Repeat("a", maxRedirectURILen)
	if _, err := checkRedirectURI(long, ""); err == nil {
		t.Error("a very long URI was accepted")
	}
}

// Each refusal is asserted by what it says, so a deleted check is caught by
// an assertion and not by a panic further down.
func TestEachRedirectRefusalSaysWhy(t *testing.T) {
	for _, c := range []struct{ raw, want string }{
		{"https://app.example.org/%zz", "not a URI"},
		{"http://[::1/cb", "not a URI"},
		{"https://app.example.org/cb?x=%4", "truncated"},
		{"https://app.example.org/cb?x=%", "truncated"},
		{"https://app.example.org/cb?x=%zz", "malformed"},
		{"https://app.example.org:/cb", "port"},
		{"https://app.example.org./cb", "labels"},
		{"https://app..example.org/cb", "labels"},
		{"https://" + strings.Repeat("a", 64) + ".example.org/cb", "labels"},
		{"HTTPS://app.example.org/cb", "canonical"},
		{"Http://127.0.0.1:8080/cb", "canonical"},
		{"https://a/? ", "excluded"},
		{"https://app.example.org/cb?x=a b", "excluded"},
		{"https://app.example.org/cb?x=\x01", "not a URI"},
		{"https://app.example.org/cb?x=é", "excluded"},
		{"https://app.example.org/cb?x={a}", "excluded"},
		{"https://-a.example.org/cb", "hyphen"},
		{"https://a-.example.org/cb", "hyphen"},
	} {
		_, err := checkRedirectURI(c.raw, "idp.example.org")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want it to say %q", c.raw, err, c.want)
		}
	}
	for _, raw := range []string{"https://app.example.org/cb", "https://app.example.org:8443/cb"} {
		if _, err := checkRedirectURI(raw, "idp.example.org"); err != nil {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

func TestARedirectURIListIsBounded(t *testing.T) {
	if _, err := checkRedirectURIs(nil, ""); err == nil {
		t.Error("an empty list passed")
	}
	if _, err := checkRedirectURIs([]string{"https://a.example.org/cb", "https://a.example.org/cb"}, ""); err == nil {
		t.Error("a duplicate passed")
	}
	if rs, err := checkRedirectURIs([]string{"https://a.example.org/cb", "http://localhost/cb"}, ""); err == nil || rs != nil {
		t.Errorf("a list with one bad URI passed: %v %v", rs, err)
	}
	var many []string
	for i := 0; i <= maxRedirectURIs; i++ {
		many = append(many, "https://a.example.org/cb"+strings.Repeat("x", i))
	}
	if _, err := checkRedirectURIs(many, ""); err == nil {
		t.Error("eleven URIs passed")
	}
	rs, err := checkRedirectURIs(many[:2], "")
	if err != nil || len(rs) != 2 || rs[0].Host != "a.example.org" {
		t.Errorf("%v %v", rs, err)
	}
}

// FuzzCanonicalRedirectURI: whatever is accepted is its own re-serialisation,
// has a host a browser reads as this parser does, and is never the issuer.
func FuzzCanonicalRedirectURI(f *testing.F) {
	for _, s := range redirectRejects {
		f.Add(s)
	}
	for _, s := range redirectAccepts {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		r, err := checkRedirectURI(raw, "idp.example.org")
		if err != nil {
			return
		}
		u, perr := url.Parse(raw)
		if perr != nil || u.String() != raw || u.Hostname() != r.Host || u.Host == "" || u.User != nil || u.Fragment != "" {
			t.Fatalf("%q accepted but not canonical: %+v", raw, r)
		}
		if strings.ContainsAny(raw, " \t\r\n\\#*") || r.Host == "idp.example.org" || r.Host == "localhost" {
			t.Fatalf("%q accepted with a forbidden part", raw)
		}
		if u.Scheme != "https" {
			t.Fatalf("%q: scheme %s accepted", raw, u.Scheme)
		}
		if _, err := checkRedirectURI(raw, "idp.example.org"); err != nil {
			t.Fatalf("%q: not deterministic", raw)
		}
	})
}

// ---- the stored row ----

var testSalt = bytes.Repeat([]byte{7}, 32)

func testKm(t *testing.T) []byte {
	t.Helper()
	km, err := clientRowKey(testSalt)
	if err != nil {
		t.Fatal(err)
	}
	return km
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func goodClient(id string) *storedClient {
	return &storedClient{
		V: 1, ID: id, Name: "Lab notebook", Status: clientActive, Source: "portal",
		Auth: "client_secret_basic", SecretAlg: secretAlgV1, SecretHash: hashOf("s"),
		RedirectURIs: []string{"https://app.example.org/cb"}, Scopes: []string{"openid", "email"},
		GrantTypes: []string{"authorization_code", "refresh_token"}, PKCE: "required",
		Accounts: []string{"local"}, Subject: "pairwise", WithinCeiling: true,
		CreatedBy: "alice", CreatedAt: 1, UpdatedBy: "alice", UpdatedAt: 1,
	}
}

const idA = "bc-aaaaaaaaaaaaaaaaaaaaaaaaaa"
const idB = "bc-bbbbbbbbbbbbbbbbbbbbbbbbbb"

func rowsOf(t *testing.T, km []byte, cs ...*storedClient) map[string][]byte {
	t.Helper()
	rows := map[string][]byte{}
	for _, c := range cs {
		raw, err := signClientRow(km, c)
		if err != nil {
			t.Fatal(err)
		}
		rows[c.ID] = raw
	}
	return rows
}

func ceilingForTest(t *testing.T) *clientRegistrationBlock {
	b := &clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}, Scopes: []string{"openid", "email", "profile"}}
	lenient(b)
	if err := b.check(regConfig(true, "alice", "bob")); err != nil {
		t.Fatal(err)
	}
	return b
}

func loadIn(t *testing.T, km []byte, rows map[string][]byte, gen uint64, file *registryState) *clientLoadResult {
	t.Helper()
	meta, err := signRegistryMeta(km, gen, rows)
	if err != nil {
		t.Fatal(err)
	}
	return loadStoredClients(&clientLoad{Rows: rows, Meta: meta, File: file, Key: km, IssuerHost: "idp.example.org", Ceiling: ceilingForTest(t)})
}

func TestAGoodRowLoads(t *testing.T) {
	km := testKm(t)
	res := loadIn(t, km, rowsOf(t, km, goodClient(idA), goodClient(idB)), 1, rbFile(t, km, 0, nil))
	if len(res.Quarantined) != 0 || res.RolledBack || len(res.Clients) != 2 {
		t.Fatalf("%+v", res)
	}
	if c := res.byID(idB); c == nil || c.Effective != clientActive || c.Outside {
		t.Errorf("%+v", c)
	}
	if res.Generation != 1 || !res.UpdateFile {
		t.Errorf("generation %d, update file %v", res.Generation, res.UpdateFile)
	}
}

func TestATamperedRowIsQuarantinedAndTheOthersLoad(t *testing.T) {
	km := testKm(t)
	rows := rowsOf(t, km, goodClient(idA), goodClient(idB))
	// Somebody with the database but not the salt adds a redirect URI.
	var m map[string]any
	if err := json.Unmarshal(rows[idA], &m); err != nil {
		t.Fatal(err)
	}
	m["redirect_uris"] = []any{"https://evil.example/cb"}
	rows[idA], _ = json.Marshal(m)
	meta, _ := signRegistryMeta(km, 1, rows)
	res := loadStoredClients(&clientLoad{Rows: rows, Meta: meta, Key: km, Ceiling: ceilingForTest(t)})
	if len(res.Quarantined) != 1 || !strings.Contains(res.Quarantined[0].Reason, "MAC") {
		t.Fatalf("%+v", res.Quarantined)
	}
	if res.byID(idA) != nil || res.byID(idB) == nil {
		t.Error("the wrong rows loaded")
	}
}

func TestARowIsBoundToItsKeyAndKind(t *testing.T) {
	km := testKm(t)
	raw, _ := signClientRow(km, goodClient(idA))
	// A valid row copied under another key.
	res := loadStoredClients(&clientLoad{Rows: map[string][]byte{idB: raw}, Key: km, Ceiling: ceilingForTest(t)})
	if len(res.Quarantined) != 1 || len(res.Clients) != 0 {
		t.Errorf("%+v", res)
	}
	// Signed with another salt.
	other, _ := clientRowKey(bytes.Repeat([]byte{9}, 32))
	res = loadStoredClients(&clientLoad{Rows: map[string][]byte{idA: raw}, Key: other, Ceiling: ceilingForTest(t)})
	if len(res.Quarantined) != 1 {
		t.Errorf("a row signed with another salt loaded: %+v", res)
	}
	if err := verifyRow(km, registryKind, idA, raw); err == nil {
		t.Error("a client row verified as another kind")
	}
	if _, err := clientRowKey([]byte("short")); err == nil {
		t.Error("a short salt gave a key")
	}
}

func TestAWellSignedButMalformedRowIsQuarantined(t *testing.T) {
	km := testKm(t)
	mut := map[string]func(c *storedClient){
		"version":     func(c *storedClient) { c.V = 2 },
		"status":      func(c *storedClient) { c.Status = "weird" },
		"name":        func(c *storedClient) { c.Name = "" },
		"auth":        func(c *storedClient) { c.Auth = "tls_client_auth" },
		"no hash":     func(c *storedClient) { c.SecretHash = "" },
		"a key too":   func(c *storedClient) { c.JWKS = json.RawMessage(`{"keys":[]}`) },
		"redirect":    func(c *storedClient) { c.RedirectURIs = []string{"javascript:alert(1)"} },
		"no redirect": func(c *storedClient) { c.RedirectURIs = nil },
		"http secret": func(c *storedClient) { c.RedirectURIs = []string{"http://127.0.0.1:1/cb"} },
		"ssh scope":   func(c *storedClient) { c.Scopes = []string{"openid", "ssh"} },
		"no openid":   func(c *storedClient) { c.Scopes = []string{"email"} },
		"grants":      func(c *storedClient) { c.GrantTypes = []string{"authorization_code", "client_credentials"} },
		"pkce":        func(c *storedClient) { c.PKCE = "optional" },
		"subject":     func(c *storedClient) { c.Subject = "public" },
		"accounts":    func(c *storedClient) { c.Accounts = []string{"admin"} },
		"refresh":     func(c *storedClient) { c.RefreshLifetime = "9999h" },
		"negative":    func(c *storedClient) { c.UpdatedAt = -1 },
		"tombstone":   func(c *storedClient) { c.Status = clientDeleted },
	}
	for name, f := range mut {
		c := goodClient(idA)
		f(c)
		rows := rowsOf(t, km, c)
		res := loadStoredClients(&clientLoad{Rows: rows, Key: km, Ceiling: ceilingForTest(t)})
		if len(res.Quarantined) != 1 || len(res.Clients) != 0 {
			t.Errorf("%s: loaded: %+v", name, res.Clients)
		}
	}
	// An id that is not generated, and an unknown field.
	res := loadStoredClients(&clientLoad{Rows: rowsOf(t, km, goodClient("bc-short")), Key: km, Ceiling: ceilingForTest(t)})
	if len(res.Quarantined) != 1 {
		t.Error("a short id loaded")
	}
	// A row with a field this version does not know, correctly signed: build
	// its bytes by hand, with the MAC last.
	good := goodClient(idA)
	good.V = 1
	body, _ := json.Marshal(good)
	body = append(body[:len(body)-len(`,"mac":""}`)], `,"extra":1`...)
	signed := append(append([]byte{}, body...), macMemberPrefix+base64.RawURLEncoding.EncodeToString(rowMAC(km, clientRowKind, idA, body))+`"}`...)
	res = loadStoredClients(&clientLoad{Rows: map[string][]byte{idA: signed}, Key: km, Ceiling: ceilingForTest(t)})
	if len(res.Quarantined) != 1 || !strings.Contains(res.Quarantined[0].Reason, "known fields") {
		t.Errorf("an unknown field: %+v", res)
	}
}

func TestATombstoneHoldsNothingThatAuthenticates(t *testing.T) {
	km := testKm(t)
	dead := &storedClient{V: 1, ID: idA, Name: "Old", Status: clientDeleted, Source: "portal", DeletedBy: "alice", DeletedAt: 5}
	res := loadStoredClients(&clientLoad{Rows: rowsOf(t, km, dead), Key: km, Ceiling: ceilingForTest(t)})
	if len(res.Clients) != 1 || res.Clients[0].Effective != clientDeleted {
		t.Fatalf("%+v", res)
	}
	dead.SecretHash = hashOf("x")
	res = loadStoredClients(&clientLoad{Rows: rowsOf(t, km, dead), Key: km, Ceiling: ceilingForTest(t)})
	if len(res.Quarantined) != 1 {
		t.Error("a tombstone with a secret loaded")
	}
}

func TestAClientOutsideTheCeilingIsPending(t *testing.T) {
	km := testKm(t)
	c := goodClient(idA)
	c.RedirectURIs = []string{"https://elsewhere.example.net/cb"}
	res := loadIn(t, km, rowsOf(t, km, c), 1, nil)
	got := res.byID(idA)
	if got == nil || !got.Outside || got.Effective != clientPending {
		t.Fatalf("%+v", got)
	}
}

func TestAKeyClientIsRefusedAnOctOrPrivateKey(t *testing.T) {
	km := testKm(t)
	for name, jwks := range map[string]string{
		"oct":     `{"keys":[{"kty":"oct","kid":"k","k":"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"}]}`,
		"private": `{"keys":[{"kty":"RSA","kid":"k","n":"AQAB","e":"AQAB","d":"AQAB"}]}`,
		"empty":   `{"keys":[]}`,
		"garbage": `x`,
	} {
		c := goodClient(idA)
		c.Auth, c.SecretAlg, c.SecretHash = "private_key_jwt", "", ""
		c.JWKS = json.RawMessage(jwks)
		if jwks == "x" {
			c.JWKS = json.RawMessage(`"x"`)
		}
		res := loadStoredClients(&clientLoad{Rows: rowsOf(t, km, c), Key: km, Ceiling: ceilingForTest(t)})
		if len(res.Clients) != 0 {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestARolledBackRegistryMakesEveryClientPending(t *testing.T) {
	km := testKm(t)
	old := rowsOf(t, km, goodClient(idA))
	both := rowsOf(t, km, goodClient(idA), goodClient(idB))
	bothFile, _ := signRegistryFile(km, 5, both)
	var file registryState
	_ = json.Unmarshal(bothFile, &file)

	// A backup restored: generation 2 against a file that saw 5.
	res := loadIn(t, km, old, 2, &file)
	if !res.RolledBack || !strings.Contains(res.Why, "rolled back from generation 5 to 2") {
		t.Fatalf("%+v", res)
	}
	for _, c := range res.Clients {
		if c.Effective != clientPending {
			t.Errorf("%s is %s after a rollback", c.ID, c.Effective)
		}
	}

	// Same generation, other rows.
	res = loadIn(t, km, old, 5, &file)
	if !res.RolledBack {
		t.Error("another digest at the same generation was not detected")
	}

	// A row replaced without the registry knowing: the digest moves.
	meta, _ := signRegistryMeta(km, 5, both)
	res = loadStoredClients(&clientLoad{Rows: old, Meta: meta, File: &file, Key: km, Ceiling: ceilingForTest(t)})
	if !res.RolledBack || !strings.Contains(res.Why, "not the ones the registry recorded") {
		t.Errorf("%+v", res)
	}

	// Rows with no registry row, and a file that remembers one.
	res = loadStoredClients(&clientLoad{Rows: both, File: &file, Key: km, Ceiling: ceilingForTest(t)})
	if !res.RolledBack {
		t.Error("a missing registry row went unnoticed")
	}

	// The file cannot be trusted.
	res = loadStoredClients(&clientLoad{Rows: both, Meta: meta, FileBad: true, Key: km, Ceiling: ceilingForTest(t)})
	if !res.RolledBack {
		t.Error("an untrusted file went unnoticed")
	}

	// A database AHEAD of the file is a crash between the writes: no alarm.
	res = loadIn(t, km, both, 6, &file)
	if res.RolledBack || !res.UpdateFile {
		t.Errorf("%+v", res)
	}
	// Exactly equal.
	res = loadIn(t, km, both, 5, &file)
	if res.RolledBack || res.UpdateFile {
		t.Errorf("%+v", res)
	}
	// A fresh database: nothing to roll back.
	res = loadStoredClients(&clientLoad{Key: km, Ceiling: ceilingForTest(t)})
	if res.RolledBack {
		t.Errorf("%+v", res)
	}
}

func TestTheRegistryFileIsMACedAndPrivate(t *testing.T) {
	km := testKm(t)
	dir := t.TempDir()
	cfg := &config{SubjectSaltFile: filepath.Join(dir, "salt")}
	path := cfg.registryFilePath()
	if filepath.Dir(path) != dir || filepath.Base(path) != registryFileName {
		t.Fatal(path)
	}
	if st, bad := readRegistryFile(km, path); st != nil || bad {
		t.Error("a missing file is neither a state nor an alarm")
	}
	rows := rowsOf(t, km, goodClient(idA))
	content, err := signRegistryFile(km, 4, rows)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRegistryFile(path, content); err != nil {
		t.Fatal(err)
	}
	// Windows reports 0666 for every file; the permission bits mean nothing there.
	if fi, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Errorf("%v %v", fi, err)
	}
	st, bad := readRegistryFile(km, path)
	if bad || st == nil || st.Generation != 4 || st.Digest != registryDigest(rows) {
		t.Fatalf("%+v %v", st, bad)
	}
	tampered := strings.Replace(string(content), `"generation":4`, `"generation":1`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, bad := readRegistryFile(km, path); st != nil || !bad {
		t.Error("a tampered file was trusted")
	}
}

func TestTheDigestSeesEveryRow(t *testing.T) {
	km := testKm(t)
	a := rowsOf(t, km, goodClient(idA))
	b := rowsOf(t, km, goodClient(idA), goodClient(idB))
	if registryDigest(a) == registryDigest(b) || registryDigest(nil) == registryDigest(a) {
		t.Error("the digest ignores a row")
	}
	if registryDigest(b) != registryDigest(rowsOf(t, km, goodClient(idB), goodClient(idA))) {
		t.Error("the digest depends on the order")
	}
}

func TestTheConfigurationChecksTheNewSettings(t *testing.T) {
	c := newConf(t)
	redirect := "  redirect_uris = [\"https://app.example.org/cb\"]\n"
	for name, tc := range map[string]struct{ edit, want string }{
		"a reserved id":           {"client \"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa\" {\n" + redirect + "}\n", "reserved"},
		"a reserved id, case":     {"client \"BC-x\" {\n" + redirect + "}\n", "reserved"},
		"no openid in scopes":     {"client \"other\" {\n" + redirect + "  scopes = [\"email\"]\n}\n", "scopes"},
		"scopes twice":            {"client \"other\" {\n" + redirect + "  scopes = [\"openid\", \"openid\"]\n}\n", "twice"},
		"a ceiling with no state": {"client_registration {\n  redirect_hosts = [\"app.example.org\"]\n}\n", "client_registration"},
	} {
		_, err := c.load(t, c.hcl(nil)+tc.edit)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want it to say %q", name, err, tc.want)
		}
	}
	// A client with scopes, and no ceiling block: fine.
	ok := "client \"other\" {\n" + redirect + "  scopes = [\"openid\", \"email\"]\n}\n"
	if _, err := c.load(t, c.hcl(nil)+ok); err != nil {
		t.Error(err)
	}
}

func TestTheRowNeverHoldsASecret(t *testing.T) {
	km := testKm(t)
	raw, _ := signClientRow(km, goodClient(idA))
	if bytes.Contains(raw, []byte(`"secret"`)) || bytes.Contains(raw, []byte("client_secret\"")) {
		t.Errorf("%s", raw)
	}
}

func TestARedirectListRefusesItsBadMember(t *testing.T) {
	if _, err := checkRedirectURIs([]string{"https://a.example.org/cb", "http://localhost/cb"}, ""); err == nil {
		t.Error("a list with a bad URI passed")
	}
}

func TestTheCeilingRefusesWhatIsOutOfBounds(t *testing.T) {
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("h%d.example.org", i)
		}
		return out
	}
	for name, b := range map[string]clientRegistrationBlock{
		"bad accounts":   {RedirectHosts: []string{"a.example.org"}, Accounts: []string{"admin"}},
		"257 names":      {RedirectHosts: []string{"a.example.org"}, ReservedNames: many(257)},
		"an empty name":  {RedirectHosts: []string{"a.example.org"}, ReservedNames: []string{""}},
		"a long name":    {RedirectHosts: []string{"a.example.org"}, ReservedNames: []string{strings.Repeat("n", 65)}},
		"257 hosts":      {RedirectHosts: many(257)},
		"a bad suffix":   {RedirectHosts: []string{".A.example.org"}},
		"33 scopes":      {RedirectHosts: []string{"a.example.org"}, Scopes: append([]string{"openid"}, many(32)...)},
		"an empty scope": {RedirectHosts: []string{"a.example.org"}, Scopes: []string{}},
	} {
		b := b
		lenient(&b)
		if err := b.check(regConfig(true, "alice", "bob")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	thirtyThree := []string{"openid"}
	for i := 0; i < 32; i++ {
		thirtyThree = append(thirtyThree, fmt.Sprintf("s%d", i))
	}
	if checkScopeList(thirtyThree) == nil || checkScopeList(thirtyThree[:32]) != nil {
		t.Error("the bound is 32 scopes")
	}
	b := clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}, Accounts: []string{"local"}}
	lenient(&b)
	if err := b.check(regConfig(true, "alice", "bob")); err != nil {
		t.Fatal(err)
	}
	r, _ := checkRedirectURI("https://app.example.org/cb", "")
	if b.withinCeiling([]redirectURI{r}, []string{"openid"}, []string{"federated"}) {
		t.Error("an account the ceiling does not hold was inside it")
	}
	if !b.withinCeiling([]redirectURI{r}, []string{"openid"}, []string{"local"}) {
		t.Error("an account the ceiling holds was outside it")
	}
}

const testEdKey = `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"d","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`

func TestEachRowRuleIsNeeded(t *testing.T) {
	km := testKm(t)
	keyed := func(c *storedClient) {
		c.Auth, c.SecretAlg, c.SecretHash = "private_key_jwt", "", ""
		c.JWKS = json.RawMessage(testEdKey)
	}
	public := func(c *storedClient) {
		c.Auth, c.SecretAlg, c.SecretHash = "none", "", ""
		c.RedirectURIs = []string{"https://app.example.org/cb"}
	}
	good := map[string]func(c *storedClient){
		"a secret client": func(c *storedClient) {},
		"a key client":    keyed,
		"a public client": public,
	}
	for name, f := range good {
		c := goodClient(idA)
		f(c)
		res := loadStoredClients(&clientLoad{Rows: rowsOf(t, km, c), Key: km, Ceiling: ceilingForTest(t)})
		if len(res.Clients) != 1 {
			t.Fatalf("%s did not load: %+v", name, res.Quarantined)
		}
	}
	bad := map[string]func(c *storedClient){
		"a source":        func(c *storedClient) { c.Source = "elsewhere" },
		"a previous hash": func(c *storedClient) { c.SecretHashPrev = "zz" },
		"a key client and a secret": func(c *storedClient) {
			keyed(c)
			c.SecretHash = hashOf("s")
		},
		"a big jwks": func(c *storedClient) {
			keyed(c)
			c.JWKS = json.RawMessage(`{"keys":[` + testEdKey[len(`{"keys":[`):len(testEdKey)-2] + `],"pad":"` + strings.Repeat("a", maxClientJWKSLen) + `"}`)
		},
		"a public client and a secret": func(c *storedClient) {
			public(c)
			c.SecretHash = hashOf("s")
		},
		"an overlap and no secret": func(c *storedClient) {
			keyed(c)
			c.SecretPrevUntil = 5
		},
	}
	for name, f := range bad {
		c := goodClient(idA)
		f(c)
		res := loadStoredClients(&clientLoad{Rows: rowsOf(t, km, c), Key: km, Ceiling: ceilingForTest(t)})
		if len(res.Clients) != 0 || len(res.Quarantined) != 1 {
			t.Errorf("%s: loaded", name)
		}
	}
	// A redirect URI that is valid but not canonical leaves the ceiling.
	c := goodClient(idA)
	c.RedirectURIs = []string{"https://app.example.org:443/cb"}
	res := loadIn(t, km, rowsOf(t, km, c), 1, nil)
	if got := res.byID(idA); got == nil || !got.Outside {
		t.Errorf("%+v", got)
	}
}

func TestARowThatCannotBeMarshalledIsNotSigned(t *testing.T) {
	c := goodClient(idA)
	c.JWKS = json.RawMessage(`{`)
	if _, err := signClientRow(testKm(t), c); err == nil {
		t.Error("an unmarshalable row was signed")
	}
}

func TestTheRegistryFileFailsClosed(t *testing.T) {
	km := testKm(t)
	dir := t.TempDir()
	// Unreadable, though it exists.
	if st, bad := readRegistryFile(km, dir); st != nil || !bad {
		t.Error("a directory was read as a file")
	}
	// A valid MAC over a field this version does not know.
	type extra struct {
		Generation uint64 `json:"generation"`
		Digest     string `json:"digest"`
		Extra      int    `json:"extra"`
		MAC        string `json:"mac"`
	}
	e := &extra{Generation: 1, Extra: 1}
	raw, err := signRow(km, "registry-file", registryFileName, e, func(s string) { e.MAC = s })
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, registryFileName)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, bad := readRegistryFile(km, path); st != nil || !bad {
		t.Error("a file with an unknown field was trusted")
	}
	// Writes that cannot happen are reported.
	if err := writeRegistryFile(filepath.Join(dir, "missing", registryFileName), raw); err == nil {
		t.Error("a write into a missing directory succeeded")
	}
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(filepath.Join(sub, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeRegistryFile(sub, raw); err == nil {
		t.Error("a rename over a directory succeeded")
	}
	if _, err := os.Stat(sub + ".new"); err == nil {
		t.Error("a temporary file was left behind")
	}
}
