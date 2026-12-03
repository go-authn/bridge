// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A STORED client, through the real routes: /authorize accepts it (the
// registry resolves it), the person's consent is asked and answered, the code
// is exchanged at /token with the client's secret, and a client disabled
// afterwards gets nothing more. The IdP's SAML hop is the one step replaced by
// finishLogin (xmlsec1 is needed to forge a SAML response).
func TestAStoredClientEndToEnd(t *testing.T) {
	r := newRegFixture(t)
	c, secret := r.newClient(t, "End to end app", "client_secret_basic")
	b, err := r.reg.lookup(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	h := r.s.handler()
	v, ch := pkce()

	// 1. /authorize: the stored client is known (an unknown one is a 400 page).
	q := url.Values{"response_type": {"code"}, "client_id": {c.ID}, "redirect_uri": {"https://app.example.org/cb"},
		"scope": {"openid"}, "state": {"st1"}, "nonce": {"n1"}, "code_challenge": {ch}, "code_challenge_method": {"S256"}}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", r.s.cfg.Issuer+"/authorize?"+q.Encode(), nil))
	// A refusal is also a 302 (to the client's redirect URI, with error=): the
	// answer is the start of the login, not the client's own URI.
	if w.Code != http.StatusFound {
		t.Fatalf("/authorize for a stored client: %d %s", w.Code, w.Body.String())
	}
	if loc := locationOf(t, w); loc.Path != "/saml/choose" || loc.Query().Get("error") != "" {
		t.Fatalf("/authorize for a stored client did not start a login: %s", loc)
	}
	var sealed string
	for _, ck := range w.Result().Cookies() {
		if ck.Name == loginCookie {
			sealed = ck.Value
		}
	}
	if sealed == "" {
		t.Fatalf("/authorize sealed no login")
	}
	q.Set("client_id", "bc-"+strings.Repeat("a", 26))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", r.s.cfg.Issuer+"/authorize?"+q.Encode(), nil))
	if w.Code == http.StatusFound {
		t.Fatalf("/authorize for an unknown stored client was accepted")
	}

	// 2. The login comes back from the IdP: a first use of this client is a
	// consent page, not a code.
	// The login /authorize sealed is the one that is opened, with the stored
	// client resolved again by its ID: nothing is built by hand.
	_, l, _, err := r.s.openLogin(sealed)
	if err != nil {
		t.Fatalf("the login /authorize sealed does not open: %v", err)
	}
	if l.client == nil || l.client.ID != c.ID || !l.client.stored || l.nonce != "n1" || l.state != "st1" {
		t.Fatalf("the opened login: %+v", l)
	}
	who := &person{idp: idpEntity, subject: "alice@" + idpScope, username: "alice"}
	page := httptest.NewRecorder()
	r.s.finishLogin(page, httptest.NewRequest("GET", r.s.cfg.Issuer+"/saml/acs", nil), l, who)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="csrf"`) {
		t.Fatalf("no consent page for a first use: %d %s", page.Code, page.Body.String())
	}
	done := answer(r.fixture, page, url.Values{"consent": {"yes"}})
	loc := locationOf(t, done)
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "st1" || loc.Host != "app.example.org" {
		t.Fatalf("the consent answer: %s", loc)
	}

	// 3. /token with the client's secret.
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {v}, "redirect_uri": {"https://app.example.org/cb"}}
	st, body := r.post(t, form, c.ID, secret, "basic")
	if st != http.StatusOK {
		t.Fatalf("/token: %d %v", st, body)
	}
	idt, _ := body["id_token"].(string)
	parts := strings.Split(idt, ".")
	if len(parts) != 3 {
		t.Fatalf("no ID token: %v", body)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Iss   string          `json:"iss"`
		Sub   string          `json:"sub"`
		Aud   json.RawMessage `json:"aud"`
		Nonce string          `json:"nonce"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Iss != r.s.cfg.Issuer || claims.Sub == "" || claims.Nonce != "n1" ||
		(string(claims.Aud) != `"`+c.ID+`"` && string(claims.Aud) != `["`+c.ID+`"]`) {
		t.Errorf("the ID token: iss %q sub %q aud %s nonce %q", claims.Iss, claims.Sub, claims.Aud, claims.Nonce)
	}
	if _, ok := body["access_token"].(string); !ok {
		t.Errorf("no access token: %v", body)
	}

	// 4. The administrator disables the client: no new tokens, the same code
	// is spent anyway.
	if err := r.reg.setStatus(c.ID, "cli:test", clientDisabled); err != nil {
		t.Fatal(err)
	}
	r.s.codes.put("again", &grant{client: b, redirectURI: "https://app.example.org/cb", challenge: ch,
		scopes: []string{"openid"}, who: who}, time.Now().Add(time.Minute))
	form.Set("code", "again")
	if st, _ := r.post(t, form, c.ID, secret, "basic"); st != http.StatusUnauthorized {
		t.Errorf("/token after the client was disabled: %d, want 401", st)
	}
}
