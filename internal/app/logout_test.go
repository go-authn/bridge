// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

const (
	oodLogoutURI = "https://ood.example.org/oidc?logout=https%3A%2F%2Food.example.org%2F"
	oodExtra     = `
client "ood" {
  device                   = true
  refresh_lifetime         = "720h"
  post_logout_redirect_uris = ["https://ood.example.org/", "` + oodLogoutURI + `"]
}
client "other" {
  device = true
}
`
)

// logoutFix is a provider with a client that registered post-logout URIs and a
// person signed in to it.
type logoutFix struct {
	*fixture
	tok *oauth2.Token
	idt string
	sid string
}

func newLogoutFix(t *testing.T) *logoutFix {
	t.Helper()
	f := newFixture(t, oodExtra)
	tok, err := f.deviceLoginAs("ood", assertionOpts{eppn: "alice@" + idpScope})
	if err != nil {
		t.Fatal(err)
	}
	idt, _ := tok.Extra("id_token").(string)
	if idt == "" {
		t.Fatal("no ID token")
	}
	lf := &logoutFix{fixture: f, tok: tok, idt: idt}
	lf.sid, _ = logoutClaims(t, idt)["sid"].(string)
	return lf
}

func logoutClaims(t *testing.T, raw string) map[string]any {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", raw)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func (lf *logoutFix) refreshWorksAs(client string, tok *oauth2.Token) bool {
	ep, _ := endpoints(lf.t.Context(), lf.s.cfg.Issuer)
	cfg := &oauth2.Config{ClientID: client, Endpoint: ep}
	_, err := cfg.TokenSource(lf.t.Context(), &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
	return err == nil
}

// noFollow is a browser that shows the redirect instead of following it.
func noFollow() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (lf *logoutFix) logoutGet(c *http.Client, q url.Values) (*http.Response, string) {
	lf.t.Helper()
	res, err := c.Get(lf.s.cfg.Issuer + "/logout?" + q.Encode())
	if err != nil {
		lf.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(b)
}

func (lf *logoutFix) logoutPost(c *http.Client, v url.Values, hdr ...string) (*http.Response, string) {
	lf.t.Helper()
	req, _ := http.NewRequest("POST", lf.s.cfg.Issuer+"/logout", strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := c.Do(req)
	if err != nil {
		lf.t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, string(b)
}

// hintWith signs claims (the ID token's, changed by edit) as an ID token.
func (lf *logoutFix) hintWith(edit func(map[string]any)) string {
	lf.t.Helper()
	c := logoutClaims(lf.t, lf.idt)
	edit(c)
	raw, err := lf.s.cfg.signingKey.sign("JWT", c)
	if err != nil {
		lf.t.Fatal(err)
	}
	return raw
}

func TestLogoutDiscoveryAndSID(t *testing.T) {
	lf := newLogoutFix(t)
	res, err := http.Get(lf.s.cfg.Issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	json.NewDecoder(res.Body).Decode(&d)
	res.Body.Close()
	if d["end_session_endpoint"] != lf.s.cfg.Issuer+"/logout" {
		t.Errorf("end_session_endpoint = %v", d["end_session_endpoint"])
	}
	if lf.sid == "" {
		t.Fatal("the ID token carries no sid")
	}
	rec, ok := lf.s.sessions.get(lf.sid)
	if !ok || rec.Subs["ood"] == "" || rec.Subs["ood"] != logoutClaims(t, lf.idt)["sub"] {
		t.Errorf("session record %+v, ok=%v", rec, ok)
	}
}

func TestLogoutWithHintEndsSessionAndRedirects(t *testing.T) {
	for _, post := range []bool{false, true} {
		lf := newLogoutFix(t)
		q := url.Values{"id_token_hint": {lf.idt}, "post_logout_redirect_uri": {"https://ood.example.org/"},
			"state": {"a b&c=d"}, "logout_hint": {"alice"}, "ui_locales": {"fr en"}, "client_id": {"ood"}}
		var res *http.Response
		if post {
			res, _ = lf.logoutPost(noFollow(), q)
		} else {
			res, _ = lf.logoutGet(noFollow(), q)
		}
		if res.StatusCode != http.StatusFound {
			t.Fatalf("post=%v: status %d", post, res.StatusCode)
		}
		loc, _ := url.Parse(res.Header.Get("Location"))
		if loc.Scheme+"://"+loc.Host+loc.Path != "https://ood.example.org/" || loc.Query().Get("state") != "a b&c=d" {
			t.Errorf("post=%v: Location %q", post, loc)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
		}
		if lf.refreshWorksAs("ood", lf.tok) || lf.userinfoWorks(lf.tok) {
			t.Errorf("post=%v: the session's tokens still work", post)
		}
		if _, ok := lf.s.sessions.get(lf.sid); ok {
			t.Error("the session record is still there")
		}
	}
}

func TestLogoutRedirectKeepsRegisteredQuery(t *testing.T) {
	lf := newLogoutFix(t)
	res, _ := lf.logoutGet(noFollow(), url.Values{"id_token_hint": {lf.idt}, "post_logout_redirect_uri": {oodLogoutURI}, "state": {"s1"}})
	if res.StatusCode != http.StatusFound {
		t.Fatalf("status %d", res.StatusCode)
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Query().Get("logout") != "https://ood.example.org/" || loc.Query().Get("state") != "s1" {
		t.Errorf("Location %q", loc)
	}
}

func TestLogoutWithoutRedirectShowsPage(t *testing.T) {
	lf := newLogoutFix(t)
	res, body := lf.logoutGet(noFollow(), url.Values{"id_token_hint": {lf.idt}})
	if res.StatusCode != http.StatusOK || strings.Contains(res.Header.Get("Location"), "http") {
		t.Fatalf("status %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	if !strings.Contains(body, "signed out") {
		t.Errorf("body %q", body)
	}
	if lf.refreshWorksAs("ood", lf.tok) {
		t.Error("tokens still work")
	}
}

func TestLogoutExpiredHint(t *testing.T) {
	lf := newLogoutFix(t)
	old := lf.hintWith(func(c map[string]any) { c["exp"] = float64(time.Now().Add(-48 * time.Hour).Unix()) })
	// A known session: the expired hint is accepted.
	res, _ := lf.logoutGet(noFollow(), url.Values{"id_token_hint": {old}, "post_logout_redirect_uri": {"https://ood.example.org/"}})
	if res.StatusCode != http.StatusFound {
		t.Fatalf("known session: status %d", res.StatusCode)
	}
	if lf.refreshWorksAs("ood", lf.tok) {
		t.Error("an expired hint for a known session did not end it")
	}
	// The session is gone now: the same hint proves no request, so the person is asked.
	res, body := lf.logoutGet(noFollow(), url.Values{"id_token_hint": {old}, "post_logout_redirect_uri": {"https://ood.example.org/"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="csrf"`) {
		t.Errorf("unknown session: status %d, no confirmation:\n%s", res.StatusCode, body)
	}
	// A fresh one for a session no longer known is idempotent: nothing to end, redirect.
	res, _ = lf.logoutGet(noFollow(), url.Values{"id_token_hint": {lf.idt}, "post_logout_redirect_uri": {"https://ood.example.org/"}})
	if res.StatusCode != http.StatusFound {
		t.Errorf("repeated logout: status %d", res.StatusCode)
	}
}

func TestLogoutRefusals(t *testing.T) {
	lf := newLogoutFix(t)
	tamper := lf.idt[:len(lf.idt)-3] + "AAA"
	accessAsID := lf.tok.AccessToken
	cases := map[string]url.Values{
		"forged signature":      {"id_token_hint": {tamper}},
		"an access token":       {"id_token_hint": {accessAsID}},
		"not a JWT":             {"id_token_hint": {"garbage"}},
		"other issuer":          {"id_token_hint": {lf.hintWith(func(c map[string]any) { c["iss"] = "https://evil.example" })}},
		"no exp":                {"id_token_hint": {lf.hintWith(func(c map[string]any) { delete(c, "exp") })}},
		"client_id mismatch":    {"id_token_hint": {lf.idt}, "client_id": {"other"}},
		"unknown client_id":     {"client_id": {"nobody"}},
		"unregistered URI":      {"id_token_hint": {lf.idt}, "post_logout_redirect_uri": {"https://evil.example/"}},
		"prefix of a URI":       {"id_token_hint": {lf.idt}, "post_logout_redirect_uri": {"https://ood.example.org/x"}},
		"case differs":          {"id_token_hint": {lf.idt}, "post_logout_redirect_uri": {"https://OOD.example.org/"}},
		"redirect, no client":   {"post_logout_redirect_uri": {"https://ood.example.org/"}},
		"state too long":        {"id_token_hint": {lf.idt}, "state": {strings.Repeat("a", maxLogoutArg+1)}},
		"control character":     {"id_token_hint": {lf.idt}, "state": {"a\nb"}},
		"repeated hint":         {"id_token_hint": {lf.idt, lf.idt}},
		"hint too long":         {"id_token_hint": {strings.Repeat("a", maxLogoutHint+1)}},
		"URI of another client": {"client_id": {"other"}, "post_logout_redirect_uri": {"https://ood.example.org/"}},
	}
	for name, q := range cases {
		res, body := lf.logoutGet(noFollow(), q)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", name, res.StatusCode)
		}
		if res.Header.Get("Location") != "" {
			t.Errorf("%s: redirected to %q", name, res.Header.Get("Location"))
		}
		// The language switch keeps the request's own URL (escaped); nothing links out.
		if strings.Contains(body, `href="https://evil`) || strings.Contains(body, `url=https://evil`) {
			t.Errorf("%s: the page links to the URI", name)
		}
	}
	// None of them did anything.
	if !lf.refreshWorksAs("ood", lf.tok) {
		t.Error("a refused request ended the session")
	}
}

func TestLogoutPostBodyIsBounded(t *testing.T) {
	lf := newLogoutFix(t)
	res, _ := lf.logoutPost(noFollow(), url.Values{"state": {strings.Repeat("a", maxLogoutBody)}})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("status %d", res.StatusCode)
	}
}

func TestLogoutWithoutHintAsksFirst(t *testing.T) {
	lf := newLogoutFix(t)
	c := noFollow()
	// A bare GET (an <img> on any page) changes nothing and redirects nowhere.
	res, body := lf.logoutGet(c, url.Values{"client_id": {"ood"}, "post_logout_redirect_uri": {"https://ood.example.org/"}, "state": {"xyz"}})
	if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" {
		t.Fatalf("status %d, Location %q", res.StatusCode, res.Header.Get("Location"))
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://ood.example.org;") {
		t.Errorf("CSP %q", csp)
	}
	m := csrfField.FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, "ood") {
		t.Fatalf("no confirmation form:\n%s", body)
	}
	if !lf.refreshWorksAs("ood", lf.tok) {
		t.Fatal("asking ended the session")
	}
	answer := func(c *http.Client, csrf, choice string, hdr ...string) (*http.Response, string) {
		req, _ := http.NewRequest("POST", lf.s.cfg.Issuer+"/logout/confirm", strings.NewReader(url.Values{"csrf": {csrf}, "logout": {choice}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return r, string(b)
	}
	// Another browser has no cookie; a cross-site post is refused; a wrong token too.
	if r, _ := answer(noFollow(), m[1], "yes"); r.StatusCode != http.StatusBadRequest {
		t.Errorf("no cookie: status %d", r.StatusCode)
	}
	if r, _ := answer(c, m[1], "yes", "Sec-Fetch-Site", "cross-site"); r.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site: status %d", r.StatusCode)
	}
	if r, _ := answer(c, "forged", "yes"); r.StatusCode != http.StatusBadRequest {
		t.Errorf("forged token: status %d", r.StatusCode)
	}
	// "No" leaves everything as it was, and spends the request.
	if r, b := answer(c, m[1], "no"); r.StatusCode != http.StatusOK || r.Header.Get("Location") != "" || !strings.Contains(b, "still signed in") {
		t.Errorf("no: status %d, Location %q", r.StatusCode, r.Header.Get("Location"))
	}
	if r, _ := answer(c, m[1], "yes"); r.StatusCode != http.StatusBadRequest {
		t.Errorf("replay: status %d", r.StatusCode)
	}
	// "Yes" redirects, with the state.
	c = noFollow()
	_, body = lf.logoutGet(c, url.Values{"client_id": {"ood"}, "post_logout_redirect_uri": {"https://ood.example.org/"}, "state": {"xyz"}})
	m = csrfField.FindStringSubmatch(body)
	r, _ := answer(c, m[1], "yes")
	if r.StatusCode != http.StatusFound {
		t.Fatalf("yes: status %d", r.StatusCode)
	}
	if loc, _ := url.Parse(r.Header.Get("Location")); loc.Host != "ood.example.org" || loc.Query().Get("state") != "xyz" {
		t.Errorf("Location %q", loc)
	}
}

func TestLogoutEndsTheAccountSessionToo(t *testing.T) {
	lf := newLogoutFix(t)
	k := hashToken("account-cookie")
	rec, _ := lf.s.sessions.get(lf.sid)
	lf.s.accountSessions.put(k, &accountSession{who: &person{username: rec.Username, idp: rec.IdP, subject: rec.Subject}}, time.Now().Add(time.Minute))
	// Another person's account page is left alone.
	k2 := hashToken("other-cookie")
	lf.s.accountSessions.put(k2, &accountSession{who: &person{username: "bob@" + idpScope, idp: idpEntity}}, time.Now().Add(time.Minute))
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(lf.s.cfg.Issuer)
	jar.SetCookies(u, []*http.Cookie{{Name: accountCookieName, Value: "account-cookie", Path: "/"}})
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	lf.logoutGet(c, url.Values{"id_token_hint": {lf.idt}})
	if _, ok := lf.s.accountSessions.get(k); ok {
		t.Error("the account page of the person who logged out is still open")
	}
	if _, ok := lf.s.accountSessions.get(k2); !ok {
		t.Error("another person's account page was closed")
	}
}

func TestLogoutOtherSessionsSurvive(t *testing.T) {
	lf := newLogoutFix(t)
	second, err := lf.deviceLoginAs("ood", assertionOpts{eppn: "alice@" + idpScope})
	if err != nil {
		t.Fatal(err)
	}
	lf.logoutGet(noFollow(), url.Values{"id_token_hint": {lf.idt}})
	if !lf.refreshWorksAs("ood", second) {
		t.Error("ending one login ended another login of the same person")
	}
}

func TestPostLogoutURIConfig(t *testing.T) {
	ok := []string{"https://ood.example.org/", "https://ood.example.org/oidc?logout=x", "http://127.0.0.1:8080/bye", "http://localhost/bye"}
	bad := []string{"", "/relative", "ftp://x.example/", "http://ood.example.org/", "https://ood.example.org/#frag",
		"https://user:pw@ood.example.org/", "https:///nohost", "javascript:alert(1)", "https://a b/", strings.Repeat("https://a.example/", 200)}
	for _, u := range ok {
		c := &clientBlock{ID: "x", PostLogoutRedirectURIs: []string{u}}
		if err := c.checkPostLogoutURIs(); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range bad {
		c := &clientBlock{ID: "x", PostLogoutRedirectURIs: []string{u}}
		if err := c.checkPostLogoutURIs(); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	c := &clientBlock{ID: "x", PostLogoutRedirectURIs: []string{"https://a.example/", "https://a.example/"}}
	if err := c.checkPostLogoutURIs(); err == nil {
		t.Error("a duplicate was accepted")
	}
	many := &clientBlock{ID: "x"}
	for i := 0; i <= maxPostLogoutURIs; i++ {
		many.PostLogoutRedirectURIs = append(many.PostLogoutRedirectURIs, "https://a.example/"+string(rune('a'+i)))
	}
	if err := many.checkPostLogoutURIs(); err == nil {
		t.Error("too many URIs were accepted")
	}
}

func TestSessionSurvivesARestart(t *testing.T) {
	r := sessionRec{Username: "a", IdP: "i", Subject: "s", Cred: "c", Started: time.Unix(5, 0).UTC(), Subs: map[string]string{"ood": "sub1"}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back sessionRec
	if err := json.Unmarshal(b, &back); err != nil || back.Subs["ood"] != "sub1" || back.Cred != "c" {
		t.Errorf("%+v, %v", back, err)
	}
}

func TestLogoutFormAction(t *testing.T) {
	for in, want := range map[string]string{
		"":                               "'self'",
		"%zz":                            "'self'",
		"/relative":                      "'self'",
		"//ood.example.org/x":            "'self'",
		"https:///x":                     "'self'",
		"mailto:a@b.example":             "'self'",
		"https://ood.example.org/x":      "'self' https://ood.example.org",
		"https://a.example;script-src *": "'self'",
		"https://a.example'x/":           "'self'",
	} {
		if got := logoutFormAction(in); got != want {
			t.Errorf("logoutFormAction(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLogoutConfirmBodyAndExpiry(t *testing.T) {
	lf := newLogoutFix(t)
	c := noFollow()
	_, body := lf.logoutGet(c, url.Values{"client_id": {"ood"}})
	m := csrfField.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no form")
	}
	var lastBody string
	post := func(b string) int {
		req, _ := http.NewRequest("POST", lf.s.cfg.Issuer+"/logout/confirm", strings.NewReader(b))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := io.ReadAll(r.Body)
		r.Body.Close()
		lastBody = string(rb)
		return r.StatusCode
	}
	if st := post("csrf=" + m[1] + "&logout=yes&pad=" + strings.Repeat("a", 5000)); st != http.StatusBadRequest ||
		!strings.Contains(lastBody, "could not be read") {
		t.Errorf("oversized answer: status %d, body %q", st, lastBody)
	}
	// The request expires (or is spent) while the page is open.
	var keys []string
	lf.s.logouts.each(func(k string, _ *pendingLogout) { keys = append(keys, k) })
	for _, k := range keys {
		lf.s.logouts.take(k)
	}
	if st := post("csrf=" + m[1] + "&logout=yes"); st != http.StatusBadRequest {
		t.Errorf("expired request: status %d", st)
	}
	if !lf.refreshWorksAs("ood", lf.tok) {
		t.Error("an expired request ended a session")
	}
}

func TestSessionRegistryBounds(t *testing.T) {
	lf := newLogoutFix(t)
	// No sid, nothing recorded.
	n := 0
	lf.s.sessions.each(func(string, sessionRec) { n++ })
	lf.s.noteSession(&clientBlock{ID: "x"}, &person{username: "a"}, "sub")
	m := 0
	lf.s.sessions.each(func(string, sessionRec) { m++ })
	if m != n {
		t.Error("a login without a sid was recorded")
	}
	// A session names at most maxSessionClients clients.
	who := &person{username: "a", sid: "sid-many"}
	for i := 0; i < maxSessionClients+5; i++ {
		lf.s.noteSession(&clientBlock{ID: "c" + string(rune('A'+i%26)) + strings.Repeat("x", i)}, who, "s")
	}
	rec, _ := lf.s.sessions.get("sid-many")
	if len(rec.Subs) != maxSessionClients {
		t.Errorf("%d clients recorded, want %d", len(rec.Subs), maxSessionClients)
	}
	// An already-named client may still be updated at the bound.
	lf.s.noteSession(&clientBlock{ID: "cA"}, who, "new")
	if rec, _ = lf.s.sessions.get("sid-many"); rec.Subs["cA"] != "new" || len(rec.Subs) != maxSessionClients {
		t.Errorf("update at the bound: %d clients, cA=%q", len(rec.Subs), rec.Subs["cA"])
	}
}

func TestEndSessionWithoutSIDTouchesNothing(t *testing.T) {
	lf := newLogoutFix(t)
	// A token from before sessions existed carries no sid: it is nobody's session.
	lf.s.issued.put("legacy-jti", issuedToken{}, time.Now().Add(time.Hour))
	if _, ok := lf.s.endSession(""); ok {
		t.Error("endSession(\"\") found a session")
	}
	if _, ok := lf.s.issued.get("legacy-jti"); !ok {
		t.Error("endSession(\"\") revoked tokens that have no session")
	}
	if !lf.refreshWorksAs("ood", lf.tok) {
		t.Error("endSession(\"\") ended a session")
	}
}
