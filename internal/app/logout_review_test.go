// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The defects the review of the first version found.

func (lf *logoutFix) answerYes(c *http.Client, body string) (*http.Response, string) {
	lf.t.Helper()
	m := csrfField.FindStringSubmatch(body)
	if m == nil {
		lf.t.Fatalf("no confirmation form:\n%s", body)
	}
	res, err := c.PostForm(lf.s.cfg.Issuer+"/logout/confirm", url.Values{"csrf": {m[1]}, "logout": {"yes"}})
	if err != nil {
		lf.t.Fatal(err)
	}
	defer res.Body.Close()
	b := new(strings.Builder)
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return res, b.String()
}

// A hint for a session this provider does not hold proves nothing about the
// browser that shows it: it asks, and ends nobody else's account session.
func TestLogoutHintOfAnUnknownSessionAsksAndSparesAnotherPerson(t *testing.T) {
	lf := newLogoutFix(t)
	// Alice ends her session.
	if res, _ := lf.logoutGet(noFollow(), url.Values{"id_token_hint": {lf.idt}}); res.StatusCode != http.StatusOK {
		t.Fatalf("first logout: status %d", res.StatusCode)
	}
	// Her still-fresh ID token is shown from a browser holding Bob's account page.
	k := hashToken("bob-cookie")
	lf.s.accountSessions.put(k, &accountSession{who: &person{username: "bob@" + idpScope, idp: idpEntity}}, time.Now().Add(time.Minute))
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(lf.s.cfg.Issuer)
	jar.SetCookies(u, []*http.Cookie{{Name: accountCookieName, Value: "bob-cookie", Path: "/"}})
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, body := lf.logoutGet(c, url.Values{"id_token_hint": {lf.idt}, "post_logout_redirect_uri": {"https://ood.example.org/"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="csrf"`) || res.Header.Get("Location") != "" {
		t.Errorf("status %d, Location %q: no confirmation\n%s", res.StatusCode, res.Header.Get("Location"), body)
	}
	if _, ok := lf.s.accountSessions.get(k); !ok {
		t.Error("another person's account session was ended")
	}
}

// A person who answers yes ends their own browser's account page, and the
// session the hint names even when its record is gone: nothing is called
// "signed out" while its refresh token still rotates.
func TestLogoutOfAnEvictedRecordStillRevokesTheTokens(t *testing.T) {
	lf := newLogoutFix(t)
	lf.s.sessions.take(lf.sid) // what maxSessions eviction does
	c := noFollow()
	res, body := lf.logoutGet(c, url.Values{"id_token_hint": {lf.idt}})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="csrf"`) {
		t.Fatalf("status %d: no confirmation\n%s", res.StatusCode, body)
	}
	if !lf.userinfoWorks(lf.tok) {
		t.Fatal("asking ended the session")
	}
	res, body = lf.answerYes(c, body)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "signed out") {
		t.Fatalf("answer: status %d\n%s", res.StatusCode, body)
	}
	if lf.refreshWorksAs("ood", lf.tok) || lf.userinfoWorks(lf.tok) {
		t.Error("it says signed out, and the session's tokens still work")
	}
}

// A client that registered no URI has not opted in: its ID token, a bearer
// shown to every server it is given to, does not end the session unasked.
func TestLogoutHintOfAClientThatDidNotOptInAsks(t *testing.T) {
	lf := newLogoutFix(t)
	tok, err := lf.deviceLoginAs("other", assertionOpts{eppn: "alice@" + idpScope})
	if err != nil {
		t.Fatal(err)
	}
	idt, _ := tok.Extra("id_token").(string)
	res, body := lf.logoutGet(noFollow(), url.Values{"id_token_hint": {idt}})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="csrf"`) {
		t.Fatalf("status %d: no confirmation\n%s", res.StatusCode, body)
	}
	if !lf.userinfoWorks(tok) {
		t.Error("the hint alone ended the session of a client that did not opt in")
	}
}

// mod_auth_openidc always sends post_logout_redirect_uri; a client with none
// registered gets the session ended after the question, and a page.
func TestLogoutRedirectOfAClientWithNoURIShowsAPage(t *testing.T) {
	lf := newLogoutFix(t)
	tok, err := lf.deviceLoginAs("other", assertionOpts{eppn: "alice@" + idpScope})
	if err != nil {
		t.Fatal(err)
	}
	idt, _ := tok.Extra("id_token").(string)
	c := noFollow()
	res, body := lf.logoutGet(c, url.Values{"id_token_hint": {idt}, "post_logout_redirect_uri": {"https://ood.example.org/"}, "state": {"s"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="csrf"`) {
		t.Fatalf("status %d: no confirmation\n%s", res.StatusCode, body)
	}
	res, body = lf.answerYes(c, body)
	if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" || !strings.Contains(body, "signed out") {
		t.Fatalf("answer: status %d, Location %q\n%s", res.StatusCode, res.Header.Get("Location"), body)
	}
	if lf.userinfoWorks(tok) {
		t.Error("the session was not ended")
	}
}

// A refresh in flight across a logout does not bring the session back.
func TestLogoutDuringARotationLeavesNothingAlive(t *testing.T) {
	lf := newLogoutFix(t)
	var rt string
	var held *refreshGrant
	lf.s.refresh.each(func(k string, g *refreshGrant) {
		if g.who.sid == lf.sid {
			rt, held = k, g
		}
	})
	if held == nil {
		t.Fatal("no refresh grant under the session")
	}
	// refresh.go has taken the token out of the store ...
	lf.s.refresh.take(rt)
	// ... the logout runs ...
	lf.s.endSession(lf.sid)
	// ... and the rotation goes on.
	if _, _, err := lf.s.issue(held.client, held.who, []string{"openid"}, "", nil); err == nil {
		t.Error("a token was issued in an ended session")
	}
	if _, ok := lf.s.sessions.get(lf.sid); ok {
		t.Error("the ended session was recorded again")
	}
	lf.s.noteSession(held.client, held.who, "x")
	if _, ok := lf.s.sessions.get(lf.sid); ok {
		t.Error("noteSession recreated the ended session")
	}
}
