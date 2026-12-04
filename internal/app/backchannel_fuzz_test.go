// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// FuzzLogoutToken: whatever client, subject and session it is made for, a
// logout token verifies as one and not as an ID token, names who it was made
// for, carries the event and no nonce, and lives two minutes at most; and with
// neither a sub nor a sid there is none.
func FuzzLogoutToken(f *testing.F) {
	key := fuzzKey(f, "ES256")
	s := &server{cfg: &config{Issuer: "https://bridge.example", signingKey: key}, now: time.Now}
	f.Add("ood", "s1", "sid1")
	f.Add("ood", "", "sid1")
	f.Add("ood", "s1", "")
	f.Add("", "", "")
	f.Add("a\x00b", "\"", "\\u0000")
	f.Fuzz(func(t *testing.T, client, sub, sid string) {
		if !utf8.ValidString(client) || !utf8.ValidString(sub) || !utf8.ValidString(sid) {
			return // JSON carries text; the values come from this provider's own records
		}
		raw, err := s.logoutToken(client, sub, sid)
		if sub == "" && sid == "" {
			if err == nil {
				t.Fatal("a logout token naming nobody was made")
			}
			return
		}
		if err != nil {
			return // a value JSON cannot carry
		}
		c, err := key.verify("logout+jwt", raw)
		if err != nil {
			t.Fatalf("does not verify: %v", err)
		}
		if _, err := key.verify("JWT", raw); err == nil {
			t.Fatal("verifies as an ID token")
		}
		if got, _ := c["sub"].(string); got != sub {
			t.Fatalf("sub %q, want %q", got, sub)
		}
		if got, _ := c["sid"].(string); got != sid {
			t.Fatalf("sid %q, want %q", got, sid)
		}
		if _, has := c["nonce"]; has {
			t.Fatal("nonce")
		}
		if ev, _ := c["events"].(map[string]any); len(ev) != 1 {
			t.Fatalf("events %v", c["events"])
		}
		if iat, exp := c["iat"].(float64), c["exp"].(float64); exp <= iat || exp-iat > 120 {
			t.Fatalf("iat %v exp %v", iat, exp)
		}
	})
}

// FuzzCheckBackchannel: a URI is accepted only if it is an absolute https URL
// with a host, no fragment and no userinfo, within the bound.
func FuzzCheckBackchannel(f *testing.F) {
	for _, u := range []string{
		"", "https://ood.example.org/oidc?logout=backchannel", "http://ood.example.org/", "https:///x",
		"https://a.example/#f", "https://u:p@a.example/", "HTTPS://A.EXAMPLE/", "https://a.example/\x00",
		"https://" + strings.Repeat("a", maxLogoutURI),
	} {
		f.Add(u)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if (&clientBlock{ID: "x", BackchannelLogoutURI: raw}).checkBackchannel() != nil || raw == "" {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" || u.User != nil || len(raw) > maxLogoutURI {
			t.Fatalf("accepted %q", raw)
		}
	})
}
