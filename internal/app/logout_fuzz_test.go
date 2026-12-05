// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// FuzzLogoutParams: whatever the query says, an accepted request carries each
// parameter once, within its bound, without a control character; and the
// registered-URI comparison is a string comparison, nothing looser.
func FuzzLogoutParams(f *testing.F) {
	for _, q := range []string{
		"", "id_token_hint=a.b.c&state=x", "post_logout_redirect_uri=https%3A%2F%2Food.example.org%2F",
		"state=a&state=b", "state=a%0Ab", "client_id=ood&ui_locales=fr+en&logout_hint=a%40b",
		"id_token_hint=" + strings.Repeat("a", maxLogoutHint+1), "%zz", "state=%00",
	} {
		f.Add(q)
	}
	c := &clientBlock{ID: "ood", PostLogoutRedirectURIs: []string{"https://ood.example.org/"}}
	f.Fuzz(func(t *testing.T, raw string) {
		v, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		p, err := parseLogoutParams(v)
		if err != nil {
			return
		}
		for name, val := range map[string]string{"hint": p.hint, "logout_hint": p.loginHint, "client_id": p.clientID,
			"redirect": p.redirect, "state": p.state, "locales": p.locales} {
			if len(val) > maxLogoutHint || strings.ContainsFunc(val, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				t.Fatalf("%s accepted: %q", name, val)
			}
		}
		for _, k := range []string{"id_token_hint", "logout_hint", "client_id", "post_logout_redirect_uri", "state", "ui_locales"} {
			if len(v[k]) > 1 {
				t.Fatalf("%s given twice and accepted", k)
			}
		}
		if postLogoutAllowed(c, p.redirect) != (p.redirect == "https://ood.example.org/") {
			t.Fatalf("%q: the comparison is not exact", p.redirect)
		}
	})
}

// FuzzCheckHint: an id_token_hint is accepted only when this provider's key
// signed it, as an ID token, for this issuer.
func FuzzCheckHint(f *testing.F) {
	key := fuzzKey(f, "ES256")
	s := &server{cfg: &config{Issuer: "https://bridge.example", signingKey: key}, now: time.Now}
	sign := func(typ string, c map[string]any) string {
		raw, err := key.sign(typ, c)
		if err != nil {
			f.Fatal(err)
		}
		return raw
	}
	good := map[string]any{"iss": "https://bridge.example", "aud": "ood", "sub": "s1", "sid": "x", "exp": float64(time.Now().Add(time.Hour).Unix())}
	f.Add(sign("JWT", good))
	f.Add(sign("at+jwt", good))
	f.Add(sign("logout+jwt", good))
	f.Add(sign("JWT", map[string]any{"iss": "https://evil.example", "aud": "ood", "sub": "s1", "exp": 1.0}))
	f.Add(sign("JWT", map[string]any{"iss": "https://bridge.example", "aud": []any{"a", "b"}, "sub": "s1", "exp": 1.0}))
	f.Add("a.b.c")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		h, err := s.checkHint(raw)
		if err != nil {
			return
		}
		if h.aud == "" || h.sub == "" {
			t.Fatalf("accepted without aud or sub: %q", raw)
		}
		if _, err := key.verify("JWT", raw); err != nil {
			t.Fatalf("accepted a hint this key did not sign as an ID token: %q", raw)
		}
	})
}
