package app

import (
	"net/url"
	"testing"
)

func TestConfigRedirectScheme(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://app.example.org/cb":  true,
		"http://127.0.0.1:8080/cb":    true,
		"http://localhost:8080":       true,
		"com.example.app:/cb":         true,
		"org.example.app://cb":        true,
		"javascript:alert(1)":         false,
		"javascript://a.example/%0A1": false,
		"data:text/html,x":            false,
		"vbscript:msgbox(1)":          false,
		"HTTPS://a.example/cb":        false,
		"Http://127.0.0.1/cb":         false,
		"https:a.example/cb":          false,
		"COM.example.app:/cb":         false,
		"myapp:/cb":                   false,
		// Item 2: a period is not yet a reverse domain name (RFC 8252 7.1, 8.4).
		"a.:x":                false,
		"a..b:x":              false,
		"a.b.:/cb":            false,
		"com.-x.app:/cb":      false,
		"com.x-.app:/cb":      false,
		"com.example+x.a:/cb": false,
		"a.b:x":               true,
		"com.example-1.app:/": true,
		// Item 1: a web redirect names a host and no user.
		"https:///cb":                             false,
		"https://:8443/cb":                        false,
		"https://@app.example.org/cb":             false,
		"https://u@app.example.org/cb":            false,
		"https://u:p@app.example.org/cb":          false,
		"https://app.example.org@evil.example/cb": false,
		"http://u@127.0.0.1:8080/cb":              false,
		"http:///cb":                              false,
		"com.example.app://u@h/cb":                false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if got := checkConfigRedirectScheme(raw, u) == nil; got != ok {
			t.Errorf("%q: accepted = %v, want %v", raw, got, ok)
		}
	}
}
