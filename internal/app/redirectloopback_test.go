// SPDX-License-Identifier: BSD-3-Clause

package app

import "testing"

// A configured loopback redirect is compared as sent: the escaped path, no
// fragment of any spelling, no bare "?", and a port that is a real port.
func TestLoopbackRedirectIsComparedAsSent(t *testing.T) {
	c := &clientBlock{RedirectURIs: []string{"http://127.0.0.1/cb%2Fx"}}
	// A registered port is no part of the match: the listener picks its own, and
	// a request with none (the default port) is as good as one with any.
	if p := (&clientBlock{RedirectURIs: []string{"http://127.0.0.1:5/cb"}}); !redirectAllowed(p, "http://127.0.0.1/cb") {
		t.Error("a request with no port was refused")
	}
	for _, tc := range []struct {
		got  string
		want bool
	}{
		{"http://127.0.0.1:8123/cb%2Fx", true},
		{"http://127.0.0.1/cb%2Fx", true},
		{"http://127.0.0.1:8123/cb/x", false},    // decoded path is not the registered one
		{"http://127.0.0.1:8123/cb%2Fx#", false}, // empty fragment
		{"http://127.0.0.1:8123/cb%2Fx#f", false},
		{"http://127.0.0.1:8123/cb%2Fx?", false}, // bare question mark
		{"http://127.0.0.1:0/cb%2Fx", false},
		{"http://127.0.0.1:99999/cb%2Fx", false},
		{"http://127.0.0.1:+80/cb%2Fx", false},
		{"http://127.0.0.1:080/cb%2Fx", false},
		{"http://127.0.0.1:/cb%2Fx", false},
		{"http://u@127.0.0.1:8123/cb%2Fx", false},
		// Item 4: the scheme is compared as sent (RFC 8252 8.4), not as parsed.
		{"HTTP://127.0.0.1:8123/cb%2Fx", false},
		{"Http://127.0.0.1/cb%2Fx", false},
		{"hTTp://127.0.0.1:8123/cb%2Fx", false},
	} {
		if got := redirectAllowed(c, tc.got); got != tc.want {
			t.Errorf("redirectAllowed(%q) = %v, want %v", tc.got, got, tc.want)
		}
	}
}

// A request that url.Parse refuses is refused, and says so by a false result,
// not by a crash on the nil URL.
func TestLoopbackRedirectUnparsableIsRefused(t *testing.T) {
	c := &clientBlock{RedirectURIs: []string{"http://127.0.0.1/cb"}}
	for _, got := range []string{
		"http://127.0.0.1:abc/cb",
		"http://127.0.0.1:8123/cb%zz",
		"http://127.0.0.1:8123/\x7f",
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("redirectAllowed(%q) panicked: %v", got, r)
				}
			}()
			if redirectAllowed(c, got) {
				t.Errorf("redirectAllowed(%q) = true, want false", got)
			}
		}()
	}
}
