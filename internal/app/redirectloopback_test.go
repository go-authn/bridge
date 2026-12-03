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
	} {
		if got := redirectAllowed(c, tc.got); got != tc.want {
			t.Errorf("redirectAllowed(%q) = %v, want %v", tc.got, got, tc.want)
		}
	}
}
