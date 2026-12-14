// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// When a login joins the rows of another institution and takes that one over
// its share, the refusal and its alert name the institution that is full, not
// the one that logged in.
func TestTheAlertNamesTheInstitutionThatIsFull(t *testing.T) {
	f, _, _ := disableFixture(t, false)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	r := f.s.identities
	r.maxBytes = 100_000 // a share of 25,000
	const a, b = "https://a.example.org/idp", "https://b.example.org/idp"
	ids := func(tag string, n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%s-%d-%s", tag, i, strings.Repeat("x", 480)))
		}
		return out
	}
	big := &person{subject: a + "!big", idp: a, username: "big", ids: ids("big", 45)}
	small := &person{subject: a + "!small", idp: a, username: "small", ids: ids("small", 1)}
	other := &person{subject: b + "!other", idp: b, username: "other", ids: ids("other", 30)}
	for _, p := range []*person{big, small, other} {
		if err := r.observe(p); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}
	join := &person{subject: b + "!other", idp: b, username: "other",
		ids: []string{small.ids[0], other.ids[0]}}
	// A refused observation records nothing, so the login below meets the same
	// refusal.
	err := r.observe(join)
	if !errors.Is(err, errIdentityIdPFull) {
		t.Fatalf("the join: %v, want %v", err, errIdentityIdPFull)
	}
	if got := fullIdP(err); got != a {
		t.Fatalf("the institution at its share = %q, want %q", got, a)
	}
	gLogin(f, join)
	out := f.logs(&logs)
	if !strings.Contains(out, "via "+b) || !strings.Contains(out, "(institution: "+a+")") {
		t.Errorf("the alert does not name the institution that is full:\n%s", out)
	}
}
