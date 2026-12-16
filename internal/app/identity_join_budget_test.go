// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A login that joins rows of other institutions raises what those hold, so
// every institution its merged row is charged to is held to its byte share, not
// only the one that logs in.
func TestAJoiningLoginIsHeldToTheShareOfEveryInstitutionItCharges(t *testing.T) {
	r := newIdentities(time.Now)
	r.maxBytes = 100_000 // a share of 25,000
	ids := func(tag string, n int) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf("%s-%d-%s", tag, i, strings.Repeat("x", 480)))
		}
		return out
	}
	// A holds a large row of its own and a small one; B holds a row of its own.
	big := &person{subject: "A!big", idp: "A", username: "big", ids: ids("big", 45)}
	small := &person{subject: "A!small", idp: "A", username: "small", ids: ids("small", 1)}
	other := &person{subject: "B!other", idp: "B", username: "other", ids: ids("other", 30)}
	for _, p := range []*person{big, small, other} {
		if err := r.observe(p); err != nil {
			t.Fatalf("setup: %v", err)
		}
	}
	aBefore, bBefore := r.bytesOfIdP["A"], r.bytesOfIdP["B"]
	if aBefore > r.maxBytes/4 || aBefore < r.maxBytes/4*8/10 {
		t.Fatalf("A holds %d bytes: the test needs it near its share of %d", aBefore, r.maxBytes/4)
	}
	// A login at B that names an identifier of A's small row and of B's own row:
	// the merged row is shared by A and B, and A's charge rises over its share.
	join := &person{subject: "B!other", idp: "B", username: "other",
		ids: []string{small.ids[0], other.ids[0]}}
	if err := r.observe(join); !errors.Is(err, errIdentityIdPFull) {
		t.Fatalf("a join that takes A over its share: %v, want %v", err, errIdentityIdPFull)
	}
	if r.bytesOfIdP["A"] != aBefore || r.bytesOfIdP["B"] != bBefore {
		t.Errorf("a refused join changed the record: A %d -> %d, B %d -> %d",
			aBefore, r.bytesOfIdP["A"], bBefore, r.bytesOfIdP["B"])
	}
	// A join that keeps everyone under their share is still recorded.
	r2 := newIdentities(time.Now)
	r2.maxBytes = 100_000
	for _, p := range []*person{small, other} {
		if err := r2.observe(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := r2.observe(join); err != nil {
		t.Errorf("a join within every share: %v", err)
	}
}
