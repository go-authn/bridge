package app

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func shareIDs(tag string, n int) []string {
	var ids []string
	for i := 0; i < n; i++ {
		ids = append(ids, fmt.Sprintf("%s-%d-%s", tag, i, strings.Repeat("x", 480)))
	}
	return ids
}

// sharesAddUp fails when the bytes of the institutions are not the bytes of
// the record, rounding included.
func sharesAddUp(t *testing.T, r *identities, what string) {
	t.Helper()
	sum := 0
	for _, v := range r.bytesOfIdP {
		sum += v
	}
	if sum < r.bytes || sum > r.bytes+len(r.idpsOf) {
		t.Errorf("%s: the institutions hold %d bytes, the record %d", what, sum, r.bytes)
	}
}

// A row two institutions hold keeps the institutions' bytes equal to the
// record's when it grows and when it is joined to another row.
func TestTheSharesOfASharedRowFollowItWhenItGrowsAndWhenItMerges(t *testing.T) {
	r := newIdentities(time.Now)
	base := shareIDs("shared", 10)
	if err := r.observe(&person{subject: "A!x", idp: "A", username: "x", ids: base}); err != nil {
		t.Fatal(err)
	}
	if err := r.observe(&person{subject: "B!x", idp: "B", username: "x", ids: base}); err != nil {
		t.Fatal(err)
	}
	sharesAddUp(t, r, "two institutions in one row")
	grown := append(append([]string{}, base...), shareIDs("more", 4)...)
	if err := r.observe(&person{subject: "A!x", idp: "A", username: "x", ids: grown}); err != nil {
		t.Fatal(err)
	}
	sharesAddUp(t, r, "the shared row grown")
	if err := r.observe(&person{subject: "A!y", idp: "A", username: "y", ids: shareIDs("alone", 6)}); err != nil {
		t.Fatal(err)
	}
	sharesAddUp(t, r, "a row of A beside it")
	join := &person{subject: "A!x", idp: "A", username: "x", ids: []string{grown[0], shareIDs("alone", 6)[0]}}
	if err := r.observe(join); err != nil {
		t.Fatal(err)
	}
	sharesAddUp(t, r, "the two rows joined")
	if len(r.size) != 1 {
		t.Fatalf("the rows did not join: %d rows", len(r.size))
	}
	if r.bytesOfIdP["A"] != r.bytesOfIdP["B"] && r.bytesOfIdP["A"] != r.bytesOfIdP["B"]+1 {
		t.Errorf("A holds %d and B %d of one row", r.bytesOfIdP["A"], r.bytesOfIdP["B"])
	}
}

// What a login adds to its institution is its part of the row, and what it
// replaces is taken off by the same part: at a share set to exactly that part
// the login is recorded, and one byte below it is refused.
func TestALoginIsHeldToItsPartOfASharedRowNotToTheWholeOfIt(t *testing.T) {
	base := shareIDs("shared", 10)
	grown := append(append([]string{}, base...), shareIDs("more", 4)...)
	scenario := func(maxBytes int) (error, bool) {
		r := newIdentities(time.Now)
		if err := r.observe(&person{subject: "A!x", idp: "A", username: "x", ids: base}); err != nil {
			return err, false
		}
		if err := r.observe(&person{subject: "B!x", idp: "B", username: "x", ids: base}); err != nil {
			return err, false
		}
		r.maxBytes = maxBytes
		return r.observe(&person{subject: "A!x", idp: "A", username: "x", ids: grown}), true
	}
	// The size the grown row has, read from a record with room.
	probe := newIdentities(time.Now)
	for _, p := range []*person{
		{subject: "A!x", idp: "A", username: "x", ids: grown},
		{subject: "B!x", idp: "B", username: "x", ids: grown},
	} {
		if err := probe.observe(p); err != nil {
			t.Fatal(err)
		}
	}
	part := idpShareOf(probe.bytes, 2)
	if part*2 < probe.bytes {
		t.Fatalf("the part %d of %d is not rounded up", part, probe.bytes)
	}
	if err, started := scenario(4 * part); err != nil || !started {
		t.Errorf("a login whose part of the row is exactly the share: %v", err)
	}
	if err, started := scenario(4*part - 4); !errors.Is(err, errIdentityIdPFull) || !started {
		t.Errorf("a login whose part of the row is over the share: %v, want %v", err, errIdentityIdPFull)
	}
}
