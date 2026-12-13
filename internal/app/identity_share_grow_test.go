package app

import (
	"testing"
	"time"
)

// An institution that holds a row of its own keeps what that row costs it
// when a row it shares with another grows: only its part of the shared row is
// taken off and put back.
func TestTheGrowthOfASharedRowLeavesTheOtherRowsOfAnInstitutionCounted(t *testing.T) {
	r := newIdentities(time.Now)
	own := shareIDs("own", 8)
	base := shareIDs("shared", 10)
	for _, p := range []*person{
		{subject: "A!own", idp: "A", username: "own", ids: own},
		{subject: "A!x", idp: "A", username: "x", ids: base},
		{subject: "B!x", idp: "B", username: "x", ids: base},
	} {
		if err := r.observe(p); err != nil {
			t.Fatal(err)
		}
	}
	sharesAddUp(t, r, "before the growth")
	before := r.bytesOfIdP["A"]
	grown := append(append([]string{}, base...), shareIDs("more", 4)...)
	if err := r.observe(&person{subject: "A!x", idp: "A", username: "x", ids: grown}); err != nil {
		t.Fatal(err)
	}
	sharesAddUp(t, r, "after the growth")
	if r.bytesOfIdP["A"] <= before {
		t.Errorf("A holds %d bytes after the growth of its shared row, %d before", r.bytesOfIdP["A"], before)
	}
	if r.bytesOfIdP["A"] < r.bytesOfIdP["B"]+rowBytes(identityRow{IDs: own}) {
		t.Errorf("A holds %d bytes, B %d: A's own row is missing", r.bytesOfIdP["A"], r.bytesOfIdP["B"])
	}
}
