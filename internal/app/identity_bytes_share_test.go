// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// One institution cannot fill the bytes of the record, as it cannot fill the
// rows: rows of the largest size, then rows of the smallest, never take more
// than a quarter of the bound, and another institution is still recorded.
func TestOneInstitutionCannotFillTheBytesOfTheRecord(t *testing.T) {
	r := newIdentities(time.Now)
	r.maxBytes = 400_000
	fat := func(n int) *person {
		p := &person{subject: fmt.Sprintf("A!s%d", n), idp: "A", username: fmt.Sprintf("u%d", n)}
		for i := 0; i < 20; i++ {
			p.ids = append(p.ids, fmt.Sprintf("A!%d-%d-%s", n, i, strings.Repeat("x", 480)))
		}
		return p
	}
	var err error
	for n := 0; n < 1000 && err == nil; n++ {
		err = r.observe(fat(n))
	}
	if !errors.Is(err, errIdentityIdPFull) {
		t.Fatalf("institution A, fat rows: %v, want %v", err, errIdentityIdPFull)
	}
	// A tops its share up with rows of the smallest size.
	for n := 0; n < 100000; n++ {
		if err = r.observe(&person{subject: fmt.Sprintf("A!t%d", n), idp: "A"}); err != nil {
			break
		}
	}
	if !errors.Is(err, errIdentityIdPFull) {
		t.Fatalf("institution A, small rows: %v, want %v", err, errIdentityIdPFull)
	}
	if r.bytes > r.maxBytes/4 {
		t.Errorf("A holds %d bytes, over its share of %d", r.bytes, r.maxBytes/4)
	}
	if r.bytes < r.maxBytes/4-200 { // refused only when the next row would not fit
		t.Errorf("A holds %d bytes, well under its share of %d", r.bytes, r.maxBytes/4)
	}
	if err := r.observe(&person{subject: "B!new", username: "new", idp: "B"}); err != nil {
		t.Errorf("a new person at B, with the record's bytes left: %v", err)
	}
	// What A already holds is still recognised, and a person it knows may still
	// be recorded under the same identifiers.
	if err := r.observe(fat(0)); err != nil {
		t.Errorf("a login of A already recorded: %v", err)
	}
}

// Rows an institution already holds are replaced, not added to, when one login
// joins them: near its share, a merge that frees what it replaces is recorded,
// and the institution's byte count afterwards is that of the merged row alone.
func TestAMergeOfRowsOfOneInstitutionIsHeldToWhatItAddsNotToWhatItReplaces(t *testing.T) {
	r := newIdentities(time.Now)
	r.maxBytes = 100_000 // a share of 25,000
	fat := func(tag string) *person {
		p := &person{subject: "A!" + tag, idp: "A", username: tag}
		for i := 0; i < 20; i++ {
			p.ids = append(p.ids, fmt.Sprintf("A!%s-%d-%s", tag, i, strings.Repeat("x", 480)))
		}
		return p
	}
	x, y := fat("x"), fat("y")
	for _, p := range []*person{x, y} {
		if err := r.observe(p); err != nil {
			t.Fatalf("a row of %d bytes, to be under the share: %v", r.bytes, err)
		}
	}
	before := r.bytesOfIdP["A"]
	if before < r.maxBytes/4/2 || before > r.maxBytes/4 {
		t.Fatalf("A holds %d bytes before the merge: the test needs it near its share of %d", before, r.maxBytes/4)
	}
	// One person, with an identifier of each row: the two rows become one.
	join := &person{subject: "A!x", idp: "A", username: "x", ids: []string{x.ids[0], y.ids[0]}}
	if err := r.observe(join); err != nil {
		t.Fatalf("a merge that replaces two rows of A with one of the same size: %v", err)
	}
	after := r.bytesOfIdP["A"]
	if after > before+200 || after < before-200 {
		t.Errorf("A holds %d bytes after the merge, %d before: the replaced rows were not taken off", after, before)
	}
	if r.bytes != after {
		t.Errorf("the record holds %d bytes, A alone %d", r.bytes, after)
	}
	// A row that is gone leaves no entry of its institutions behind.
	if len(r.idpsOf) != len(r.size) {
		t.Errorf("%d rows hold institutions, %d rows are held", len(r.idpsOf), len(r.size))
	}
}

// A row two institutions hold is charged to them in parts, not in full to each:
// the bytes of the institutions add up to the bytes of the record.
func TestARowOfTwoInstitutionsIsChargedToThemInParts(t *testing.T) {
	r := newIdentities(time.Now)
	a := &person{subject: "A!x", idp: "A", username: "x"}
	for i := 0; i < 10; i++ {
		a.ids = append(a.ids, fmt.Sprintf("shared-%d-%s", i, strings.Repeat("x", 480)))
	}
	if err := r.observe(a); err != nil {
		t.Fatal(err)
	}
	b := &person{subject: "B!x", idp: "B", username: "x", ids: a.ids}
	if err := r.observe(b); err != nil {
		t.Fatal(err)
	}
	if got := len(r.idpsOf); got != 1 || len(r.size) != 1 {
		t.Fatalf("the two logins did not meet in one row: %d rows hold institutions, %d are held", got, len(r.size))
	}
	sum := r.bytesOfIdP["A"] + r.bytesOfIdP["B"]
	if sum < r.bytes || sum > r.bytes+1 {
		t.Errorf("A holds %d and B %d of the %d bytes of the record", r.bytesOfIdP["A"], r.bytesOfIdP["B"], r.bytes)
	}
}
