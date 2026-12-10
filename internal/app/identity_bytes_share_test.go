// SPDX-License-Identifier: BSD-3-Clause

package app

import (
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
	if err != errIdentityIdPFull {
		t.Fatalf("institution A, fat rows: %v, want %v", err, errIdentityIdPFull)
	}
	// A tops its share up with rows of the smallest size.
	for n := 0; n < 100000; n++ {
		if err = r.observe(&person{subject: fmt.Sprintf("A!t%d", n), idp: "A"}); err != nil {
			break
		}
	}
	if err != errIdentityIdPFull {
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
