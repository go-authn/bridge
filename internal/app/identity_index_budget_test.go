package app

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// A store holding more than the record's bounds is refused when it is indexed,
// before any merging, and a record within them is indexed as before.
func TestIndexRefusesAStoreBeyondTheBounds(t *testing.T) {
	fill := func(r *identities, n int) {
		later := time.Now().Add(time.Hour)
		for i := range n {
			row := identityRow{IDs: []string{fmt.Sprintf("id-%d", i)}}
			if err := r.rows.put(fmt.Sprintf("p-%d", i), row, later); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("rows", func(t *testing.T) {
		r := newIdentities(time.Now)
		r.maxRows = 3
		fill(r, 4)
		if err := r.index(); !errors.Is(err, errIdentityFull) {
			t.Fatalf("index of 4 rows at a bound of 3 = %v, want errIdentityFull", err)
		}
		if len(r.groups) != 0 {
			t.Fatalf("%d rows indexed by a refused index", len(r.groups))
		}
	})
	t.Run("bytes", func(t *testing.T) {
		r := newIdentities(time.Now)
		fill(r, 4)
		r.maxBytes = 3 * rowBytes(identityRow{IDs: []string{"id-0"}})
		if err := r.index(); !errors.Is(err, errIdentityFull) {
			t.Fatalf("index beyond the byte bound = %v, want errIdentityFull", err)
		}
	})
	t.Run("within", func(t *testing.T) {
		r := newIdentities(time.Now)
		r.maxRows = 4
		fill(r, 4)
		if err := r.index(); err != nil {
			t.Fatal(err)
		}
		if len(r.groups) != 4 {
			t.Fatalf("%d rows indexed, want 4", len(r.groups))
		}
	})
}

// The merge of rows that share identifiers does not repeat an identifier, and
// keeps usernames and IdPs apart from identifiers.
func TestUnionKeepsKindsApart(t *testing.T) {
	u := union(
		identityRow{IDs: []string{"x", "y"}, Names: []string{"x"}, IdPs: []string{"x"}},
		identityRow{IDs: []string{"y", "z"}, Names: []string{"x"}},
	)
	if len(u.IDs) != 3 || len(u.Names) != 1 || len(u.IdPs) != 1 {
		t.Fatalf("union = %+v, want 3 ids, 1 name, 1 idp", u)
	}
}
