package app

import (
	"fmt"
	"testing"
	"time"
)

// Rows that chain through shared identifiers (row i shares one with row i+1)
// are one person, and are merged in time linear in what the store holds.
func TestIndexMergesAChainOfRowsInLinearTime(t *testing.T) {
	const n = 20000
	r := newIdentities(time.Now)
	r.maxRows = n + 1
	r.maxBytes = 1 << 30
	later := time.Now().Add(time.Hour)
	for i := range n {
		row := identityRow{IDs: []string{fmt.Sprintf("id-%d", i), fmt.Sprintf("id-%d", i+1)}}
		if err := r.rows.put(fmt.Sprintf("p-%06d", i), row, later); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	if err := r.index(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("indexing a chain of %d rows took %v", n, d)
	}
	if len(r.groups) != 1 {
		t.Fatalf("%d groups, want 1", len(r.groups))
	}
	for _, keys := range r.groups {
		if len(keys) != n+1 {
			t.Fatalf("%d lookup keys in the merged row, want %d", len(keys), n+1)
		}
	}
}

// A store that holds a merged row beside the stale rows it was merged from (a
// crash between the write and the removals) is indexed, not refused, even when
// it holds more than the record's bounds: the next index repairs it.
func TestIndexRepairsAStoreHoldingStaleRows(t *testing.T) {
	r := newIdentities(time.Now)
	r.maxRows = 2
	later := time.Now().Add(time.Hour)
	put := func(k string, ids ...string) {
		if err := r.rows.put(k, identityRow{IDs: ids}, later); err != nil {
			t.Fatal(err)
		}
	}
	put("p-0", "a", "b", "c")
	put("p-1", "a")
	put("p-2", "b")
	put("p-3", "c")
	if err := r.index(); err != nil {
		t.Fatalf("index = %v, want nil", err)
	}
	if len(r.groups) != 1 {
		t.Fatalf("%d groups, want 1", len(r.groups))
	}
	// The store itself is repaired: the stale rows are gone, the smallest key stays.
	r.rows.mu.Lock()
	defer r.rows.mu.Unlock()
	if _, ok := r.rows.m["p-0"]; !ok || len(r.rows.m) != 1 {
		t.Fatalf("the store holds %d rows, want only p-0", len(r.rows.m))
	}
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
