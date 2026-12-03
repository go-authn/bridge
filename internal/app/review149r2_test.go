// SPDX-License-Identifier: BSD-3-Clause

package app

// Round 2 of review A of go-authn/bridge#149 (head 5531e50).

import (
	"database/sql"
	"sync/atomic"
	"testing"
	"time"
)

func leaseExpiry(t *testing.T, tx *sql.Tx) int64 {
	t.Helper()
	var exp int64
	if err := tx.QueryRow(`SELECT expires FROM bridge_state WHERE kind = ? AND k = ?`, leaseKind, leaseKey).Scan(&exp); err != nil {
		t.Fatal(err)
	}
	return exp
}

// A6: MySQL counts CHANGED rows, so a fence that leaves the row as it was reads
// 0 there and refuses every registry write. What is asserted is the property
// that makes the count 1 on every driver: the fence's UPDATE changes the row,
// and does not drift (two fences give the original back).
func TestReviewA6_TheFenceAlwaysChangesTheLeaseRow(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	l := r.reg.lease
	tx, err := r.s.state.b.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	was := leaseExpiry(t, tx)
	for i := 0; i < 5; i++ {
		before := leaseExpiry(t, tx)
		if err := l.fence(tx); err != nil {
			t.Fatalf("fence %d: %v", i, err)
		}
		if after := leaseExpiry(t, tx); after == before {
			t.Fatalf("fence %d left the row as it was (%d): MySQL would count 0 rows changed and refuse the write", i, after)
		}
	}
	if err := l.fence(tx); err != nil { // the sixth: an even number of moves in all
		t.Fatal(err)
	}
	if got := leaseExpiry(t, tx); got != was {
		t.Errorf("the expiry drifted: %d, was %d after an even number of fences", got, was)
	}
	// A value that is not ours is still refused.
	l.mu.Lock()
	l.mine = []byte(`{"not":"ours"}`)
	l.mu.Unlock()
	if err := l.fence(tx); err != errLeaseLost {
		t.Errorf("a fence on a row that is not ours: %v, want errLeaseLost", err)
	}
}

// A7: fence read the value, released the lock, then wrote; a renew in between
// changed the value, the UPDATE matched nothing and a held lease was marked
// lost for good. The interleaving is forced through the hook: the renew starts
// while the fence is paused.
func TestReviewA7_ARenewDuringAFenceDoesNotLoseTheLease(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	l := r.reg.lease
	var tick atomic.Int64
	base := time.Now()
	l.mu.Lock()
	l.now = func() time.Time { return base.Add(time.Duration(tick.Add(1)) * time.Second) } // every beat differs
	l.mu.Unlock()
	paused, resume := make(chan struct{}), make(chan struct{})
	l.fenceHook = func() { close(paused); <-resume }
	defer func() { l.fenceHook = nil }()

	tx, err := r.s.state.b.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	fenced := make(chan error, 1)
	go func() { fenced <- l.fence(tx) }()
	<-paused
	renewed := make(chan error, 1)
	go func() { renewed <- l.renew() }()
	select {
	case <-renewed: // the renew got in: it changed the value under the fence
	case <-time.After(300 * time.Millisecond): // the renew waits for the fence
	}
	close(resume)
	if err := <-fenced; err != nil {
		t.Errorf("a renew that came during the fence made it fail: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// The renew that waited for the fence runs while the fenced transaction is
	// still open, so the database may be busy for it: an error to retry at the
	// next beat, which is not a loss.
	<-renewed
	if l.lost.Load() {
		t.Errorf("a lease that is held was marked lost for good")
	}
	if err := l.renew(); err != nil {
		t.Errorf("the lease cannot be renewed afterwards: %v", err)
	}
}
