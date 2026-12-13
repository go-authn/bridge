package app

import (
	"fmt"
	"testing"
	"time"
)

// The keys the guard-log throttle holds are bounded: a hostile institution
// cannot grow them, and a full table drops a log line, never a refusal.
func TestTheGuardLogThrottleKeysAreBounded(t *testing.T) {
	// A server of its own: a fixture's clock is read by its serving goroutines.
	cur := time.Now()
	f := struct{ s *server }{&server{now: func() time.Time { return cur }}}
	for i := 0; i < guardLogKeys; i++ {
		if !f.s.guardLogDue(fmt.Sprintf("idp%d", i)) {
			t.Fatalf("key %d was not due", i)
		}
	}
	if f.s.guardLogDue("one-more") {
		t.Error("a key past the bound was logged inside the window")
	}
	if f.s.guardLogDue("idp0") {
		t.Error("a key inside its window was logged again")
	}
	if n := len(f.s.guardLogged); n != guardLogKeys {
		t.Errorf("%d keys held, want %d", n, guardLogKeys)
	}
	cur = cur.Add(guardLogWindow)
	if !f.s.guardLogDue("one-more") {
		t.Error("after the window, an expired key is not made room for")
	}
	if n := len(f.s.guardLogged); n > guardLogKeys {
		t.Errorf("%d keys held, over the bound", n)
	}
}
