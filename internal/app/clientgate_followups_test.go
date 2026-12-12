// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/go-authn/webauthn/webauthntest"
)

// bridge#150 round 3 deferrals (6b, first PR): each test below fails on the
// code of v0.46.0.

// A stale assertion never LOWERS the stored signature counter. The row is moved
// ahead while the assertion is being verified (another assertion of the same
// key landed); finish refuses, nothing runs, and the counter stays where it is.
func TestAStaleAssertionDoesNotLowerTheSignatureCounter(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	key := passkeyKey(e.alice.ID)
	const ahead = 1048576
	e.s.gateFault = func(p string) error {
		if p == "passkey" { // right after finish read the row
			cur, ok, err := e.s.passkeys.passkey(key)
			if err != nil || !ok {
				t.Errorf("reading: %v %v", ok, err)
				return nil
			}
			cur.SignCount = ahead
			if err := e.s.passkeys.savePasskey(cur); err != nil {
				t.Errorf("moving the counter: %v", err)
			}
		}
		return nil
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.gateFault = nil
	got, ok, err := e.s.passkeys.passkey(key)
	if err != nil || !ok {
		t.Fatalf("reading after finish: %v %v", ok, err)
	}
	if got.SignCount != ahead {
		t.Errorf("the counter is %d after a stale assertion, want it left at %d", got.SignCount, ahead)
	}
	if st != http.StatusUnauthorized || e.ranCount() != 0 {
		t.Errorf("a stale assertion: %d %s, ran %d", st, body, e.ranCount())
	}
	if !strings.Contains(e.log(), "counter of the key moved") {
		t.Errorf("no audit line for the refusal:\n%s", e.log())
	}
}

// touchPasskey itself: the row's counter must be the one verified against.
func TestTouchPasskeyRefusesACounterThatMoved(t *testing.T) {
	e := newGateEnv(t)
	key := passkeyKey(e.alice.ID)
	rec, _, err := e.s.passkeys.passkey(key)
	if err != nil {
		t.Fatal(err)
	}
	was := rec.SignCount
	rec.SignCount = was + 5
	if still, err := e.s.passkeys.touchPasskey(rec, was+1); err != errCounterMoved || !still {
		t.Errorf("verified against another counter: %v %v", still, err)
	}
	got, _, _ := e.s.passkeys.passkey(key)
	if got.SignCount != was {
		t.Errorf("the row was written: %d, want %d", got.SignCount, was)
	}
	if still, err := e.s.passkeys.touchPasskey(rec, was); err != nil || !still {
		t.Errorf("verified against the counter held: %v %v", still, err)
	}
}

// A refused begin leaves the administrator's earlier prompt alone. Here the
// administrator's places are taken by ceremonies this begin cannot replace, so
// the begin is refused; the earlier prompt of the same action must still finish.
func TestARefusedBeginKeepsTheEarlierPrompt(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("first"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	for i := 0; i < maxPendingActionsPerAdmin; i++ {
		c := &ceremony{login: "alice"}
		if err := e.s.actions.put(fmt.Sprintf("other%d", i), c, e.s.now().Add(ceremonyTTL)); err != nil {
			t.Fatal(err)
		}
	}
	if st, body, _ := e.begin(e.sess, e.probeReq("second")); st != http.StatusServiceUnavailable {
		t.Fatalf("a begin past the bound: %d %s", st, body)
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusOK || e.ranCount() != 1 {
		t.Errorf("the earlier prompt after a refused begin: %d %s, ran %d", st, body, e.ranCount())
	}
}

// With the shared table full, a begin that REPLACES the administrator's own
// prompt is accepted (it takes the place that one held) and the old handle dies.
func TestABeginOnAFullTableReplacesItsOwnPrompt(t *testing.T) {
	e := newGateEnv(t)
	st, h1, ch1 := e.begin(e.sess, e.probeReq("first"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h1)
	}
	for i := 0; e.s.actions.count() < maxPendingActions; i++ {
		if err := e.s.actions.put(fmt.Sprintf("k%d", i), &ceremony{login: fmt.Sprintf("o%d", i)}, e.s.now().Add(ceremonyTTL)); err != nil {
			t.Fatal(err)
		}
	}
	st, h2, ch2 := e.begin(e.sess, e.probeReq("second"))
	if st != http.StatusOK {
		t.Fatalf("a replacing begin on a full table: %d %s", st, h2)
	}
	if n := e.s.actions.count(); n != maxPendingActions {
		t.Errorf("the table holds %d, want %d", n, maxPendingActions)
	}
	if st, _ := e.finish(e.sess, e.alice, "alice", h1, ch1, webauthntest.Options{}, nil); st == http.StatusOK {
		t.Error("the replaced prompt finished")
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h2, ch2, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Errorf("the replacing prompt: %d %s", st, body)
	}
}

// A prompt is replaced only by one for the same action AND the same client: the
// same action on another client is a place of its own.
func TestTheSameActionOnAnotherClientIsAnotherPrompt(t *testing.T) {
	e := newGateEnv(t)
	other, _, err := e.reg.create(newClientIn{Name: "Second notebook", Auth: "none", RedirectURIs: []string{"https://app.example.org/cb2"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	_, _, e.genBase = e.reg.describe("") // made before the audit's life, like the first
	st, h1, ch1 := e.begin(e.sess, e.probeReq("a"))
	if st != http.StatusOK {
		t.Fatal(st, h1)
	}
	req := e.probeReq("b")
	req["client"] = other.ID
	st, h2, ch2 := e.begin(e.sess, req)
	if st != http.StatusOK {
		t.Fatal(st, h2)
	}
	if n := e.s.actions.count(); n != 2 {
		t.Errorf("the table holds %d, want 2", n)
	}
	for i, p := range []struct {
		h  string
		ch []byte
	}{{h1, ch1}, {h2, ch2}} {
		if st, body := e.finish(e.sess, e.alice, "alice", p.h, p.ch, webauthntest.Options{}, nil); st != http.StatusOK {
			t.Errorf("prompt %d: %d %s", i, st, body)
		}
	}
	if e.ranCount() != 2 {
		t.Errorf("ran %d, want 2", e.ranCount())
	}
}

// Configured IDs the portal cannot link to are refused at load.
func TestAConfiguredIDTheListingCannotLinkToIsRefused(t *testing.T) {
	for id, bad := range map[string]bool{
		".": true, "..": true, strings.Repeat("a", clientIDMax): false, strings.Repeat("a", clientIDMax+1): true,
		"...": false, ".a": false, "a.": false,
	} {
		if err := checkReservedID(id); (err != nil) != bad {
			t.Errorf("%.20q (%d bytes): %v, want refused = %v", id, len(id), err, bad)
		}
	}
}

// vIs: the exact-bytes comparison of a conditional write. MySQL compares TEXT by
// collation, so there it is CAST(? AS BINARY); the others already compare bytes.
func TestTheConditionalWriteComparesBytesOnMySQL(t *testing.T) {
	for driver, want := range map[string]string{
		"mysql": "v = CAST(? AS BINARY)", "sqlite": "v = ?", "postgres": "v = $3",
	} {
		b := &stateBlock{Driver: driver}
		if got := b.vIs(3); got != strings.Replace(want, "?", b.arg(3), 1) {
			t.Errorf("%s: %q", driver, got)
		}
	}
}
