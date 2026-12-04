// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"strings"
	"testing"

	"github.com/go-authn/webauthn/webauthntest"
)

// Adversarial review of PR #150 (head 549b8ef8): each test states what the
// gate promises and fails where the head does not keep it.

// R1. clientgate.go:383-384 says "the administrator and the action are judged
// again, with the registry as it is now". Only the administrator and the
// action's NAME are: the client begin validated is not looked at again.
func TestReview150AClientDeletedAfterBeginIsNotActedOn(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	// Another administrator deletes the client while the key is being touched.
	if err := e.reg.remove(e.client, "bob"); err != nil {
		t.Fatal(err)
	}
	if e.s.clients.exists(e.client) {
		t.Fatal("the client is still there")
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st == http.StatusOK || e.ranCount() != 0 {
		t.Errorf("an action ran on a client deleted since begin: %d %s, ran %d", st, body, e.ranCount())
	}
}

// R2. finish reads the passkey record, verifies, then writes the WHOLE record
// back (clientgate.go:345 and :380). A key removed in between -- by its owner
// from another session, or by the operator's offline command, which is how a
// lost key is cut off -- is written back, and the action runs with it.
func TestReview150AKeyRemovedDuringFinishIsNotWrittenBack(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	key := passkeyKey(e.alice.ID)
	e.s.gateFault = func(p string) error {
		if p == "passkey" { // right after the read of clientgate.go:345
			if _, err := e.s.passkeys.removePasskey("alice", key); err != nil {
				t.Errorf("removing: %v", err)
			}
		}
		return nil
	}
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.gateFault = nil
	// refused by the check of the write itself (401), not by a later layer.
	if st != http.StatusUnauthorized {
		t.Errorf("a key removed mid-verification: status %d, want 401 from touchPasskey", st)
	}
	if _, found, err := e.s.passkeys.passkey(key); err != nil || found {
		t.Errorf("a removed key is back in the store after finish (found %v, err %v)", found, err)
	}
	if st == http.StatusOK || e.ranCount() != 0 {
		t.Errorf("an action ran on a key removed before it was verified: %d, ran %d", st, e.ranCount())
	}
}

// R3. The gate's ceremonies share one evicting table with the ceremonies
// anybody may start without a session (/account/stepup/begin, the login page).
// What that table holds at its bound is pushed out by the next anonymous begin.
func TestReview150AnonymousCeremoniesDoNotEvictAPendingAction(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	// What accountStepUpBegin does for a caller with no session, maxPending times.
	for i := 0; i < maxPending; i++ {
		if _, err := e.s.startCeremony(&ceremony{challenge: []byte{1}, purpose: purposeStepUp}); err != nil {
			t.Fatalf("anonymous ceremony %d: %v", i, err)
		}
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusOK || e.ranCount() != 1 {
		t.Errorf("the administrator's pending action was evicted by anonymous ceremonies: %d %s", st, body)
	}
}

// R4. The audit line "client: <admin> <action> ..." and the client_action
// counter are written BEFORE the action runs (clientgate.go:397-400): an action
// that refuses is in the audit as one that was performed.
func TestReview150AnActionThatFailsIsNotAuditedAsDone(t *testing.T) {
	e := newGateEnv(t)
	e.s.clientActs["fail"] = &clientActionSpec{Run: func(s *server, in *gatedAction) (any, *actionError) {
		return nil, &actionError{http.StatusConflict, "no, because"}
	}}
	st, h, ch := e.begin(e.sess, map[string]any{"action": "fail"})
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	if st, _ := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusConflict {
		t.Fatalf("finish: %d", st)
	}
	for _, line := range strings.Split(e.log(), "\n") {
		if strings.Contains(line, "account: audit: client: alice fail") && !strings.Contains(line, "refus") && !strings.Contains(line, "fail:") && !strings.Contains(line, "failed") {
			t.Errorf("a refused action is audited like a performed one, with nothing saying it failed: %q", line)
		}
	}
}
