// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"strings"
	"testing"
)

// creatorBoundRequest is a client alice created, no second administrator ever
// approved, and bob asked to enable: carol alone may approve it.
func (e *gateEnv) creatorBoundRequest(t *testing.T) (id string, bob, carol bobGate) {
	t.Helper()
	bob, carol = e.bob(), e.carol()
	id = e.must("create", "", goodCreate())["id"].(string)
	e.forceStatus(t, id, clientDisabled)
	if st, body := e.actBy(bob, "enable", id); st != http.StatusOK {
		t.Fatalf("bob enables: %d %s", st, body)
	}
	if st := e.statusOf(t, id); st != clientPending {
		t.Fatalf("after bob's enable: %s, want pending", st)
	}
	return id, bob, carol
}

// The page offers the approval to whom the gate would accept it from: neither
// the requester nor the creator of a client nobody else ever approved.
func TestTheApprovalIsOfferedOnlyToWhomTheGateAccepts(t *testing.T) {
	e := newActionsEnv(t)
	id, bob, carol := e.creatorBoundRequest(t)
	for _, c := range []struct {
		who  string
		sess *accountSess
		want bool
	}{{"the creator", e.sess, false}, {"the requester", bob.sess, false}, {"a third administrator", carol.sess, true}} {
		st, body := e.get("/account/clients/"+id, c.sess)
		if st != http.StatusOK {
			t.Fatalf("%s: %d", c.who, st)
		}
		for _, action := range []string{"approve", "reject"} {
			if got := strings.Contains(body, `data-action="`+action+`"`); got != c.want {
				t.Errorf("%s: %s offered = %v, want %v", c.who, action, got, c.want)
			}
		}
	}
}

// A creator-bound request whose only possible approver is gone ends at the next
// sweep, though an administrator other than its requester (the creator) remains.
func TestACreatorBoundRequestNobodyCanApproveEndsAtTheNextSweep(t *testing.T) {
	e := newActionsEnv(t)
	id, _, _ := e.creatorBoundRequest(t)
	if n := e.s.sweepPendingClients(); n != 0 {
		t.Fatalf("%d ended with an approver in place", n)
	}
	delete(e.s.cfg.Local.adminSet, "carol")
	if n := e.s.sweepPendingClients(); n != 1 {
		t.Fatalf("%d ended, want the request nobody can approve", n)
	}
	if st := e.statusOf(t, id); st != clientDisabled {
		t.Errorf("the ended request left %s, want disabled", st)
	}
}

// The creator of a client a second administrator approved once is an approver of
// a later request, so with the requester it is enough.
func TestTheCreatorOfAnApprovedClientIsAnApprover(t *testing.T) {
	s := &server{cfg: &config{Local: &localBlock{adminSet: map[string]bool{"alice": true, "bob": true}}}}
	c := &storedClient{CreatedBy: "alice", Revived: true, RequestedBy: "bob"}
	if !s.hasApprover(c) {
		t.Error("alice may approve what bob asked for a client approved before")
	}
	c.NeverApproved = true
	if s.hasApprover(c) {
		t.Error("alice created it and nobody approved it: no approver is left")
	}
}

// A provider without a local block has no administrator, so no approver.
func TestHasApproverWithoutALocalBlock(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("hasApprover with no local block panicked: %v", r)
		}
	}()
	s := &server{cfg: &config{}}
	if s.hasApprover(&storedClient{CreatedBy: "alice"}) {
		t.Error("an approver with no local block")
	}
}
