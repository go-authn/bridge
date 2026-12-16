// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Refusals of the approval of a pending client that no other test held, one
// test for each: delete the refusal and the test fails.

func rowStatus161(e *gateEnv, id string) string {
	e.t.Helper()
	rc := e.reg.snap.Load().clients[id]
	if rc == nil || rc.row == nil {
		return ""
	}
	return rc.row.Status
}

// A configuration with no local accounts has no administrator to approve.
func TestNoLocalAccountsMeansNoOtherAdministrator(t *testing.T) {
	e := newActionsEnv(t)
	e.s.cfg.Local = nil
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("hasOtherAdmin with no local accounts panicked: %v", r)
		}
	}()
	if e.s.hasOtherAdmin("cli:operator") {
		t.Error("an administrator other than the requester, with no local accounts")
	}
}

// The requester is the one recorded on the transition into pending, not the one
// who wrote the row last.
func TestTheRecordedRequesterWinsOverTheLastWriter(t *testing.T) {
	c := &storedClient{RequestedBy: "carol", UpdatedBy: "dave"}
	if got := c.requester(); got != "carol" {
		t.Errorf("the requester is %q, want carol", got)
	}
	// A row written before the field existed falls back to the last write.
	if got := (&storedClient{UpdatedBy: "dave"}).requester(); got != "dave" {
		t.Errorf("the fallback: %q", got)
	}
}

func TestTheRecordedClockWinsOverTheLastWrite(t *testing.T) {
	c := &storedClient{RequestedAt: 1000, UpdatedAt: 5000}
	if got := c.requestedAt().Unix(); got != 1000 {
		t.Errorf("the request is from %v, want 1000", got)
	}
	if got := (&storedClient{UpdatedAt: 5000}).requestedAt().Unix(); got != 5000 {
		t.Errorf("the fallback: %v", got)
	}
}

// The key a request was made with cannot approve it, whoever holds it.
func TestTheKeyOfTheRequestCannotApproveItEvenForAnotherLogin(t *testing.T) {
	c := &storedClient{Revived: true, RequestedBy: "alice", RequestedWith: "key-1", CreatedBy: "alice"}
	if err := checkOtherThanRequester(c, "bob", "key-1"); !errors.Is(err, errSelfApproval) {
		t.Errorf("another login, the requester's key: %v", err)
	}
	if err := checkOtherThanRequester(c, "bob", "key-2"); err != nil {
		t.Errorf("another login, another key: %v", err)
	}
}

// A request never approved is also the creator's: the key the client was created
// with is refused too, unless the row was revived.
func TestTheCreationKeyCannotApproveARequestNeverApproved(t *testing.T) {
	mk := func(revived bool) *storedClient {
		c := &storedClient{Revived: revived, RequestedBy: "alice", RequestedWith: "key-1", CreatedBy: "carol"}
		c.CreatedWith = &struct {
			Credential string `json:"credential"`
			AAGUID     string `json:"aaguid"`
		}{Credential: "key-9"}
		return c
	}
	if err := checkOtherThanRequester(mk(false), "bob", "key-9"); !errors.Is(err, errSelfApproval) {
		t.Errorf("the creation key on a request never approved: %v", err)
	}
	if err := checkOtherThanRequester(mk(true), "bob", "key-9"); err != nil {
		t.Errorf("the creation key on a revived request: %v", err)
	}
}

// pendingRow161 is a pending client of alice whose stored row is damaged by fn,
// as a file edited by hand would be: the writer's own validation cannot make
// such a row, so the snapshot's row is changed in place.
func (e *gateEnv) pendingRow161(fn func(c *storedClient)) string {
	e.t.Helper()
	id := e.pendingClient()
	fn(e.reg.snap.Load().clients[id].row)
	return id
}

// The policy rules are checked at approval, not only at creation (design 5.2).
// The writer's validation refuses the same row afterwards with another message,
// so the message says which refusal answered.
func TestApprovalChecksTheAccountsOfTheRow(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingRow161(func(c *storedClient) { c.Accounts = []string{"nonsense"} })
	err := e.reg.approveIf(id, "bob", "", nil)
	if err == nil || !strings.Contains(err.Error(), "is not") {
		t.Errorf("a row with unknown accounts: %v", err)
	}
	if got := rowStatus161(e, id); got != clientPending {
		t.Errorf("the row is %q after the refusal", got)
	}
}

func TestApprovalChecksTheRedirectsOfTheRow(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingRow161(func(c *storedClient) {
		c.RedirectURIs = []string{"https://app.example.org/cb", "https://app.example.org/cb"}
	})
	err := e.reg.approveIf(id, "bob", "", nil)
	if err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("a row with a redirect twice: %v", err)
	}
	if got := rowStatus161(e, id); got != clientPending {
		t.Errorf("the row is %q after the refusal", got)
	}
}

// Ending a request touches a pending row only: an active client is never
// tombstoned by it.
func TestEndingARequestRefusesAClientThatIsNotPending(t *testing.T) {
	e := newActionsEnv(t)
	id := e.must("create", "", goodCreate())["id"].(string)
	tomb, err := e.reg.endPending(id, "bob", "", nil, false, nil)
	if !errors.Is(err, errNotPending) || tomb {
		t.Errorf("an active client: tombstone %v, %v", tomb, err)
	}
	if got := rowStatus161(e, id); got != clientActive {
		t.Errorf("the row is %q after the refusal", got)
	}
}

// due is judged on the row under the lock: a row that is not due is left alone.
func TestEndingARequestRefusesARowThatIsNotDue(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	tomb, err := e.reg.endPending(id, "bob", "", nil, false, func(*storedClient, time.Time) bool { return false })
	if !errors.Is(err, errNotDue) || tomb {
		t.Errorf("a row not due: tombstone %v, %v", tomb, err)
	}
	if got := rowStatus161(e, id); got != clientPending {
		t.Errorf("the row is %q after the refusal", got)
	}
}

// With no client registry, or one with no ceiling, the sweep ends nothing.
func TestTheSweepDoesNothingWithoutARegistryOrACeiling(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	e.advance(pendingLifetime + time.Minute)
	e.renewLease()
	ceiling := e.reg.ceiling
	e.reg.ceiling = nil
	if n := e.s.sweepPendingClients(); n != 0 {
		t.Errorf("%d ended with no ceiling", n)
	}
	// Not a failed sweep either: the guard answers before the registry is asked.
	if got := e.s.counters.get("bridge_client_request_expiry_failures_total")[""]; got != 0 {
		t.Errorf("%d expiry failures counted with no ceiling", got)
	}
	e.reg.ceiling = ceiling
	if !e.reg.exists(id) {
		t.Fatal("the request is gone")
	}
	reg := e.s.clients
	e.s.clients = nil
	defer func() {
		e.s.clients = reg
		if r := recover(); r != nil {
			t.Errorf("the sweep with no registry panicked: %v", r)
		}
	}()
	if n := e.s.sweepPendingClients(); n != 0 {
		t.Errorf("%d ended with no registry", n)
	}
}
