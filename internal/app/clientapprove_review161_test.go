// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// The findings of the two CHANGES reviews of #161 (four eyes on a request):
// the requester is recorded once, the seven days hold without the sweep, a
// request nobody can approve ends, and expiry revokes like reject does.

// actAs runs one action by login, signed in with key, through begin and finish.
func (e *gateEnv) actAs(b bobGate, login, action, client string, params map[string]string) (int, string) {
	e.t.Helper()
	if params == nil {
		params = map[string]string{}
	}
	req := map[string]any{"action": action, "client": client, "params": params}
	st, h, ch := e.begin(b.sess, req)
	if st != http.StatusOK {
		return st, h
	}
	return e.finish(b.sess, b.key, login, h, ch, webauthntest.Options{}, nil)
}

// aliceSecondKey is alice, signed in with a second enrolled key.
func (e *gateEnv) aliceSecondKey() bobGate {
	e.t.Helper()
	k := e.keyOf("alice", yubikeyBio)
	return bobGate{sess: e.signedIn(k, "alice"), key: k}
}

func (e *gateEnv) renewLease() {
	e.t.Helper()
	if err := e.lease.renew(); err != nil {
		e.t.Fatal(err)
	}
}

// Review 2 finding 1 (fable): a second write on a pending row replaced
// UpdatedBy, the requester; alice, who made the request, then approved it with
// a second key of hers.
func TestAWriteOnAPendingRowDoesNotHandTheRequestBackToItsAuthor(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	_ = e.reg.requarantine(id, "cli:operator") // refused, or a no-op: never a new requester
	second := e.aliceSecondKey()
	if st, body := e.actAs(second, "alice", "approve", id, nil); st != http.StatusForbidden {
		t.Fatalf("alice approved her own request with a second key: %d %s", st, body)
	}
	if _, err := e.reg.lookup(id); err == nil {
		t.Error("the request alice made is served")
	}
	// A second key of the requester is refused for a request that came from an
	// enable too (the key is recorded on every request, not only a creation).
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("bob: %d %s", st, body)
	}
}

// Review 1 finding 1 (opus): the creator's key was refused on a request someone
// else made, so with two administrators a revived request could not be approved.
func TestTheCreatorApprovesARevivedRequestAnotherAdministratorMade(t *testing.T) {
	e := newActionsEnv(t)
	b := e.bob()
	st, body := e.actAs(b, "bob", "create", "", with(goodCreate(), "name", "Bobs"))
	if st != http.StatusOK {
		t.Fatalf("bob creates: %d %s", st, body)
	}
	id := ""
	for cid, rc := range e.reg.snap.Load().clients {
		if rc.row != nil && rc.row.CreatedBy == "bob" {
			id = cid
		}
	}
	if id == "" {
		t.Fatal("no client of bob")
	}
	e.must("approve", id, nil)                           // bob's create is pending; alice is the other administrator
	e.reg.ceiling.Accounts = []string{accountsFederated} // tightened
	e.must("disable", id, nil)
	if res := e.must("enable", id, nil); res["status"] != clientPending {
		t.Fatalf("%v", res)
	}
	if st, body := e.actAs(b, "bob", "approve", id, nil); st != http.StatusOK {
		t.Fatalf("the creator, another account than the requester, is refused: %d %s", st, body)
	}
	if _, err := e.reg.lookup(id); err != nil {
		t.Errorf("after the approval: %v", err)
	}
}

// The requester's own second key is refused on a request that came from an
// enable: the key is recorded on every request.
func TestTheKeyAnEnableWasMadeWithCannotApproveIt(t *testing.T) {
	e := newActionsEnv(t)
	id := e.makeActive(goodCreate())["id"].(string)
	e.must("disable", id, nil)
	e.reg.ceiling.Accounts = []string{accountsFederated}
	if res := e.must("enable", id, nil); res["status"] != clientPending {
		t.Fatalf("%v", res)
	}
	// bob approves with his own key: fine for him; for alice's second key, no.
	second := e.aliceSecondKey()
	if st, body := e.actAs(second, "alice", "approve", id, nil); st != http.StatusForbidden {
		t.Errorf("alice, another key: %d %s", st, body)
	}
}

// Review 1 finding 2, review 2 finding 2: the age is checked at approval, not by
// the sweep alone.
func TestARequestOlderThanSevenDaysCannotBeApprovedEvenWithoutASweep(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	e.advance(pendingLifetime + 24*time.Hour)
	e.renewLease()
	b := e.bob() // after the jump: the sessions of before may have lapsed
	if st, body := e.actBy(b, "approve", id); st == http.StatusOK {
		t.Fatalf("an eight-day-old request was approved: %d %s", st, body)
	}
	if _, err := e.reg.lookup(id); err == nil {
		t.Error("an expired request is served")
	}
}

// A request is ended by the sweep once nobody else than its requester is left to
// approve it (design decision on review 2 finding 3).
func TestARequestNobodyCanApproveAnyMoreEndsAtTheNextSweep(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	if n := e.s.sweepPendingClients(); n != 0 {
		t.Fatalf("%d ended with an approver in place", n)
	}
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true} // bob was removed
	rows0, _ := e.reg.audit.entries()
	if n := e.s.sweepPendingClients(); n != 1 {
		t.Fatalf("%d ended, want the orphaned request", n)
	}
	if e.reg.exists(id) {
		t.Error("the orphaned request is still there")
	}
	rows, _ := e.reg.audit.entries()
	if len(rows) != len(rows0)+1 {
		t.Fatalf("%d audit rows, want %d", len(rows), len(rows0)+1)
	}
	if a := rows[len(rows)-1]; a.Action != "expire" || a.Admin != sweepActor || a.Client != id {
		t.Errorf("the audit row: %+v", a)
	}
}

// Creation, and an enable that leaves the ceiling, answer 403 when no
// administrator other than the requester exists.
func TestAnEnableOutsideTheCeilingIsRefusedWithoutAnotherAdministrator(t *testing.T) {
	e := newActionsEnv(t)
	id := e.makeActive(goodCreate())["id"].(string)
	e.must("disable", id, nil)
	e.reg.ceiling.Accounts = []string{accountsFederated}
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	if st, body, _ := e.act("enable", id, nil); st != http.StatusForbidden {
		t.Errorf("%d %s", st, body)
	}
}

// Review 2 finding 4: expiry ends what reject ends.
func TestExpiryRevokesWhatTheClientHolds(t *testing.T) {
	e := newActionsEnv(t)
	b, err := e.reg.lookup(e.client)
	if err != nil {
		t.Fatal(err)
	}
	until := e.s.now().Add(30 * 24 * time.Hour)
	rt, family := token(), token()
	e.s.refresh.put(hashToken(rt), &refreshGrant{client: b, who: survivorPerson(), scopes: []string{"openid"}, family: family, until: until, created: e.s.now()}, until)
	e.s.families.put(family, []string{"j"}, until.Add(time.Hour))
	if err := e.reg.requarantine(e.client, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	e.advance(pendingLifetime + time.Minute)
	e.renewLease()
	if n := e.s.sweepPendingClients(); n != 1 {
		t.Fatalf("%d ended", n)
	}
	held := 0
	e.s.refresh.each(func(string, *refreshGrant) { held++ })
	if held != 0 {
		t.Errorf("%d refresh grants outlive the expiry", held)
	}
}

// Review 1 finding 6: ending a revived request disables the client, it does not
// tombstone it.
func TestRejectingARevivedRequestDisablesTheClient(t *testing.T) {
	e := newActionsEnv(t)
	id := e.makeActive(goodCreate())["id"].(string)
	e.must("disable", id, nil)
	e.reg.ceiling.Accounts = []string{accountsFederated}
	e.must("enable", id, nil)
	if st, body := e.actBy(e.bob(), "reject", id); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	if rc := e.reg.snap.Load().clients[id]; rc == nil || rc.row.Status != clientDisabled {
		t.Errorf("a rejected revived request: %+v, want a disabled row", rc)
	}
}

// Review 1 finding 3, review 2 finding 2: the first sweep is not an hour away.
func TestTheSweepRunsOnceAtStart(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	e.advance(pendingLifetime + time.Minute)
	e.renewLease()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.s.clientSweepLoop(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for e.reg.exists(id) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if e.reg.exists(id) {
		t.Error("the loop did not sweep at start")
	}
}
