// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"os"
	"testing"
	"time"
)

// carol is a third administrator, signed in with her own attested key.
func (e *gateEnv) carol() bobGate {
	e.t.Helper()
	e.s.cfg.Local.adminSet["carol"] = true
	k := e.keyOf("carol", yubikeyBio)
	return bobGate{sess: e.signedIn(k, "carol"), key: k}
}

// legacyCreatorApproved makes a row an earlier build stored with its creator as
// the approver: no second administrator ever saw it.
func (e *gateEnv) legacyCreatorApproved(t *testing.T, status string) string {
	t.Helper()
	id := e.must("create", "", goodCreate())["id"].(string)
	if err := e.reg.change(id, "test", func(c *storedClient, _ time.Time) error {
		self := c.CreatedBy
		c.Status, c.ApprovedBy = status, &self
		c.Revived, c.NeverApproved = false, false
		c.RequestedBy, c.RequestedWith, c.RequestedAt = "", "", 0
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// Review of #198: an enable that turns a never-approved row into a request must
// not lift the creator's exclusion. alice creates, the row is forced disabled,
// bob enables it: alice, who created it, may not be the one to approve it, and
// a third administrator may.
func TestTheCreatorCannotApproveANeverApprovedClientAnotherAdministratorEnabled(t *testing.T) {
	e := newActionsEnv(t)
	carol := e.carol()
	id := e.must("create", "", goodCreate())["id"].(string)
	e.forceStatus(t, id, clientDisabled)
	if st, body := e.actBy(e.bob(), "enable", id); st != http.StatusOK {
		t.Fatalf("bob enables: %d %s", st, body)
	}
	if st := e.statusOf(t, id); st != clientPending {
		t.Fatalf("after bob's enable: %s, want pending", st)
	}
	if st, body, _ := e.act("approve", id, nil); st == http.StatusOK {
		t.Fatalf("the creator approved a client only it ever approved: %s", body)
	}
	if row := e.reg.snap.Load().clients[id].row; row.ApprovedBy != nil {
		t.Errorf("approved_by = %v", *row.ApprovedBy)
	}
	if st, body := e.actAs(carol, "carol", "approve", id, nil); st != http.StatusOK {
		t.Fatalf("a third administrator: %d %s", st, body)
	}
}

// With only the creator and the requester, a request on a never-approved row
// could never be approved or rejected: the enable is refused up front.
func TestAnotherAdministratorCannotEnableANeverApprovedClientNobodyCouldApprove(t *testing.T) {
	e := newActionsEnv(t)
	id := e.must("create", "", goodCreate())["id"].(string)
	e.forceStatus(t, id, clientDisabled)
	if st, body := e.actBy(e.bob(), "enable", id); st != http.StatusForbidden {
		t.Fatalf("bob enables with no third administrator: %d %s, want 403", st, body)
	}
	if st := e.statusOf(t, id); st != clientDisabled {
		t.Errorf("a refused enable left %s", st)
	}
	// The creator itself may ask: bob then approves.
	if res := e.must("enable", id, nil); res["status"] != clientPending {
		t.Fatalf("%v", res)
	}
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("bob approves the creator's request: %d %s", st, body)
	}
}

// Ending the request of an enabled never-approved row disables it: the row is
// not tombstoned, and the enable into pending records WithinCeiling.
func TestRejectingAnEnabledNeverApprovedClientLeavesItDisabled(t *testing.T) {
	e := newActionsEnv(t)
	id := e.must("create", "", goodCreate())["id"].(string)
	e.forceStatus(t, id, clientDisabled)
	if res := e.must("enable", id, nil); res["status"] != clientPending {
		t.Fatalf("%v", res)
	}
	if row := e.reg.snap.Load().clients[id].row; !row.WithinCeiling {
		t.Errorf("within_ceiling not recorded for a client inside the ceiling: %+v", row)
	}
	if st, body := e.actBy(e.bob(), "reject", id); st != http.StatusOK {
		t.Fatalf("reject: %d %s", st, body)
	}
	if st := e.statusOf(t, id); st != clientDisabled {
		t.Errorf("a rejected enable left %s, want disabled", st)
	}
	if row := e.reg.snap.Load().clients[id].row; row.NeverApproved || row.Revived {
		t.Errorf("flags kept after the request ended: %+v", row)
	}
}

// A row an earlier build stored as active with its creator as the approver was
// never seen by a second administrator: after a disable, another
// administrator's enable must not let the creator approve it back.
func TestACreatorsOwnApprovalDoesNotRestoreAClientOnEnable(t *testing.T) {
	e := newActionsEnv(t)
	carol := e.carol()
	id := e.legacyCreatorApproved(t, clientDisabled)
	if st, body := e.actBy(e.bob(), "enable", id); st != http.StatusOK {
		t.Fatalf("bob enables: %d %s", st, body)
	}
	if st := e.statusOf(t, id); st != clientPending {
		t.Fatalf("the enable restored the creator's own approval: %s", st)
	}
	if st, body, _ := e.act("approve", id, nil); st == http.StatusOK {
		t.Fatalf("the creator approved it (bob asked, so only the creator rule refuses): %s", body)
	}
	if st, body := e.actAs(carol, "carol", "approve", id, nil); st != http.StatusOK {
		t.Fatalf("a third administrator: %d %s", st, body)
	}
}

// approvedByAnother decides NeverApproved on enable: a legacy creator-approved
// row is creator bound, a row bob approved is not. Forcing the function either
// way breaks one half.
func TestAnApprovedClientThatLeftTheCeilingIsNotCreatorBound(t *testing.T) {
	t.Run("approved by another", func(t *testing.T) {
		e := newActionsEnv(t)
		id := e.makeActive(goodCreate())["id"].(string)
		e.must("disable", id, nil)
		was := e.reg.ceiling.Accounts
		e.reg.ceiling.Accounts = []string{accountsFederated}
		defer func() { e.reg.ceiling.Accounts = was }()
		if st, body := e.actBy(e.bob(), "enable", id); st != http.StatusOK {
			t.Fatalf("%d %s", st, body)
		}
		if row := e.reg.snap.Load().clients[id].row; row.NeverApproved {
			t.Errorf("a once-approved row is marked never approved: %+v", row)
		}
		if st, body, _ := e.act("approve", id, nil); st != http.StatusOK {
			t.Errorf("the creator of a once-approved client: %d %s", st, body)
		}
	})
	t.Run("approved by its creator", func(t *testing.T) {
		e := newActionsEnv(t)
		e.carol()
		id := e.legacyCreatorApproved(t, clientDisabled)
		if st, body := e.actBy(e.bob(), "enable", id); st != http.StatusOK {
			t.Fatalf("%d %s", st, body)
		}
		if row := e.reg.snap.Load().clients[id].row; !row.NeverApproved {
			t.Errorf("a creator-approved row is not marked never approved: %+v", row)
		}
	})
}

// Putting a creator-approved row back to pending from the command line keeps
// the creator out of the approval, as for a row never approved.
func TestRequarantineOfACreatorApprovedRowKeepsTheCreatorOut(t *testing.T) {
	e := newActionsEnv(t)
	id := e.legacyCreatorApproved(t, clientActive)
	if err := e.reg.requarantine(id, "cli:root"); err != nil {
		t.Fatal(err)
	}
	e.genBase++
	if row := e.reg.snap.Load().clients[id].row; !row.NeverApproved {
		t.Fatalf("not marked never approved: %+v", row)
	}
	if st, body, _ := e.act("approve", id, nil); st == http.StatusOK {
		t.Fatalf("the creator approved the row put back to pending: %s", body)
	}
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("a second administrator: %d %s", st, body)
	}
}

// The same for a rollback the administrator accepts: every client becomes
// pending, and a row only its creator approved stays creator bound.
func TestAcceptRollbackOfACreatorApprovedRowKeepsTheCreatorOut(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Rolled app", "client_secret_basic")
	other, _ := r.newClient(t, "Approved app", "client_secret_basic")
	if err := r.reg.change(c.ID, "test", func(row *storedClient, _ time.Time) error {
		self := row.CreatedBy
		row.ApprovedBy = &self
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(r.s.cfg.registryFilePath()); err != nil {
		t.Fatal(err)
	}
	reg, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	r.lease.release()
	l, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.release()
	if err := reg.begin(l); err != nil {
		t.Fatal(err)
	}
	if err := reg.acceptRollback("cli:test"); err != nil {
		t.Fatal(err)
	}
	if row := reg.snap.Load().clients[c.ID].row; !row.NeverApproved || !row.Revived || row.ApprovedBy != nil {
		t.Errorf("creator-approved row after the rollback: %+v", row)
	}
	if row := reg.snap.Load().clients[other.ID].row; row.NeverApproved {
		t.Errorf("a row another administrator approved is creator bound: %+v", row)
	}
}

// The loader keeps an out-of-ceiling client as approved only when ANOTHER
// administrator approved it: a legacy row its creator approved alone loads
// pending and outside.
func TestTheLoaderDoesNotTrustACreatorsOwnApprovalOutsideTheCeiling(t *testing.T) {
	km := testKm(t)
	mk := func(id, approver string) *storedClient {
		c := goodClient(id)
		c.RedirectURIs = []string{"https://evil.example.net/cb"}
		c.WithinCeiling = false
		c.ApprovedBy = &approver
		return c
	}
	res := loadIn(t, km, rowsOf(t, km, mk(idA, "alice"), mk(idB, "bob")), 1, rbFile(t, km, 0, nil))
	if len(res.Quarantined) != 0 {
		t.Fatalf("%+v", res.Quarantined)
	}
	if c := res.byID(idA); c == nil || c.Effective != clientPending || !c.Outside {
		t.Errorf("creator-approved outside the ceiling: %+v", c)
	}
	if c := res.byID(idB); c == nil || c.Effective != clientActive || c.Outside {
		t.Errorf("approved by another outside the ceiling: %+v", c)
	}
}

// hasAdminOtherThan counts neither of the two named logins, and a provider
// without a local block has no administrator at all.
func TestHasAdminOtherThan(t *testing.T) {
	s := &server{cfg: &config{}}
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("a provider without a local block panicked: %v", r)
		}
	}()
	if s.hasAdminOtherThan("alice", "bob") {
		t.Error("an administrator with no local block")
	}
	s.cfg.Local = &localBlock{adminSet: map[string]bool{"alice": true, "bob": true}}
	if s.hasAdminOtherThan("alice", "bob") {
		t.Error("the two named logins counted")
	}
	s.cfg.Local.adminSet["carol"] = true
	if !s.hasAdminOtherThan("alice", "bob") {
		t.Error("a third administrator not found")
	}
}
