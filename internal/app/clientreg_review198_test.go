// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"testing"
)

// Review of #198: an enable that turns a never-approved row into a request must
// not lift the creator's exclusion. alice creates, the row is forced disabled,
// bob enables it: alice, who created it, may not be the one to approve it.
func TestTheCreatorCannotApproveANeverApprovedClientAnotherAdministratorEnabled(t *testing.T) {
	e := newActionsEnv(t)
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
	if st := e.statusOf(t, id); st != clientPending {
		t.Errorf("a refused approval changed the row to %s", st)
	}
	if row := e.reg.snap.Load().clients[id].row; row.ApprovedBy != nil {
		t.Errorf("approved_by = %v", *row.ApprovedBy)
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

// A client that was approved once and left the ceiling keeps the old rule: its
// creator is not excluded, as for any revived request.
func TestAnApprovedClientThatLeftTheCeilingIsNotCreatorBound(t *testing.T) {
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
}
