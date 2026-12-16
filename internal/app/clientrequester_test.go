// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import "testing"

// The requester is written on the transition into pending and by nothing else.
func TestTheRequesterIsRecordedOnEveryTransitionIntoPending(t *testing.T) {
	e := newActionsEnv(t)
	other := e.must("create", "", with(goodCreate(), "name", "Other"))["id"].(string)
	id := e.must("create", "", goodCreate())["id"].(string)
	e.must("disable", id, nil)
	e.reg.ceiling.Accounts = []string{accountsFederated}
	e.must("enable", id, nil)
	row := e.reg.snap.Load().clients[id].row
	if row.RequestedBy != "alice" || row.RequestedWith == "" || row.RequestedAt == 0 {
		t.Fatalf("an enable: %+v", row)
	}
	at := row.RequestedAt
	// A second request on a pending row is refused, and moves nothing.
	if err := e.reg.requarantine(id, "cli:operator"); err == nil {
		t.Error("requarantine of a pending row")
	}
	if row := e.reg.snap.Load().clients[id].row; row.RequestedBy != "alice" || row.RequestedAt != at {
		t.Errorf("after a second request: %+v", row)
	}
	// The CLI's requarantine and a rollback record their actor.
	if err := e.reg.requarantine(other, "cli:operator"); err != nil {
		t.Fatal(err)
	}
	if row := e.reg.snap.Load().clients[other].row; row.RequestedBy != "cli:operator" || row.RequestedAt == 0 {
		t.Errorf("a requarantine: %+v", row)
	}
}
