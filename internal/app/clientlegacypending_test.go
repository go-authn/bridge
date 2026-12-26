// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"testing"
	"time"
)

// legacyPendingRow makes a row pending as the release before requests were
// recorded did (requarantine, accept-rollback): the status and nothing else.
func legacyPendingRow(t *testing.T, e *gateEnv) string {
	t.Helper()
	id := e.makeActive(with(goodCreate(), "name", "Served before the upgrade"))["id"].(string)
	if _, err := e.reg.lookup(id); err != nil {
		t.Fatalf("not served before: %v", err)
	}
	if err := e.reg.change(id, "cli:operator", func(c *storedClient, _ time.Time) error {
		c.Status, c.ApprovedBy = clientPending, nil
		c.RequestedBy, c.RequestedWith, c.RequestedAt = "", "", 0
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// assertKeptDisabled says the row ended as a disabled client with its secret and
// redirects, never as a tombstone.
func assertKeptDisabled(t *testing.T, e *gateEnv, id string) {
	t.Helper()
	row := e.reg.snap.Load().clients[id].row
	if row.Status != clientDisabled {
		t.Fatalf("status = %s, want disabled", row.Status)
	}
	if row.SecretHash == "" || len(row.RedirectURIs) == 0 {
		t.Fatalf("a client that once served lost its secret or redirects: hash empty=%v redirects=%d", row.SecretHash == "", len(row.RedirectURIs))
	}
	if !e.reg.exists(id) {
		t.Fatal("row no longer exists")
	}
}

func TestSweepDisablesALegacyPendingRowNotDeletes(t *testing.T) {
	e := newActionsEnv(t)
	id := legacyPendingRow(t, e)
	e.advance(pendingLifetime + time.Minute)
	if err := e.lease.renew(); err != nil {
		t.Fatal(err)
	}
	if n := e.s.sweepPendingClients(); n != 1 {
		t.Fatalf("sweep ended %d, want 1", n)
	}
	assertKeptDisabled(t, e, id)
}

func TestRejectDisablesALegacyPendingRowNotDeletes(t *testing.T) {
	e := newActionsEnv(t)
	id := legacyPendingRow(t, e)
	if st, body := e.actBy(e.bob(), "reject", id); st != 200 {
		t.Fatalf("reject status = %d %q", st, body)
	}
	assertKeptDisabled(t, e, id)
}
