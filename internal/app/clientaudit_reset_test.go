// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"os"
	"strings"
	"testing"
	"time"
)

// A chain removed whole, anchor included, on a registry that has changed, is a
// fault, not a fresh start: the chain restarts only by `audit-start`.

func (e *gateEnv) wipeChain() {
	e.genBase = 0 // the registry's changes count: the fixture's client is one

	rows, _, _ := e.reg.p.load(clientAuditKind, e.s.now())
	for k := range rows {
		e.reg.p.del(clientAuditKind, k)
	}
	e.reg.p.del(clientAuditHeadKind, auditHeadKey)
}

func TestAChainAndItsAnchorDeletedIsSeen(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	e.wipeChain()
	e.wantAlertAndRefusal("chain and anchor deleted")
	if ok, err := e.reg.audit.intact(); err != nil || ok {
		t.Fatalf("intact = %v, %v; want false", ok, err)
	}
}

func TestAChainAndItsAnchorDeletedIsSeenByAFreshProcess(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	e.wipeChain()
	reg2, err := openRegistry(e.s.cfg, e.s.state, func() time.Time { return e.s.now() }, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := reg2.audit.intact(); err != nil || ok {
		t.Fatalf("intact = %v, %v; want false", ok, err)
	}
	if err := reg2.audit.writable(); err == nil {
		t.Fatal("a registry with no chain over a changed registry is writable")
	}
}

func TestAuditStartRestartsAnEmptyChainOnce(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b")
	e.wipeChain()
	_, _, gen := e.reg.describe("")
	row := &auditRow{Admin: "ops", Action: "audit-start", Credential: "cli", Addr: "cli", Generation: gen}
	if err := e.reg.audit.startChain(row); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.reg.audit.intact(); err != nil || !ok {
		t.Fatalf("intact = %v, %v after audit-start", ok, err)
	}
	if err := e.reg.audit.writable(); err != nil {
		t.Fatalf("not writable after audit-start: %v", err)
	}
	if err := e.reg.audit.startChain(row); err == nil {
		t.Fatal("audit-start ran twice")
	}
}

func TestAuditStartRefusesOverARemainingRow(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b")
	e.reg.p.del(clientAuditHeadKind, auditHeadKey)
	_, _, gen := e.reg.describe("")
	if err := e.reg.audit.startChain(&auditRow{Admin: "ops", Action: "audit-start", Credential: "cli", Addr: "cli", Generation: gen}); err == nil {
		t.Fatal("audit-start over a remaining row")
	}
}

// The change is stored, its file is not: the audit row is written all the same.
func TestRecordCLIWritesTheRowWhenTheRegistryFileFails(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a")
	rowsBefore := e.auditRowCount()
	_, _, before := e.reg.describe("")
	// A change that moved the generation, then failed to write its file.
	if err := e.reg.setStatus(e.client, "ops", clientDisabled); err != nil {
		t.Fatal(err)
	}
	doErr := os.ErrPermission
	err := recordCLI(e.reg, before, doErr, "ops", "disable", "x", "n", "s", func() { t.Fatal("done called") })
	if err == nil || !strings.Contains(err.Error(), "permission") {
		t.Fatalf("err = %v", err)
	}
	if got := e.auditRowCount(); got <= rowsBefore {
		t.Fatalf("rows %d -> %d: no audit row for a change that was stored", rowsBefore, got)
	}
	// A failure before the generation moved writes nothing.
	_, _, now := e.reg.describe("")
	n := e.auditRowCount()
	if err := recordCLI(e.reg, now, doErr, "ops", "disable", "x", "n", "s", func() {}); err == nil {
		t.Fatal("no error")
	}
	if e.auditRowCount() != n {
		t.Fatal("a row was written for a change that did not happen")
	}
}

// The seen mark is MAC'd: a writer of the store cannot hide changes from an
// administrator by raising it, and a mark of ours still counts.
func TestAForgedSeenMarkHidesNothing(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b")
	n, last, _, err := e.reg.audit.unseen("bob")
	if err != nil || n == 0 {
		t.Fatalf("unseen = %d, %v", n, err)
	}
	if err := e.reg.p.put(clientAuditSeenKind, hashedAdmin("bob"), []byte("999"), registryExpiry); err != nil {
		t.Fatal(err)
	}
	if got, _, _, _ := e.reg.audit.unseen("bob"); got != n {
		t.Fatalf("a forged mark changed the count: %d -> %d", n, got)
	}
	if err := e.reg.audit.markSeen("bob", last); err != nil {
		t.Fatal(err)
	}
	if got, _, _, _ := e.reg.audit.unseen("bob"); got != 0 {
		t.Fatalf("a genuine mark did not count: %d", got)
	}
}

// The marks of the old chain do not hide the changes of the new one.
func TestAuditStartClearsTheSeenMarks(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	_, last, _, _ := e.reg.audit.unseen("bob")
	if err := e.reg.audit.markSeen("bob", last); err != nil {
		t.Fatal(err)
	}
	e.wipeChain()
	_, _, gen := e.reg.describe("")
	if err := e.reg.audit.startChain(&auditRow{Admin: "ops", Action: "audit-start", Credential: "cli", Addr: "cli", Generation: gen}); err != nil {
		t.Fatal(err)
	}
	e.genBase = 0
	e.mutations("d", "e")
	if n, _, _, err := e.reg.audit.unseen("bob"); err != nil || n != 3 { // the start record and the two changes
		t.Fatalf("unseen = %d, %v; want 3", n, err)
	}
}

// A chain removed between the gate's check and the write is not started by that write.
func TestAnAppendDoesNotStartAChainOverAChangedRegistry(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a")
	e.wipeChain()
	e.genBase = 0
	// The gate's check saw the chain (high is set), and it is gone at the write.
	if e.reg.audit.high == 0 {
		t.Fatal("the chain was not seen")
	}
	if err := e.reg.audit.append(&auditRow{Admin: "alice", Action: "probe", Credential: "x", Addr: "x"}); err == nil {
		t.Fatal("an append started a chain over a chain that was removed")
	}
	if e.auditRowCount() != 0 {
		t.Fatal("a row was written")
	}
}

// Two first changes on a registry whose audit has not started: the registry is
// ahead of the chain for both, and both records are stored.
func TestFirstChangesOnAnEmptyChainAreBothRecorded(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.wipeChain()
	e.reg.audit.high = 0
	// Both changes were made before either record: the registry is two
	// generations ahead of the chain.
	e.genBase = 0
	for _, st := range []string{clientDisabled, clientActive} {
		if err := e.reg.setStatus(e.client, "ops", st); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, g := e.reg.describe(""); g < 2 {
		t.Fatalf("generation = %d, want 2 or more", g)
	}
	counts := []int{}
	for i := 0; i < 2; i++ {
		if err := e.reg.audit.append(&auditRow{Admin: "alice", Action: "probe", Credential: "x", Addr: "x"}); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		counts = append(counts, e.auditRowCount())
	}
	if counts[0] < 1 || counts[1] != counts[0]+1 {
		t.Fatalf("row counts after each append = %v", counts)
	}
}
