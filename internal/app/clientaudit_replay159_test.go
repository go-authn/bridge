// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// The second review of PR 159: an earlier signed anchor put back with the newest
// rows removed, an unparsable key, the list page, a limit of one row, and the
// offline commands, which now leave a row.

// touchAction is a gated action that changes the registry (it flips the client's
// status), so that the registry generation moves with every row.
func (e *gateEnv) touchAction() {
	flips := 0
	e.s.clientActs["touch"] = &clientActionSpec{Client: true, Params: map[string]int{"note": 16}, Run: func(s *server, in *gatedAction) (any, *actionError) {
		next := clientDisabled
		if flips%2 == 1 {
			next = clientActive
		}
		flips++
		if err := s.clients.setStatus(in.Client, in.Admin, next); err != nil {
			return nil, &actionError{status: http.StatusInternalServerError, msg: err.Error()}
		}
		return nil, nil
	}}
}

func (e *gateEnv) touch(note string) {
	e.t.Helper()
	req := map[string]any{"action": "touch", "client": e.client, "params": map[string]string{"note": note}}
	st, h, ch := e.begin(e.sess, req)
	if st != http.StatusOK {
		e.t.Fatal(st, h)
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusOK {
		e.t.Fatal(st, body)
	}
}

// The probe of the review: an earlier anchor back, the newest rows removed, in
// the same process.
func TestAReplayedEarlierAnchorWithTheNewestRowsRemovedIsSeen(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	heads, _, err := e.reg.p.load(clientAuditHeadKind, e.s.now())
	if err != nil || len(heads) != 1 {
		t.Fatalf("%v, %d anchors", err, len(heads))
	}
	old := append([]byte(nil), heads[auditHeadKey]...)
	e.mutations("d", "e")
	if err := e.reg.p.put(clientAuditHeadKind, auditHeadKey, old, registryExpiry); err != nil {
		t.Fatal(err)
	}
	e.reg.p.del(clientAuditKind, auditSeqKey(5))
	e.reg.p.del(clientAuditKind, auditSeqKey(4))
	e.wantAlertAndRefusal("a replayed anchor")
}

// After a restart the process remembers no anchor: the registry generation, which
// the newest rows recorded, says the chain stops short.
func TestAReplayAfterARestartIsSeenByTheRegistryGeneration(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.touchAction()
	e.touch("a")
	e.touch("b")
	e.touch("c")
	heads, _, err := e.reg.p.load(clientAuditHeadKind, e.s.now())
	if err != nil || len(heads) != 1 {
		t.Fatalf("%v, %d anchors", err, len(heads))
	}
	old := append([]byte(nil), heads[auditHeadKey]...)
	e.touch("d")
	e.touch("e")
	if err := e.reg.p.put(clientAuditHeadKind, auditHeadKey, old, registryExpiry); err != nil {
		t.Fatal(err)
	}
	e.reg.p.del(clientAuditKind, auditSeqKey(5))
	e.reg.p.del(clientAuditKind, auditSeqKey(4))

	reg2, err := openRegistry(e.s.cfg, e.s.state, func() time.Time { return e.s.now() }, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	es, err := reg2.audit.entries()
	if err != nil {
		t.Fatal(err)
	}
	broken := 0
	for _, x := range es {
		if x.Broken != "" {
			broken++
		}
	}
	if broken == 0 {
		t.Error("a fresh process reads a chain without its two newest records as sound")
	}
	if err := reg2.audit.writable(); err == nil {
		t.Error("a chain behind the registry is still written to")
	}
}

// A row whose key does not parse has no place: its Seq is not believed, so it
// cannot move the seen mark.
func TestAnUnparsableKeyRowDoesNotMoveTheSeenMark(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b")
	rows, _, err := e.reg.p.load(clientAuditKind, e.s.now())
	if err != nil {
		t.Fatal(err)
	}
	// A row that claims a far newer sequence number under a key that is no number.
	var forged auditRow
	if err := json.Unmarshal(rows[auditSeqKey(2)], &forged); err != nil {
		t.Fatal(err)
	}
	forged.Seq = 99
	raw, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.reg.p.put(clientAuditKind, "not-a-number", raw, registryExpiry); err != nil {
		t.Fatal(err)
	}
	es, err := e.reg.audit.entries()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range es {
		if x.Broken != "" && x.Seq != 0 && x.Seq > 2 {
			t.Errorf("an unparsable key carries the sequence %d", x.Seq)
		}
		if x.Broken != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("the unparsable key is not reported")
	}
	if _, last, broke, err := e.reg.audit.unseen("bob"); err != nil || !broke || last > 2 {
		t.Errorf("unseen: last %d broken %v %v", last, broke, err)
	}
	e.get("/account/clients", e.sess)
	if v, err := e.reg.audit.seen("alice"); err != nil || v > 2 {
		t.Errorf("the seen mark moved to %d (%v)", v, err)
	}
}

// The list page, not only the client's page, shows a broken chain.
func TestTheListPageShowsABrokenChain(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	e.reg.p.del(clientAuditKind, auditSeqKey(2))
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK || !strings.Contains(body, `id="clients-chainbroken"`) {
		t.Errorf("the list page shows no alert: %d", st)
	}
}

// A limit of one row keeps one row and does not index past the end.
func TestALimitOfOneRowDoesNotPanic(t *testing.T) {
	old := maxAuditRows
	maxAuditRows = 1
	t.Cleanup(func() { maxAuditRows = old })
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	if rows, broken := e.brokenCount(); rows != 1 || broken != 0 {
		t.Errorf("%d rows, %d broken", rows, broken)
	}
}

// The offline commands leave a row, by "cli:<user>".
func TestTheOfflineCommandsLeaveAuditRows(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Cmd app", "client_secret_basic")
	run := func(args ...string) error {
		var out, errb bytes.Buffer
		cmd := newClientsCmd(func() []string { return []string{r.cfgFile} })
		cmd.SetOut(&out)
		cmd.SetErr(&errb)
		cmd.SetArgs(args)
		return cmd.Execute()
	}
	old := clientsConfig
	t.Cleanup(func() { clientsConfig = old })
	clientsConfig = func([]string, bool) (*config, error) {
		cp := *r.s.cfg
		st := *r.s.cfg.State
		if err := st.check(); err != nil {
			return nil, err
		}
		cp.State = &st
		return &cp, nil
	}
	r.lease.release()
	if err := run("audit-start"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"disable", c.ID}, {"requarantine", c.ID}, {"accept-rollback"}, {"delete", c.ID}} {
		if args[0] == "accept-rollback" {
			// A registry that lost its file is a rollback.
			if err := os.Remove(r.s.cfg.registryFilePath()); err != nil {
				t.Fatal(err)
			}
		}
		if err := run(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	es, err := r.reg.audit.entries()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, x := range es {
		if !strings.HasPrefix(x.Admin, "cli:") {
			t.Errorf("row %d by %q", x.Seq, x.Admin)
		}
		got[x.Action] = true
	}
	for _, want := range []string{"disable", "requarantine", "accept-rollback", "delete"} {
		if !got[want] {
			t.Errorf("no audit row for %s: %v", want, got)
		}
	}
}
