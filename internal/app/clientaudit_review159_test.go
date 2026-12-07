// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// The review findings of PR 159 (design 6.4, 6.5): the chain is anchored, an
// edited tail is never written over, a change whose audit record cannot be
// stored is not silent, and the limit and the banner fail closed.

func (e *gateEnv) mutations(names ...string) {
	e.t.Helper()
	for _, n := range names {
		if st, body := e.mutate(n); st != http.StatusOK {
			e.t.Fatal(st, body)
		}
	}
}

func (e *gateEnv) brokenCount() (rows, broken int) {
	e.t.Helper()
	es, err := e.reg.audit.entries()
	if err != nil {
		e.t.Fatal(err)
	}
	for _, x := range es {
		if x.Broken != "" {
			broken++
		}
	}
	return len(es), broken
}

// wantAlertAndRefusal checks that a chain which lost something is shown as
// broken on the page, and that the next mutation is refused before it runs.
func (e *gateEnv) wantAlertAndRefusal(what string) {
	e.t.Helper()
	if _, broken := e.brokenCount(); broken == 0 {
		e.t.Errorf("%s: the chain reads as sound", what)
	}
	if st, body := e.get("/account/clients/"+e.client, e.sess); st != http.StatusOK || !strings.Contains(body, `role="alert"`) {
		e.t.Errorf("%s: the page shows no alert: %d", what, st)
	}
	ran := e.ranCount()
	failures := e.s.counters.get("bridge_client_audit_failures_total")[""]
	if st, body := e.mutate("after"); st != http.StatusServiceUnavailable || !strings.Contains(body, "audit") {
		e.t.Errorf("%s: the next mutation: %d %s", what, st, body)
	}
	if e.ranCount() != ran {
		e.t.Errorf("%s: the action ran over a chain that cannot be extended", what)
	}
	if e.s.counters.get("bridge_client_audit_failures_total")[""] != failures+1 {
		e.t.Errorf("%s: the refusal is not counted", what)
	}
}

func TestADeletedFirstRowOfTheChainIsSeen(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	e.reg.p.del(clientAuditKind, auditSeqKey(1))
	e.wantAlertAndRefusal("first row")
}

func TestADeletedLastRowOfTheChainIsSeen(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c", "d", "e")
	e.reg.p.del(clientAuditKind, auditSeqKey(5))
	e.reg.p.del(clientAuditKind, auditSeqKey(4))
	e.wantAlertAndRefusal("last rows")
}

func TestAWholeChainDeletedIsSeen(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	for i := uint64(1); i <= 3; i++ {
		e.reg.p.del(clientAuditKind, auditSeqKey(i))
	}
	e.wantAlertAndRefusal("whole chain")
}

func TestAnAnchorThatIsMissingOrChangedIsSeen(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b")
	rows, _, _ := e.reg.p.load(clientAuditHeadKind, e.s.now())
	if len(rows) != 1 {
		t.Fatalf("%d anchors", len(rows))
	}
	e.reg.p.del(clientAuditHeadKind, auditHeadKey)
	e.wantAlertAndRefusal("anchor deleted")
	for _, raw := range rows {
		changed := strings.Replace(string(raw), `"seq":2`, `"seq":1`, 1)
		if changed == string(raw) {
			t.Fatal("the anchor was not changed")
		}
		if err := e.reg.p.put(clientAuditHeadKind, auditHeadKey, []byte(changed), registryExpiry); err != nil {
			t.Fatal(err)
		}
	}
	e.wantAlertAndRefusal("anchor changed")
}

// An edited newest row fails its MAC; the next append must not take its sequence
// number from the edited text, nor write over an older row.
func TestAnEditedLastRowIsNeverWrittenOver(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c", "d")
	rows, _, _ := e.reg.p.load(clientAuditKind, e.s.now())
	before := map[string]string{}
	for k, v := range rows {
		before[k] = string(v)
	}
	changed := strings.Replace(before[auditSeqKey(4)], `"seq":4`, `"seq":1`, 1)
	if changed == before[auditSeqKey(4)] {
		t.Fatal("the row was not changed")
	}
	if err := e.reg.p.put(clientAuditKind, auditSeqKey(4), []byte(changed), registryExpiry); err != nil {
		t.Fatal(err)
	}
	before[auditSeqKey(4)] = changed
	es, _ := e.reg.audit.entries()
	if last := es[len(es)-1]; last.Broken == "" || last.Seq != 4 {
		t.Errorf("the edited row: seq %d broken %q (its place is its key)", last.Seq, last.Broken)
	}
	e.wantAlertAndRefusal("edited last row")
	rows, _, _ = e.reg.p.load(clientAuditKind, e.s.now())
	if len(rows) != len(before) {
		t.Errorf("%d rows, was %d", len(rows), len(before))
	}
	for k, v := range rows {
		if string(v) != before[k] {
			t.Errorf("row %s was written over", k)
		}
	}
	if !strings.Contains(e.log(), "audit") {
		t.Errorf("no log:\n%s", e.log())
	}
}

func TestTheOldestRowsPrunedAreNotAGap(t *testing.T) {
	old := maxAuditRows
	maxAuditRows = 3
	t.Cleanup(func() { maxAuditRows = old })
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c", "d", "e")
	es, err := e.reg.audit.entries()
	if err != nil || len(es) != 3 || es[0].Seq != 3 || es[2].Seq != 5 {
		t.Fatalf("%v %+v", err, es)
	}
	for _, x := range es {
		if x.Broken != "" {
			t.Errorf("seq %d: %s", x.Seq, x.Broken)
		}
	}
	// And a row removed at the old end is still a gap.
	e.reg.p.del(clientAuditKind, auditSeqKey(3))
	e.wantAlertAndRefusal("pruned chain, oldest removed")
}

// A change whose audit record cannot be stored does not stand silently: the
// acting administrator gets an error, not a 200 with a warning.
func TestAChangeWhoseAuditRecordCannotBeStoredIsAnError(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	st, h, ch := e.begin(e.sess, e.probeReq("m"))
	if st != http.StatusOK {
		t.Fatal(st, h)
	}
	e.s.state.fail = func(kind, k string) error {
		if kind == clientAuditKind {
			return errors.New("disk")
		}
		return nil
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.state.fail = nil
	if st != http.StatusInternalServerError || !strings.Contains(body, "audit record could not be stored") || !strings.Contains(body, "was made") {
		t.Errorf("%d %s", st, body)
	}
	if e.s.counters.get("bridge_client_audit_failures_total")[""] != 1 {
		t.Error("the failure is not counted")
	}
	if !strings.Contains(e.log(), "could not be stored") {
		t.Errorf("the log does not say so:\n%s", e.log())
	}
}

func TestAnUnreadableUnseenCountShowsAWarningNotNothing(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	bs := e.signedIn(e.keyOf("bob", yubikeyBio), "bob")
	e.mutations("a")
	e.poison(clientAuditSeenKind)
	st, body := e.get("/account/clients", bs)
	if st != http.StatusOK || !strings.Contains(body, `id="clients-warnings"`) || !strings.Contains(body, "other administrators") {
		t.Errorf("%d\n%s", st, body)
	}
}

func TestARateLimitRowThatDoesNotDecodeRefuses(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	key := "cm-" + hashedAdmin("alice")
	if err := e.reg.p.put(ratelimitKind, key, []byte("not json"), e.s.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if over, err := e.reg.audit.over("alice"); err == nil || over {
		t.Errorf("over: %v %v", over, err)
	}
	if ok, err := e.reg.audit.take("alice"); err == nil || ok {
		t.Errorf("take: %v %v", ok, err)
	}
	st, body, _ := e.begin(e.sess, e.probeReq("x"))
	if st != http.StatusServiceUnavailable || strings.Contains(body, "too many") || !strings.Contains(body, "limit") {
		t.Errorf("begin: %d %s", st, body)
	}
	if e.ranCount() != 0 {
		t.Error("an action ran")
	}
}

func TestAFinishRefusedForTheLimitSaysSoAndOneForTheStoreDoesNot(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	st, h, ch := e.begin(e.sess, e.probeReq("x"))
	if st != http.StatusOK {
		t.Fatal(st, h)
	}
	e.s.state.fail = func(kind, k string) error {
		if kind == ratelimitKind {
			return errors.New("disk")
		}
		return nil
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.state.fail = nil
	if st != http.StatusServiceUnavailable || strings.Contains(body, "too many") || e.ranCount() != 0 {
		t.Errorf("%d %s, ran %d", st, body, e.ranCount())
	}
}

// What a row says is the client as it was when the action was confirmed, not as
// the action left it, and its scopes are quoted in the log.
func TestTheAuditRowDescribesTheClientBeforeTheMutation(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.s.clientActs["rename"] = &clientActionSpec{Client: true, Run: func(s *server, in *gatedAction) (any, *actionError) {
		err := e.reg.change(in.Client, in.Admin, func(c *storedClient, _ time.Time) error {
			c.Name = "Renamed"
			return nil
		})
		if err != nil {
			return nil, &actionError{http.StatusInternalServerError, err.Error()}
		}
		return nil, nil
	}}
	st, h, ch := e.begin(e.sess, map[string]any{"action": "rename", "client": e.client})
	if st != http.StatusOK {
		t.Fatal(st, h)
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Fatal(st, body)
	}
	es, _ := e.reg.audit.entries()
	if len(es) != 1 || es[0].Name != "Lab notebook" {
		t.Errorf("%+v", es)
	}
	if !strings.Contains(e.log(), `scopes="openid"`) {
		t.Errorf("the scopes are not quoted:\n%s", e.log())
	}
}
