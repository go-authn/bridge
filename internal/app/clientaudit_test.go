// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// Client registration step 6 part (b) (design 6.4, 6.5): the audit chain, the
// rate limit, the notices, max_clients and the conditional writes.

// mutate runs one probe action of alice through the gate and returns the
// finish answer.
func (e *gateEnv) mutate(note string) (int, string) {
	e.t.Helper()
	st, h, ch := e.begin(e.sess, e.probeReq(note))
	if st != http.StatusOK {
		return st, h
	}
	return e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
}

// onlyAliceAndBob makes carol (no address) no administrator, so that every other
// administrator can be told.
func (e *gateEnv) onlyAliceAndBob() {
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true, "bob": true}
}

func TestAMutationLeavesAChainedAuditRow(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	for i, note := range []string{"one", "two"} {
		if st, body := e.mutate(note); st != http.StatusOK {
			t.Fatalf("mutation %d: %d %s", i, st, body)
		}
	}
	es, err := e.reg.audit.entries()
	if err != nil || len(es) != 2 {
		t.Fatalf("%d rows, %v", len(es), err)
	}
	a, b := es[0], es[1]
	if a.Seq != 1 || b.Seq != 2 || a.Prev != "" || b.Prev != a.MAC || a.Broken != "" || b.Broken != "" {
		t.Errorf("the chain: %+v %+v", a, b)
	}
	_, _, gen := e.reg.describe(e.client)
	if b.Admin != "alice" || b.Action != "probe" || b.Client != e.client || b.Name != "Lab notebook" || b.Scopes != "openid" ||
		b.AAGUID != yubikeyBio || b.Credential == "" || b.Addr == "" || b.Generation != gen || len(b.Digest) != 64 || a.Digest == b.Digest {
		t.Errorf("the second row: %+v (generation now %d)", b, gen)
	}
	want := `name="Lab notebook" scopes=openid with credential ` + b.Credential + ` aaguid ` + yubikeyBio
	if !strings.Contains(e.log(), "audit: client: alice probe") || !strings.Contains(e.log(), want) || !strings.Contains(e.log(), "generation ") {
		t.Errorf("the log line:\n%s", e.log())
	}
}

func TestTheAuditChainShowsADeletedRowAndAChangedOne(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	for _, n := range []string{"a", "b", "c", "d"} {
		if st, body := e.mutate(n); st != http.StatusOK {
			t.Fatal(st, body)
		}
	}
	broken := func() map[uint64]string {
		es, err := e.reg.audit.entries()
		if err != nil {
			t.Fatal(err)
		}
		m := map[uint64]string{}
		for _, x := range es {
			if x.Broken != "" {
				m[x.Seq] = x.Broken
			}
		}
		return m
	}
	if m := broken(); len(m) != 0 {
		t.Fatalf("a good chain reads as broken: %v", m)
	}
	// A row deleted: the one after it says so.
	e.reg.p.del(clientAuditKind, auditSeqKey(2))
	if m := broken(); len(m) != 1 || m[3] == "" {
		t.Errorf("a deleted row: %v", m)
	}
	// A row changed (a stolen database, another MAC key): its own MAC fails.
	rows, _, _ := e.reg.p.load(clientAuditKind, e.s.now())
	changed := strings.Replace(string(rows[auditSeqKey(4)]), `"admin":"alice"`, `"admin":"bob"`, 1)
	if err := e.reg.p.put(clientAuditKind, auditSeqKey(4), []byte(changed), registryExpiry); err != nil {
		t.Fatal(err)
	}
	if m := broken(); m[4] == "" || m[3] == "" {
		t.Errorf("a changed row: %v", m)
	}
	// The page says so, rather than hiding it.
	st, body := e.get("/account/clients/"+e.client, e.sess)
	if st != http.StatusOK || !strings.Contains(body, `role="alert"`) {
		t.Errorf("the client page of a broken chain: %d\n%s", st, body)
	}
}

func TestTheHistoryOfAClientIsOnItsPage(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	if st, body := e.mutate("x"); st != http.StatusOK {
		t.Fatal(st, body)
	}
	st, body := e.get("/account/clients/"+e.client, e.sess)
	if st != http.StatusOK || !strings.Contains(body, `id="client-history"`) || !strings.Contains(body, "alice") || !strings.Contains(body, "probe") {
		t.Errorf("%d\n%s", st, body)
	}
	if strings.Contains(body, `role="alert"`) {
		t.Errorf("a good chain is shown as broken:\n%s", body)
	}
}

func TestAnAdministratorMakesAtMostTheLimitInAnHour(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	old := clientMutationsPerHour
	clientMutationsPerHour = 2
	t.Cleanup(func() { clientMutationsPerHour = old })
	for i := 0; i < 2; i++ {
		if st, body := e.mutate("m"); st != http.StatusOK {
			t.Fatalf("mutation %d: %d %s", i, st, body)
		}
	}
	if st, body, _ := e.begin(e.sess, e.probeReq("third")); st != http.StatusTooManyRequests {
		t.Fatalf("the third begin: %d %s", st, body)
	}
	if e.ranCount() != 2 {
		t.Errorf("ran %d", e.ranCount())
	}
	// The hour is a window: a minute short of it still refuses, a minute past it does not.
	// It is kept in the state, so a restart does not reset it: a second audit
	// object over the same database sees the same count, and on a clock of its
	// own it shows the window: 59 minutes on it is still over, 61 is not.
	clock := e.s.now()
	again := &clientAudit{key: e.reg.audit.key, p: e.reg.p, now: func() time.Time { return clock }}
	if over, err := again.over("alice"); err != nil || !over {
		t.Fatalf("a fresh object does not see the count: over=%v %v", over, err)
	}
	clock = clock.Add(59 * time.Minute)
	if over, err := again.over("alice"); err != nil || !over {
		t.Errorf("59 minutes later: over=%v %v", over, err)
	}
	clock = clock.Add(2 * time.Minute)
	if over, err := again.over("alice"); err != nil || over {
		t.Errorf("61 minutes later: over=%v %v", over, err)
	}
}

// The limit is checked again at finish: two prompts begun below it, the second
// to finish finds it reached.
func TestTheLimitIsCheckedAgainWhenTheAssertionArrives(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	old := clientMutationsPerHour
	clientMutationsPerHour = 1
	t.Cleanup(func() { clientMutationsPerHour = old })
	st, h1, ch1 := e.begin(e.sess, e.probeReq("a"))
	if st != http.StatusOK {
		t.Fatal(st, h1)
	}
	st, h2, ch2 := e.begin(e.sess, map[string]any{"action": "plain"})
	if st != http.StatusOK {
		t.Fatal(st, h2)
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h1, ch1, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Fatalf("the first: %d %s", st, body)
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h2, ch2, webauthntest.Options{}, nil); st != http.StatusTooManyRequests || e.ranCount() != 1 {
		t.Errorf("the second: %d %s, ran %d", st, body, e.ranCount())
	}
}

func TestAnUnreadableRateLimitRefusesRatherThanAllows(t *testing.T) {
	e := newGateEnv(t)
	e.s.state.fail = func(kind, k string) error { return nil }
	e.s.state.fail = nil
	// Make the load fail by closing nothing: the seam is on writes, so the check
	// of finish (a write) is the one to break.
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
	if st != http.StatusServiceUnavailable || e.ranCount() != 0 {
		t.Errorf("%d %s, ran %d", st, body, e.ranCount())
	}
}

func warningsOf(t *testing.T, body string) []string {
	t.Helper()
	var r struct {
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return r.Warnings
}

func TestTheOtherAdministratorsAreMailedOneNoticeEach(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	st, body := e.mutate("m")
	if st != http.StatusOK || len(warningsOf(t, body)) != 0 {
		t.Fatalf("%d %s", st, body)
	}
	mails := e.sent()
	if len(mails) != 1 || mails[0].to != "bob@mesocentre.example" {
		t.Fatalf("the notices: %+v", mails)
	}
	for _, want := range []string{"alice", "probe", e.client, "Lab notebook", "openid", "generation"} {
		if !strings.Contains(mails[0].body, want) {
			t.Errorf("the notice lacks %q:\n%s", want, mails[0].body)
		}
	}
	if strings.Contains(mails[0].body, "/account") || strings.Contains(mails[0].body, "?") || strings.Contains(mails[0].body, "token") {
		t.Errorf("the notice carries a link:\n%s", mails[0].body)
	}
}

func TestANoticeThatCannotBeSentIsSaidAndCounted(t *testing.T) {
	e := newGateEnv(t)
	// carol is an administrator with no address: she cannot be told.
	st, body := e.mutate("m")
	if st != http.StatusOK {
		t.Fatal(st, body)
	}
	w := warningsOf(t, body)
	if len(w) != 1 || !strings.Contains(w[0], "could not be notified") {
		t.Errorf("the acting administrator is not told: %v", w)
	}
	if e.s.counters.get("bridge_client_notify_failures_total")[""] != 1 {
		t.Errorf("no failure counted: %v", e.s.counters.get("bridge_client_notify_failures_total"))
	}
	if e.s.notifyFailedAt.Load() == 0 {
		t.Error("the failure time is not kept for /metrics")
	}
	if e.runs("bridge_client_notify_failures_total") {
		t.Log("exported")
	}
}

// runs reports whether /metrics exports the metric.
func (e *gateEnv) runs(metric string) bool {
	e.t.Helper()
	res := e.accountReq("GET", "/metrics", "", nil)
	return strings.Contains(readBody(res), metric)
}

func TestWithoutMailNothingFailsAndNobodyIsMailed(t *testing.T) {
	e := newGateEnv(t)
	e.s.cfg.Mail = nil
	st, body := e.mutate("m")
	if st != http.StatusOK || len(warningsOf(t, body)) != 0 {
		t.Errorf("%d %s", st, body)
	}
	if n := e.smtp.mailCount(); n != 0 {
		t.Errorf("%d mails", n)
	}
}

func TestAnAuditRecordThatCannotBeStoredIsSaid(t *testing.T) {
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
	w := warningsOf(t, body)
	if st != http.StatusOK || len(w) != 1 || !strings.Contains(w[0], "audit record could not be stored") {
		t.Errorf("%d %s", st, body)
	}
	if e.s.counters.get("bridge_client_audit_failures_total")[""] != 1 {
		t.Error("the failure is not counted")
	}
	if !strings.Contains(e.log(), "could not be stored") {
		t.Errorf("the log does not say so:\n%s", e.log())
	}
}

func TestTheOtherAdministratorSeesHowManyChangesSinceTheLastVisit(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	bob := e.keyOf("bob", yubikeyBio)
	bs := e.signedIn(bob, "bob")
	for _, n := range []string{"a", "b"} {
		if st, body := e.mutate(n); st != http.StatusOK {
			t.Fatal(st, body)
		}
	}
	st, body := e.get("/account/clients", bs)
	if st != http.StatusOK || !strings.Contains(body, `id="clients-banner"`) || !strings.Contains(body, "2 ") {
		t.Fatalf("bob's first visit: %d\n%s", st, body)
	}
	if _, body := e.get("/account/clients", bs); strings.Contains(body, `id="clients-banner"`) {
		t.Errorf("the banner is shown twice:\n%s", body)
	}
	// Alice's own changes are not news to her.
	if _, body := e.get("/account/clients", e.sess); strings.Contains(body, `id="clients-banner"`) {
		t.Errorf("alice is told of her own changes:\n%s", body)
	}
	if st, body := e.mutate("c"); st != http.StatusOK {
		t.Fatal(st, body)
	}
	if _, body := e.get("/account/clients", bs); !strings.Contains(body, `id="clients-banner"`) {
		t.Errorf("a new change is not shown:\n%s", body)
	}
}

func TestOneAdministratorIsShownNoBanner(t *testing.T) {
	e := newGateEnv(t)
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	if st, body := e.mutate("a"); st != http.StatusOK {
		t.Fatal(st, body)
	}
	if _, body := e.get("/account/clients", e.sess); strings.Contains(body, `id="clients-banner"`) {
		t.Errorf("a banner for a lone administrator:\n%s", body)
	}
}

func TestADisableAndARemoveRefuseARowThatChanged(t *testing.T) {
	e := newGateEnv(t)
	fp, ok := e.reg.fingerprint(e.client)
	if !ok {
		t.Fatal("no fingerprint")
	}
	if err := e.reg.requarantine(e.client, "bob"); err != nil { // the row moves
		t.Fatal(err)
	}
	if err := e.reg.setStatusIf(e.client, "alice", clientDisabled, &fp); !errors.Is(err, errClientChanged) {
		t.Errorf("a disable of a row that changed: %v", err)
	}
	if err := e.reg.removeIf(e.client, "alice", &fp); !errors.Is(err, errClientChanged) {
		t.Errorf("a remove of a row that changed: %v", err)
	}
	if rc := e.reg.snap.Load().clients[e.client]; rc.row.Status != clientPending {
		t.Errorf("the row was written: %s", rc.row.Status)
	}
	now, _ := e.reg.fingerprint(e.client)
	if err := e.reg.setStatusIf(e.client, "alice", clientDisabled, &now); err != nil {
		t.Errorf("a disable of the row confirmed: %v", err)
	}
	now, _ = e.reg.fingerprint(e.client)
	if err := e.reg.removeIf(e.client, "alice", &now); err != nil {
		t.Errorf("a remove of the row confirmed: %v", err)
	}
}

// max_clients counts the active, the disabled and the pending; a tombstone holds
// no place.
func TestMaxClientsCountsEveryClientButATombstone(t *testing.T) {
	e := newGateEnv(t)
	e.reg.ceiling.MaxClients = 3
	mk := func(name, status string) (*storedClient, error) {
		in := newClientIn{Name: name, Auth: "none", RedirectURIs: []string{"https://app.example.org/" + name},
			Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: status}
		if status == clientActive {
			in.ApprovedBy = "bob"
		}
		c, _, err := e.reg.create(in)
		return c, err
	}
	p, err := mk("pending", clientPending)
	if err != nil {
		t.Fatal(err)
	}
	d, err := mk("disabled", clientActive)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.reg.setStatus(d.ID, "alice", clientDisabled); err != nil {
		t.Fatal(err)
	}
	if _, err := mk("fourth", clientPending); err == nil || !strings.Contains(err.Error(), "max_clients") {
		t.Fatalf("three clients held (active, disabled, pending), a fourth was made: %v", err)
	}
	if err := e.reg.remove(p.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := mk("fourth", clientPending); err != nil {
		t.Errorf("a tombstone still holds a place: %v", err)
	}
}
