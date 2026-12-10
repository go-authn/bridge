// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// Client registration step 6 part (d) (design 6.1, 6.3, 6.6): a request outside
// the ceiling is pending until a second administrator approves it; a pending
// client is never served; a request left for seven days ends.

const outsideRedirect = "https://evil.example.net/cb"

// bobGate is bob, signed in with his own attested key.
type bobGate struct {
	sess *accountSess
	key  *webauthntest.Authenticator
}

func (e *gateEnv) bob() bobGate {
	e.t.Helper()
	k := e.keyOf("bob", yubikeyBio)
	return bobGate{sess: e.signedIn(k, "bob"), key: k}
}

// actBy runs one action by bob through begin and finish.
func (e *gateEnv) actBy(b bobGate, action, client string) (int, string) {
	e.t.Helper()
	req := map[string]any{"action": action, "client": client, "params": map[string]string{}}
	st, h, ch := e.begin(b.sess, req)
	if st != http.StatusOK {
		return st, h
	}
	return e.finish(b.sess, b.key, "bob", h, ch, webauthntest.Options{}, nil)
}

// makeActive is the default path to a client that works: alice asks, and bob, a
// different administrator, approves. It returns what the creation returned.
func (e *gateEnv) makeActive(params map[string]string) map[string]any {
	e.t.Helper()
	res := e.must("create", "", params)
	id, _ := res["id"].(string)
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		e.t.Fatalf("bob's approval of %s: %d %s", id, st, body)
	}
	return res
}

// pendingClient is a request of alice outside the ceiling, made through the gate.
func (e *gateEnv) pendingClient() string {
	e.t.Helper()
	res := e.must("create", "", with(goodCreate(), "redirect_uris", outsideRedirect))
	if res["status"] != clientPending {
		e.t.Fatalf("not pending: %v", res)
	}
	return res["id"].(string)
}

func (e *gateEnv) lastAudit() auditEntry {
	e.t.Helper()
	rows, err := e.reg.audit.entries()
	if err != nil || len(rows) == 0 {
		e.t.Fatalf("%d rows, %v", len(rows), err)
	}
	return rows[len(rows)-1]
}

func TestACreateOutsideTheCeilingIsPendingAndNeverServed(t *testing.T) {
	e := newActionsEnv(t)
	res := e.must("create", "", with(goodCreate(), "redirect_uris", outsideRedirect))
	id, secret := res["id"].(string), res["secret"].(string)
	if res["status"] != clientPending {
		t.Fatalf("%v", res)
	}
	if a := e.lastAudit(); a.Action != "create" || a.Client != id || a.Admin != "alice" {
		t.Errorf("the audit row: %+v", a)
	}
	if _, err := e.reg.lookup(id); err == nil || !strings.Contains(err.Error(), "waiting for approval") {
		t.Fatalf("a pending client is served: %v", err)
	}
	// /token: the secret of a pending client is no credential.
	// A grant stored clients have (client_credentials is none of them): a served
	// client with this bogus code answers invalid_grant (400), a pending one is
	// not authenticated at all (invalid_client, 401).
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"bogus"}, "redirect_uri": {outsideRedirect},
		"code_verifier": {strings.Repeat("a", 43)}, "client_id": {id}, "client_secret": {secret}}
	if res2 := e.postForm("/token", form); res2 != http.StatusUnauthorized {
		t.Errorf("/token answered %d for a pending client, want 401", res2)
	}
	// /authorize: no redirect to a login, no code.
	v, ch := pkce()
	_ = v
	q := url.Values{"response_type": {"code"}, "client_id": {id}, "redirect_uri": {outsideRedirect}, "scope": {"openid"},
		"code_challenge": {ch}, "code_challenge_method": {"S256"}, "state": {"x"}}
	if st := e.getStatus("/authorize?" + q.Encode()); st == http.StatusFound || st == http.StatusOK {
		t.Errorf("/authorize answered %d for a pending client", st)
	}
}

func (e *gateEnv) postForm(path string, form url.Values) int {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.s.cfg.Issuer+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode
}

func (e *gateEnv) getStatus(path string) int {
	e.t.Helper()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Get(e.s.cfg.Issuer + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode
}

func TestTheRequesterCannotApproveOwnRequest(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	before := e.state()
	st, body, begun := e.act("approve", id, nil)
	if st != http.StatusForbidden || !begun {
		t.Fatalf("self-approval: %d %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("the refusal changed the state: %+v -> %+v", before, after)
	}
	if _, err := e.reg.lookup(id); err == nil {
		t.Error("the client is usable after a self-approval")
	}
	// Nor can the requester reject it: a request is ended by another.
	st, body, _ = e.act("reject", id, nil)
	if st != http.StatusForbidden {
		t.Errorf("self-rejection: %d %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

func TestAnotherAdministratorApprovesAndTheClientIsServed(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	b := e.bob()
	if st, body := e.actBy(b, "approve", id); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	if a := e.lastAudit(); a.Action != "approve" || a.Admin != "bob" || a.Client != id {
		t.Errorf("the audit row: %+v", a)
	}
	c, err := e.reg.lookup(id)
	if err != nil {
		t.Fatalf("an approved client is not served: %v", err)
	}
	if c.ID != id {
		t.Errorf("%+v", c)
	}
	// Approving twice is not a thing: the client is no longer pending.
	if st, _ := e.actBy(b, "approve", id); st == http.StatusOK {
		t.Error("an active client was approved again")
	}
}

func TestAnotherAdministratorRejectsAndTheRequestIsGone(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	b := e.bob()
	if st, body := e.actBy(b, "reject", id); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	if a := e.lastAudit(); a.Action != "reject" || a.Admin != "bob" || a.Client != id {
		t.Errorf("the audit row: %+v", a)
	}
	if _, err := e.reg.lookup(id); err == nil {
		t.Error("a rejected request is served")
	}
}

func TestAnApprovedClientOutsideTheCeilingStaysActiveAfterARestart(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	reg, err := openRegistry(e.s.cfg, e.s.state, func() time.Time { return e.s.now() }, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.lookup(id); err != nil {
		t.Fatalf("after a restart: %v", err)
	}
}

func TestEnablingAClientThatNoLongerFitsMakesItPending(t *testing.T) {
	e := newActionsEnv(t)
	res := e.makeActive(goodCreate())
	id := res["id"].(string)
	e.must("disable", id, nil)
	e.reg.ceiling.Accounts = []string{accountsFederated}
	res = e.must("enable", id, map[string]string{"rotate": "1"})
	if res["status"] != clientPending {
		t.Fatalf("%v", res)
	}
	if _, ok := res["secret"]; ok {
		t.Error("a pending client got a new secret")
	}
	if _, err := e.reg.lookup(id); err == nil {
		t.Error("a pending client is served")
	}
	// alice asked for it: she cannot approve, bob can.
	if st, _, _ := e.act("approve", id, nil); st != http.StatusForbidden {
		t.Errorf("self-approval of an enable: %d", st)
	}
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	if _, err := e.reg.lookup(id); err != nil {
		t.Errorf("after the approval: %v", err)
	}
}

func TestAPendingRequestEndsAfterSevenDays(t *testing.T) {
	e := newActionsEnv(t)
	fresh := e.pendingClient()
	// A formerly live client sent back to pending by an enable.
	live := e.makeActive(with(goodCreate(), "name", "Live one"))["id"].(string)
	e.must("disable", live, nil)
	e.reg.ceiling.Accounts = []string{accountsFederated}
	e.must("enable", live, nil)

	// The clock jumps days: the real lease is renewed every ten seconds, this
	// test's is renewed by hand after each jump.
	e.advance(pendingLifetime - time.Minute)
	if err := e.lease.renew(); err != nil {
		t.Fatal(err)
	}
	if n := e.s.sweepPendingClients(); n != 0 {
		t.Fatalf("%d ended before seven days", n)
	}
	rows0, _ := e.reg.audit.entries()
	e.advance(2 * time.Minute)
	if err := e.lease.renew(); err != nil {
		t.Fatal(err)
	}
	if n := e.s.sweepPendingClients(); n != 2 {
		t.Fatalf("%d ended after seven days, want 2", n)
	}
	rows, _ := e.reg.audit.entries()
	if len(rows) != len(rows0)+2 {
		t.Fatalf("%d audit rows, want %d", len(rows), len(rows0)+2)
	}
	for _, a := range rows[len(rows0):] {
		if a.Action != "expire" || a.Admin != sweepActor {
			t.Errorf("the audit row: %+v", a)
		}
	}
	if e.reg.exists(fresh) {
		t.Error("a request nobody touched is still there")
	}
	// Disabled in the row; still outside the ceiling, so never served.
	if rc := e.reg.snap.Load().clients[live]; rc == nil || rc.row.Status != clientDisabled {
		t.Errorf("a formerly live client after expiry: %+v, want a disabled row", rc)
	}
	if _, err := e.reg.lookup(live); err == nil {
		t.Error("a formerly live client is served after expiry")
	}
	if n := e.s.sweepPendingClients(); n != 0 {
		t.Errorf("a second sweep ended %d", n)
	}
	if got := e.s.counters.get("bridge_client_requests_expired_total")[""]; got != 2 {
		t.Errorf("the counter is %d", got)
	}
}

func TestThePendingPageOffersApprovalToAnotherAdministratorOnly(t *testing.T) {
	e := newActionsEnv(t)
	id := e.pendingClient()
	st, body := e.get("/account/clients/"+id, e.sess)
	if st != http.StatusOK || strings.Contains(body, `data-action="approve"`) {
		t.Errorf("the requester's page: %d, approve offered: %v", st, strings.Contains(body, `data-action="approve"`))
	}
	b := e.bob()
	st, body = e.get("/account/clients/"+id, b.sess)
	if st != http.StatusOK || !strings.Contains(body, `data-action="approve"`) || !strings.Contains(body, `data-action="reject"`) {
		t.Errorf("the other administrator's page: %d\n%s", st, body)
	}
}
