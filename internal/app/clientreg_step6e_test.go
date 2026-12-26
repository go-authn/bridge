// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// Client registration step 6 part (e): two administrators by default, and the
// notify_to addresses that hear of every change.

const (
	auditAddr = "audit@example.org"
	opsAddr   = "ops@example.org"
)

func TestTheCeilingBlockNeedsTwoAdminsAndNotifyTo(t *testing.T) {
	host := []string{"app.example.org"}
	notify := []string{auditAddr}
	for _, c := range []struct {
		name string
		cfg  *config
		b    clientRegistrationBlock
		want string
	}{
		{"two admins, mail, notify_to", regConfig(true, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: notify}, ""},
		{"one admin is not enough by default", regConfig(true, "alice"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: notify}, "at least two admins"},
		{"no notify_to", regConfig(true, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host}, "notify_to"},
		{"an empty notify_to", regConfig(true, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: []string{}}, "notify_to"},
		{"notify_to needs the mail block", regConfig(false, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: notify}, "mail"},
		{"not an address", regConfig(true, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: []string{"not an address"}}, "notify_to"},
		{"a display name is no address", regConfig(true, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: []string{"Audit <audit@example.org>"}}, "notify_to"},
		{"twice", regConfig(true, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: []string{auditAddr, "AUDIT@example.org"}}, "twice"},
		{"too many", regConfig(true, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: manyAddrs(maxNotifyTo + 1)}, "notify_to"},
		{"the most", regConfig(true, "alice", "bob"), clientRegistrationBlock{RedirectHosts: host, NotifyTo: manyAddrs(maxNotifyTo)}, ""},
	} {
		b := c.b
		err := b.check(c.cfg)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want it to say %q", c.name, err, c.want)
		}
	}
}

func manyAddrs(n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, "n"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26))+"@example.org")
	}
	return out
}

// strict sets the notify_to list of the registry.
func (e *gateEnv) strict(notify ...string) {
	e.t.Helper()
	e.s.cfg.ClientRegistration.NotifyTo = notify
}

func TestByDefaultEveryCreationWaitsForASecondAdministrator(t *testing.T) {
	e := newActionsEnv(t)
	e.strict(auditAddr)
	// goodCreate is inside the ceiling: it still waits.
	res := e.must("create", "", goodCreate())
	id := res["id"].(string)
	if res["status"] != clientPending {
		t.Fatalf("a creation inside the ceiling is %v, want pending: %v", res["status"], res)
	}
	if _, err := e.reg.lookup(id); err == nil || !strings.Contains(err.Error(), "waiting for approval") {
		t.Fatalf("a pending client is served: %v", err)
	}
	// Its requester cannot approve it.
	if st, body, _ := e.act("approve", id, nil); st == http.StatusOK {
		t.Fatalf("the requester approved her own request: %s", body)
	}
	// A different administrator does.
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("bob: %d %s", st, body)
	}
	if _, err := e.reg.lookup(id); err != nil {
		t.Errorf("the approved client is not served: %v", err)
	}
}

// The two-administrator rule has no opt-out: the attribute that used to lift it
// for requests inside the ceiling is not part of the block, so a configuration
// that still names it does not load.
func TestTheSingleAdminOptOutDoesNotExist(t *testing.T) {
	c := newConf(t)
	block := "client_registration {\n  redirect_hosts = [\"app.example.org\"]\n  notify_to = [\"audit@example.org\"]\n  single_admin_within_ceiling = true\n}\n"
	_, err := c.load(t, c.hcl(nil)+block)
	if err == nil || !strings.Contains(err.Error(), "single_admin_within_ceiling") {
		t.Fatalf("%v: the two-administrator rule must have no opt-out, and a configuration naming one must not load", err)
	}
}

func TestEveryCreationWaitsInsideAndOutsideTheCeiling(t *testing.T) {
	e := newActionsEnv(t)
	e.strict(auditAddr)
	for _, in := range []map[string]string{
		goodCreate(),
		with(goodCreate(), "name", "Outside", "redirect_uris", outsideRedirect),
	} {
		if res := e.must("create", "", in); res["status"] != clientPending {
			t.Errorf("a creation is %v, want pending: %v", res["status"], res)
		}
	}
}

func TestWithoutAnotherAdministratorACreationIsRefusedByDefault(t *testing.T) {
	e := newActionsEnv(t)
	e.strict(auditAddr)
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	before := len(e.reg.list())
	st, body, _ := e.act("create", "", goodCreate())
	if st == http.StatusOK || !strings.Contains(body, "second administrator") {
		t.Fatalf("%d %s", st, body)
	}
	if n := len(e.reg.list()); n != before {
		t.Errorf("a refused creation left a row: %d -> %d", before, n)
	}
}

func TestEveryChangeIsMailedToNotifyToToo(t *testing.T) {
	e := newActionsEnv(t)
	// bob's own address is in the list: when alice acts he is told once, not twice.
	e.strict(auditAddr, opsAddr, "bob@mesocentre.example")
	wantAlice := []string{auditAddr, "bob@mesocentre.example", opsAddr}
	wantBob := []string{"alice@mesocentre.example", auditAddr, "bob@mesocentre.example", opsAddr}
	var id string
	// The default path: alice asks, bob approves, then alice changes the client.
	steps := []struct{ action string }{{"create"}, {"approve"}, {"rotate"}, {"disable"}, {"enable"}, {"disable"}, {"delete"}}
	seen := len(e.sent())
	for _, s := range steps {
		var st int
		var body string
		want := wantAlice
		switch s.action {
		case "create":
			res := e.must("create", "", goodCreate())
			id = res["id"].(string)
			st = http.StatusOK
		case "approve":
			st, body = e.actBy(e.bob(), "approve", id)
			want = wantBob
		default:
			st, body, _ = e.act(s.action, id, nil)
		}
		if st != http.StatusOK {
			t.Fatalf("%s: %d %s", s.action, st, body)
		}
		all := e.sent()
		var to []string
		for _, m := range all[seen:] {
			to = append(to, m.to)
			if !strings.Contains(m.body, s.action) {
				t.Errorf("%s: the notice to %s does not name it:\n%s", s.action, m.to, m.body)
			}
		}
		seen = len(all)
		slices.Sort(to)
		if !slices.Equal(to, want) {
			t.Errorf("%s: notices to %v, want %v", s.action, to, want)
		}
	}
}

func TestAnApprovalIsMailedToNotifyToToo(t *testing.T) {
	e := newActionsEnv(t)
	e.strict(auditAddr)
	id := e.must("create", "", goodCreate())["id"].(string)
	seen := len(e.sent())
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	var to []string
	for _, m := range e.sent()[seen:] {
		to = append(to, m.to)
	}
	slices.Sort(to)
	if want := []string{"alice@mesocentre.example", auditAddr}; !slices.Equal(to, want) {
		t.Errorf("notices to %v, want %v", to, want)
	}
}

func TestANotifyToAddressThatCannotBeToldIsSaid(t *testing.T) {
	e := newActionsEnv(t)
	e.strict(auditAddr)
	e.smtp.rejectRcpt = auditAddr
	st, body, _ := e.act("create", "", goodCreate())
	if st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	w := warningsOf(t, body)
	if len(w) != 1 || !strings.Contains(w[0], "could not be notified") {
		t.Errorf("the acting administrator is not told: %v", w)
	}
}

// There is no way to widen a stored client (new redirect URIs, scopes, grant
// types, audience): the portal offers creation and state changes only, so a
// widening is a creation, and a creation waits for a second administrator. A new
// action that edits a client must therefore be written with the same two-admin
// rule, and this list is where it is noticed.
//
// remove-passkey is listed without that rule because it edits no client: it takes
// a login and a key, and only takes access away from an account.
func TestNoActionWidensAStoredClientWithoutAThoughtOutRule(t *testing.T) {
	want := []string{"approve", "create", "delete", "disable", "enable", "reject", "remove-passkey", "rotate"}
	var got []string
	for name, spec := range defaultClientActions() {
		got = append(got, name)
		if name == "create" {
			continue
		}
		for p := range spec.Params {
			if slices.Contains([]string{"redirect_uris", "scopes", "accounts", "name", "audience", "grant_types"}, p) {
				t.Errorf("action %s takes %q: a widening must wait for a second administrator", name, p)
			}
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the actions are %v, want %v: an action that edits a client has to be gated by a second administrator, then listed here", got, want)
	}
}

// statusOf is the stored status of a client row.
func (e *gateEnv) statusOf(t *testing.T, id string) string {
	t.Helper()
	rc := e.reg.snap.Load().clients[id]
	if rc == nil || rc.row == nil {
		t.Fatalf("no row for %s", id)
	}
	return rc.row.Status
}

// forceStatus writes a status past every action's rule, as a row from an older
// version or an operator with the signing key could.
func (e *gateEnv) forceStatus(t *testing.T, id, status string) {
	t.Helper()
	if err := e.reg.change(id, "test", func(c *storedClient, _ time.Time) error {
		c.Status = status
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Security review of 6e, finding 1: a pending client disabled from the command
// line and enabled by its requester must not become active, inside the ceiling
// as well: enable restores an approval, it never stands in for one.
func TestEnablingANeverApprovedClientWaitsForASecondAdministrator(t *testing.T) {
	e := newActionsEnv(t)
	id := e.must("create", "", goodCreate())["id"].(string)
	// The command line refuses to disable a pending row (the way in to a
	// requarantine its creator could approve) ...
	if err := e.reg.setStatus(id, "cli:root", clientDisabled); err == nil || !strings.Contains(err.Error(), "pending") {
		t.Fatalf("a pending row was disabled: %v", err)
	}
	// ... and a never-approved disabled row, however it came to be, waits for
	// a second administrator when it is enabled.
	e.forceStatus(t, id, clientDisabled)
	if res := e.must("enable", id, nil); res["status"] != clientPending {
		t.Fatalf("the requester enabled a never-approved client: %v", res)
	}
	if st := e.statusOf(t, id); st != clientPending {
		t.Errorf("stored status %s, want pending", st)
	}
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	e.forceStatus(t, id, clientDisabled)
	if st, body, _ := e.act("enable", id, nil); st == http.StatusOK || !strings.Contains(body, "second administrator") {
		t.Errorf("with one administrator: %d %s", st, body)
	}
	if st := e.statusOf(t, id); st != clientDisabled {
		t.Errorf("a refused enable changed the row to %s", st)
	}
}

// Security review of 6e, finding 2: a request a second administrator rejected
// is not undone by the requester enabling the client once the ceiling holds it.
func TestARejectedRequestIsNotUndoneByAnEnable(t *testing.T) {
	e := newActionsEnv(t)
	id := e.makeActive(goodCreate())["id"].(string)
	e.must("disable", id, nil)
	was := e.reg.ceiling.Accounts
	e.reg.ceiling.Accounts = []string{accountsFederated}
	if res := e.must("enable", id, nil); res["status"] != clientPending {
		t.Fatalf("%v", res)
	}
	if st, body := e.actBy(e.bob(), "reject", id); st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	e.reg.ceiling.Accounts = was
	if res := e.must("enable", id, nil); res["status"] != clientPending {
		t.Fatalf("a rejected client came back active on one administrator's enable: %v", res)
	}
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("bob approves: %d %s", st, body)
	}
	if st := e.statusOf(t, id); st != clientActive {
		t.Errorf("after bob's approval: %s", st)
	}
	// An approved client goes off and on with one administrator.
	e.must("disable", id, nil)
	if res := e.must("enable", id, nil); res["status"] != clientActive {
		t.Errorf("an approved client inside the ceiling: %v", res)
	}
}
