// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// The review findings of #160: a change that is stored but whose registry file
// is not written is a success with a warning; a pending client cannot be made
// active by way of the offline disable; the guards the mutation sweep found
// unasserted.

// holdAGrant gives the client a refresh grant, which a revocation ends.
func holdAGrant(e *gateEnv, id string) {
	b, err := e.reg.lookup(id)
	if err != nil {
		e.t.Fatal(err)
	}
	until := e.s.now().Add(time.Hour)
	rt, family := token(), token()
	e.s.refresh.put(hashToken(rt), &refreshGrant{client: b, who: survivorPerson(), scopes: []string{"openid"}, family: family, until: until, created: e.s.now()}, until)
	e.s.families.put(family, []string{"j"}, until.Add(time.Hour))
}

func grantsHeld(e *gateEnv) int {
	n := 0
	e.s.refresh.each(func(string, *refreshGrant) { n++ })
	return n
}

// failTheFileOnce makes the next write of the registry file fail (a directory
// sits where the temporary file goes; the write removes it after failing).
func failTheFileOnce(e *gateEnv) {
	e.t.Helper()
	if err := os.Mkdir(e.reg.filePath+".new", 0o700); err != nil {
		e.t.Fatal(err)
	}
}

type actionAnswer struct {
	OK       bool           `json:"ok"`
	Result   map[string]any `json:"result"`
	Warnings []string       `json:"warnings"`
}

func (e *gateEnv) answer(action, client string, params map[string]string) actionAnswer {
	e.t.Helper()
	st, body, _ := e.act(action, client, params)
	if st != http.StatusOK {
		e.t.Fatalf("%s: %d %s", action, st, body)
	}
	var a actionAnswer
	if err := json.Unmarshal([]byte(body), &a); err != nil || !a.OK {
		e.t.Fatalf("%s: %v %s", action, err, body)
	}
	return a
}

func TestAChangeStoredButNotWrittenToTheFileIsDoneWithAWarning(t *testing.T) {
	for _, action := range []string{"disable", "delete", "rotate", "create"} {
		t.Run(action, func(t *testing.T) {
			e := newActionsEnv(t)
			id, params := e.client, map[string]string(nil)
			var old string
			switch action {
			case "create":
				id, params = "", with(goodCreate(), "name", "Second one")
			case "rotate":
				c := e.must("create", "", goodCreate())
				id, old = c["id"].(string), c["secret"].(string)
				params = map[string]string{"revoke": "1"}
			}
			if id != "" {
				holdAGrant(e, id)
			}
			before := e.state()
			failTheFileOnce(e)
			a := e.answer(action, id, params)
			after := e.state()
			if len(a.Warnings) == 0 {
				t.Errorf("no warning: %+v", a)
			}
			for _, w := range a.Warnings {
				if strings.Contains(w, e.reg.filePath) || strings.Contains(w, os.TempDir()) {
					t.Errorf("a path in the warning: %q", w)
				}
			}
			if after.audit != before.audit+1 {
				t.Errorf("audit rows %d -> %d, want one more", before.audit, after.audit)
			}
			if after.mails != before.mails+1 {
				t.Errorf("mails %d -> %d, want one more", before.mails, after.mails)
			}
			switch action {
			case "disable", "delete":
				if held := grantsHeld(e); held != 0 {
					t.Errorf("%d refresh grants left: the client was not revoked", held)
				}
			case "rotate":
				if a.Result["revoked"] == nil {
					t.Errorf("a revoking rotation revoked nothing: %v", a.Result)
				}
				fresh, _ := a.Result["secret"].(string)
				b, err := e.reg.lookup(id)
				if err != nil {
					t.Fatal(err)
				}
				if fresh == "" || !b.matchesSecret(e.reg.sk, fresh, e.s.now()) || b.matchesSecret(e.reg.sk, old, e.s.now()) {
					t.Errorf("the secret in the answer is not the one stored: %q", fresh)
				}
			case "create":
				secret, _ := a.Result["secret"].(string)
				b, err := e.reg.lookup(a.Result["id"].(string))
				if err != nil || secret == "" || !b.matchesSecret(e.reg.sk, secret, e.s.now()) {
					t.Errorf("the client or its secret: %v %q", err, secret)
				}
			}
			// The next change still works, and is recorded.
			next := e.state()
			e.must("create", "", with(goodCreate(), "name", "Third one"))
			if e.state().audit != next.audit+1 {
				t.Errorf("the next change is not recorded")
			}
		})
	}
}

// #178: an action that stores a change and then fails still leaves its record,
// and the next change is not refused.
func TestAnActionThatStoresAndThenFailsStillLeavesItsRecord(t *testing.T) {
	e := newActionsEnv(t)
	e.s.clientActs["storefail"] = &clientActionSpec{Client: true, Run: func(s *server, in *gatedAction) (any, *actionError) {
		if err := in.storedAnyway(s.clients.change(in.Client, in.Admin, func(c *storedClient, _ time.Time) error { c.Name = "Renamed"; return nil })); err != nil {
			return nil, registryFailure(err)
		}
		return nil, &actionError{http.StatusUnprocessableEntity, "failed after storing"}
	}}
	before := e.state()
	st, body, _ := e.act("storefail", e.client, nil)
	if st != http.StatusUnprocessableEntity || !strings.Contains(body, "failed after storing") {
		t.Fatalf("%d %s", st, body)
	}
	if after := e.state(); after.audit != before.audit+1 {
		t.Errorf("audit rows %d -> %d, want one more", before.audit, after.audit)
	}
	e.must("create", "", goodCreate())
}

// F2: a pending client disabled offline has no approver: the portal's enable
// does not make it active.
func TestAPendingClientDisabledOfflineCannotBeEnabledFromThePortal(t *testing.T) {
	e := newActionsEnv(t)
	if err := e.reg.requarantine(e.client, "bob"); err != nil {
		t.Fatal(err)
	}
	if err := e.reg.setStatus(e.client, "ops", clientDisabled); err != nil {
		t.Fatal(err)
	}
	e.genBase += 2 // the two offline changes are recorded by recordCLI in production
	before := e.state()
	if st, body, _ := e.act("enable", e.client, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("%d %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
	if got := rev160Status(e, e.client); got != clientDisabled {
		t.Errorf("status %s", got)
	}
}

func rev160Status(e *gateEnv, id string) string {
	for _, c := range e.reg.list() {
		if c.row.ID == id {
			return c.row.Status
		}
	}
	return "absent"
}

// clientactions.go: enable asks again whether the redirect URIs are acceptable.
func TestAnEnableChecksTheRedirectURIsAgain(t *testing.T) {
	for _, name := range []string{"issuer", "fragment"} {
		t.Run(name, func(t *testing.T) {
			e := newActionsEnv(t)
			uri := "https://app.example.org/cb#x"
			if name == "issuer" {
				uri = "https://" + e.reg.issuerHost + "/cb"
			}
			e.client = e.must("create", "", goodCreate())["id"].(string)
			e.must("disable", e.client, nil)
			err := e.reg.change(e.client, "bob", func(c *storedClient, _ time.Time) error { c.RedirectURIs = []string{uri}; return nil })
			if err != nil {
				t.Skipf("the registry itself refuses this row: %v", err)
			}
			before := e.state()
			if st, body, _ := e.act("enable", e.client, map[string]string{"rotate": "1"}); st != http.StatusUnprocessableEntity {
				t.Fatalf("%d %s", st, body)
			}
			if after := e.state(); after != before {
				t.Errorf("%+v -> %+v", before, after)
			}
			if got := rev160Status(e, e.client); got != clientDisabled {
				t.Errorf("status %s", got)
			}
		})
	}
}

func TestTheNewClientFormIsOnlyForAnAdministrator(t *testing.T) {
	e := newGateEnv(t)
	dave := e.keyOf("dave", yubikeyBio)
	ds := e.signedIn(dave, "dave")
	for _, c := range []struct {
		name string
		s    *accountSess
		want int
	}{
		{"no session", nil, http.StatusFound},
		{"not an administrator", ds, http.StatusForbidden},
	} {
		st, body := e.get("/account/clients/new", c.s)
		if st != c.want {
			t.Errorf("%s: %d, want %d", c.name, st, c.want)
		}
		if strings.Contains(body, "redirect_uris") || strings.Contains(body, "data-csrf") {
			t.Errorf("%s: the form is served", c.name)
		}
	}
	st, body := e.get("/account/clients/new", e.sess)
	if st != http.StatusOK || !strings.Contains(body, "redirect_uris") {
		t.Errorf("an administrator: %d, form present: %v", st, strings.Contains(body, "redirect_uris"))
	}
}

// A block that authenticated before the client was disabled or deleted does not
// answer afterwards, whether it holds a secret or not.
func TestADisabledOrDeletedPublicClientNoLongerAnswers(t *testing.T) {
	for _, how := range []string{"disable", "delete"} {
		t.Run(how, func(t *testing.T) {
			e := newActionsEnv(t)
			b, err := e.reg.lookup(e.client)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.s.stillAnswers(b); err != nil {
				t.Fatalf("an active client does not answer: %v", err)
			}
			if how == "disable" {
				err = e.reg.setStatus(e.client, "bob", clientDisabled)
			} else {
				err = e.reg.remove(e.client, "bob")
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := e.s.stillAnswers(b); err == nil {
				t.Error("a client that is gone still answers")
			}
		})
	}
}

func TestACreateWithTheSameRedirectURITwiceIsRefused(t *testing.T) {
	e := newActionsEnv(t)
	before := e.state()
	p := with(goodCreate(), "redirect_uris", "https://app.example.org/cb\nhttps://app.example.org/cb")
	if st, body, _ := e.act("create", "", p); st != http.StatusUnprocessableEntity {
		t.Fatalf("%d %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

func TestAPendingClientsSecretIsNotRotatedFromThePortal(t *testing.T) {
	e := newActionsEnv(t)
	id := e.must("create", "", goodCreate())["id"].(string)
	if err := e.reg.requarantine(id, "bob"); err != nil {
		t.Fatal(err)
	}
	e.genBase++ // the requarantine is an offline change
	fp0, _ := e.reg.fingerprint(id)
	st, body, _ := e.act("rotate", id, nil)
	if st != http.StatusUnprocessableEntity || strings.Contains(body, "secret") && strings.Contains(body, `"ok":true`) {
		t.Fatalf("%d %s", st, body)
	}
	if fp1, _ := e.reg.fingerprint(id); fp1 != fp0 {
		t.Error("the row of a pending client was written")
	}
}

// A delete the registry refuses inside the action is not an answer of 200, ends
// nothing and leaves no record.
func TestADeleteTheRegistryRefusesChangesAndRevokesNothing(t *testing.T) {
	e := newActionsEnv(t)
	holdAGrant(e, e.client)
	st, h, ch := e.begin(e.sess, map[string]any{"action": "delete", "client": e.client, "params": map[string]string{}})
	if st != http.StatusOK {
		t.Fatal(st, h)
	}
	// The lease is lost between the assertion and the write.
	e.s.gateFault = func(p string) error {
		if p == "asserted" {
			e.reg.lease.release()
		}
		return nil
	}
	before := e.state()
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.gateFault = nil
	if st == http.StatusOK {
		t.Fatalf("a refused delete answered 200: %s", body)
	}
	if grantsHeld(e) != 1 {
		t.Error("the grants of a client that was not deleted were ended")
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
	if got := rev160Status(e, e.client); got != clientActive {
		t.Errorf("status %s", got)
	}
}

// A refused action leaves no record and sends no notice, even when another
// administrator's change commits while it runs.
func TestARefusedActionIsNotRecordedWhenAnotherChangeCommitsMeanwhile(t *testing.T) {
	e := newActionsEnv(t)
	e.s.clientActs["disable"] = &clientActionSpec{Client: true, Run: func(s *server, in *gatedAction) (any, *actionError) {
		if err := s.clients.change(in.Client, "other-admin", func(c *storedClient, _ time.Time) error { c.Name = "Renamed meanwhile"; return nil }); err != nil {
			t.Fatal(err)
		}
		return runDisableClient(s, in)
	}}
	before := e.state()
	st, body, _ := e.act("disable", e.client, nil)
	if st != http.StatusConflict {
		t.Fatalf("%d %s", st, body)
	}
	after := e.state()
	rows, err := e.reg.audit.entries()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Action != "" {
			t.Errorf("a refused action was recorded: %+v", r.auditRow)
		}
	}
	if after.mails != before.mails {
		t.Errorf("mails %d -> %d: a refused action was announced", before.mails, after.mails)
	}
	if got := rev160Status(e, e.client); got != clientActive {
		t.Errorf("status %s", got)
	}
}
