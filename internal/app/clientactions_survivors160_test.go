// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Guards of the client actions that the mutation sweep found unasserted: each
// test asserts what a refusal leaves (status, stored row, audit record), not
// only that an error came back.

// parseCreateParams is called on its own by the fuzz target, so a parameter that
// create does not take is refused there, whatever the gate did before.
func TestParseCreateParamsRefusesAParameterCreateDoesNotTake(t *testing.T) {
	if _, err := parseCreateParams(with(goodCreate(), "status", "active")); err == nil {
		t.Fatal("an unknown parameter was taken")
	}
	if _, err := parseCreateParams(goodCreate()); err != nil {
		t.Fatalf("the good parameters were refused: %v", err)
	}
}

// Without a registry, or without a ceiling, create is a 503 and touches nothing.
func TestACreateWithoutACeilingIsRefusedAndTouchesNothing(t *testing.T) {
	e := newActionsEnv(t)
	before := e.state()
	ceiling := e.reg.ceiling
	e.reg.ceiling = nil
	st, body, _ := e.act("create", "", goodCreate())
	e.reg.ceiling = ceiling
	if st != http.StatusServiceUnavailable {
		t.Fatalf("%d %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

// Each of the checks create makes before it asks the registry answers with its
// own message and leaves the registry, the audit and the mailbox as they were.
func TestACreateTheChecksRefuseLeavesNothingAndSaysWhy(t *testing.T) {
	e := newActionsEnv(t)
	e.reg.ceiling.ReservedNames = append(e.reg.ceiling.ReservedNames, "Reserved thing")
	cases := map[string]struct {
		p    map[string]string
		want string
	}{
		"a reserved name":    {with(goodCreate(), "name", "Reserved thing"), "is reserved"},
		"a name of the file": {with(goodCreate(), "name", e.s.cfg.Clients[0].ID), "is already taken"},
		"no openid":          {with(goodCreate(), "scopes", "profile"), "is missing"},
		"a scope twice":      {with(goodCreate(), "scopes", "openid openid"), "twice"},
		"a scope not for the web": {with(goodCreate(), "scopes", "openid offline_access"),
			"cannot be registered from the web"},
		"an account that is neither": {with(goodCreate(), "accounts", "everyone"), "is not"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			before := e.state()
			st, body, _ := e.act("create", "", c.p)
			if st != http.StatusUnprocessableEntity || !strings.Contains(body, c.want) {
				t.Fatalf("%d %s, want 422 saying %q", st, body, c.want)
			}
			if after := e.state(); after != before {
				t.Errorf("%+v -> %+v", before, after)
			}
		})
	}
}

// A client that authenticates by key has no secret to rotate: the refusal is
// 422 and the row is not written.
func TestAClientWithoutASecretIsNotRotated(t *testing.T) {
	e := newActionsEnv(t)
	id := e.must("create", "", with(goodCreate(), "name", "Public one", "auth", "none"))["id"].(string)
	before := e.state()
	fp0, _ := e.reg.fingerprint(id)
	st, body, _ := e.act("rotate", id, nil)
	if st != http.StatusUnprocessableEntity || !strings.Contains(body, "only a client with a secret") {
		t.Fatalf("%d %s", st, body)
	}
	if fp1, _ := e.reg.fingerprint(id); fp1 != fp0 {
		t.Error("the row of a client without a secret was written")
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

// When no secret can be drawn, a rotation is refused: the row keeps the secret
// it had, and nothing is recorded.
func TestARotateThatCannotDrawASecretChangesNothing(t *testing.T) {
	e := newActionsEnv(t)
	id := e.must("create", "", goodCreate())["id"].(string)
	before := e.state()
	fp0, _ := e.reg.fingerprint(id)
	old := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("no entropy") }
	st, body, _ := e.act("rotate", id, nil)
	randRead = old
	if st == http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	if fp1, _ := e.reg.fingerprint(id); fp1 != fp0 {
		t.Error("the row was written without a secret drawn")
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

// A pending client leaves pending by approval, rejection or expiry only: the
// portal's disable would be a way out of it.
func TestAPendingClientIsNotDisabledFromThePortal(t *testing.T) {
	e := newActionsEnv(t)
	id := e.must("create", "", goodCreate())["id"].(string)
	if err := e.reg.requarantine(id, "bob"); err != nil {
		t.Fatal(err)
	}
	e.genBase++ // the requarantine is an offline change
	before := e.state()
	st, body, _ := e.act("disable", id, nil)
	if st != http.StatusUnprocessableEntity || !strings.Contains(body, "only an active client") {
		t.Fatalf("%d %s", st, body)
	}
	if got := rev160Status(e, id); got == clientDisabled {
		t.Errorf("status %s", got)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

// An action that stored a change and then failed, and whose audit record cannot
// be stored either, says both: the registry is ahead of the chain.
func TestAStoredChangeThatFailsAndIsNotRecordedSaysSo(t *testing.T) {
	e := newActionsEnv(t)
	e.s.clientActs["storefail"] = &clientActionSpec{Client: true, Run: func(s *server, in *gatedAction) (any, *actionError) {
		if err := in.storedAnyway(s.clients.change(in.Client, in.Admin, func(c *storedClient, _ time.Time) error { c.Name = "Renamed"; return nil })); err != nil {
			return nil, registryFailure(err)
		}
		return nil, &actionError{http.StatusUnprocessableEntity, "failed after storing"}
	}}
	e.s.state.fail = func(kind, k string) error {
		if kind == clientAuditKind {
			return errors.New("disk")
		}
		return nil
	}
	st, body, _ := e.act("storefail", e.client, nil)
	e.s.state.fail = nil
	if st != http.StatusInternalServerError || !strings.Contains(body, "a change was stored, but its audit record could not be stored") {
		t.Fatalf("%d %s", st, body)
	}
	if e.s.counters.get("bridge_logins_total")["client_action_unrecorded"] != 1 {
		t.Error("the unrecorded change is not counted")
	}
}
