// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"bytes"
	"strings"
	"testing"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
)

// Grants bought before the identifier record existed belong to people the
// record does not name. A strict entry refuses them, so the operator is told
// how many it cuts, and a refused refresh token is not spent by the refusal:
// it is good again once the entry is set linked-only.
func TestAStrictEntryWarnsOfTheGrantsItCutsAndKeepsTheRefreshToken(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	tok, err := f.deviceLogin(assertionOpts{eppn: bob.eppn})
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := f.deviceLogin(assertionOpts{eppn: bob.eppn})
	if err != nil {
		t.Fatal(err)
	}
	f.s.identities = newIdentities(f.s.now) // as after an upgrade: grants kept, record empty
	var logs bytes.Buffer
	gLogInto(f, &logs)

	r, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: "nobody@" + idpScope, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	cut := false
	for _, w := range r.Warnings {
		if strings.Contains(w, "refuses 4 live grants") { // two sessions, a refresh and an access token each
			cut = true
		}
	}
	if !cut {
		t.Fatalf("a strict entry cutting four live grants does not say so: %q", r.Warnings)
	}
	if out := f.logs(&logs); !strings.Contains(out, "WARNING: being strict, this entry refuses 4 live grants") {
		t.Fatalf("the cut is not logged: %s", out)
	}
	if f.refreshWorks(tok) {
		t.Fatal("a strict entry lets a grant of somebody it does not name be refreshed")
	}
	if _, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: "nobody@" + idpScope, Guard: guardLinkedOnly}); err != nil {
		t.Fatal(err)
	}
	if !f.refreshWorks(tok) {
		t.Fatal("the refusal spent the refresh token: it is not good once the entry is linked-only")
	}
	if !f.userinfoWorks(tok2) {
		t.Fatal("linked-only does not give back the access token")
	}
}

// A person the record names is not cut: grants of somebody recorded at their
// own institution are not counted, and the log line is not written for none.
func TestAStrictEntryDoesNotCountTheGrantsOfSomebodyTheRecordNames(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	if _, err := f.deviceLogin(assertionOpts{eppn: bob.eppn}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	gLogInto(f, &logs)
	r, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: "nobody@" + idpScope, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range r.Warnings {
		if strings.Contains(w, "live grants") {
			t.Fatalf("grants of a person the record names are counted as cut: %q", w)
		}
	}
	if out := f.logs(&logs); strings.Contains(out, "live grants") {
		t.Fatalf("a strict entry that cuts nothing logs a cut: %s", out)
	}
}

// A person who is disabled is logged at every refusal, as before: only the
// guard's refusals are throttled.
func TestARefusalOfADisabledPersonIsLoggedEveryTime(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	gDisable(t, c, bob.eppn, guardLinkedOnly)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	for i := 0; i < 3; i++ {
		_ = outcome(t, f, assertionOpts{eppn: bob.eppn})
	}
	if n := strings.Count(f.logs(&logs), "refused: "); n < 3 {
		t.Fatalf("%d refusal lines for 3 refusals of a disabled person", n)
	}
}

// Moving an entry to strict cuts the same grants a strict entry made strict
// would, so it says so as DisablePerson does: in the answer and in the log.
func TestSettingAnEntryStrictSaysHowManyLiveGrantsItCuts(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	tok, err := f.deviceLogin(assertionOpts{eppn: bob.eppn})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.deviceLogin(assertionOpts{eppn: bob.eppn}); err != nil {
		t.Fatal(err)
	}
	f.s.identities = newIdentities(f.s.now) // as after an upgrade: grants kept, record empty
	gDisable(t, c, "nobody@"+idpScope, guardLinkedOnly)
	if !f.userinfoWorks(tok) {
		t.Fatal("a linked-only entry that names nobody refuses a grant")
	}
	var logs bytes.Buffer
	gLogInto(f, &logs)

	r, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: "nobody@" + idpScope, Guard: guardStrict})
	if err != nil {
		t.Fatal(err)
	}
	if r.GetCut() != 4 { // two sessions, a refresh and an access token each
		t.Fatalf("SetGuard strict reports %d grants cut, want 4", r.GetCut())
	}
	said := false
	for _, w := range r.Warnings {
		if strings.Contains(w, "refuses 4 live grants") {
			said = true
		}
	}
	if !said {
		t.Fatalf("the answer does not warn of the cut: %q", r.Warnings)
	}
	if out := f.logs(&logs); !strings.Contains(out, "WARNING: being strict, this entry refuses 4 live grants") {
		t.Fatalf("the cut is not logged: %s", out)
	}

	// Strict again: the entry was strict already, so no cut is reported.
	r, err = c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: "nobody@" + idpScope, Guard: guardStrict})
	if err != nil {
		t.Fatal(err)
	}
	if r.GetCut() != 0 || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "already strict") {
		t.Fatalf("strict to strict reports %d %q", r.GetCut(), r.Warnings)
	}

	// Back to linked-only: nothing is cut, and the answer says what the entry
	// now refuses.
	r, err = c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: "nobody@" + idpScope, Guard: guardLinkedOnly})
	if err != nil {
		t.Fatal(err)
	}
	if r.GetCut() != 0 || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "linked-only") {
		t.Fatalf("linked-only reports %d %q, want no cut and one warning", r.GetCut(), r.Warnings)
	}
}
