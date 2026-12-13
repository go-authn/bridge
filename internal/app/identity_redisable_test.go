// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"bytes"
	"os"
	"strings"
	"testing"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
)

// An entry from before the mode field, disabled again with no guard given,
// stays what it was: it still acts linked-only and the start-up ALERT that asks
// the operator to choose a mode does not disappear.
func TestDisablingAgainAnEntryFromBeforeTheFieldKeepsItsAlert(t *testing.T) {
	f, c, file := disableFixture(t, false)
	old := `{"people":{"` + alice.eppn + `":{"since":"2026-01-01T00:00:00Z"}}}`
	if err := os.WriteFile(file, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := loadDisabled(file)
	if err != nil {
		t.Fatal(err)
	}
	f.s.disabled = d
	var logs bytes.Buffer
	gLogInto(f, &logs)
	f.s.warnUnlinkedEntries()
	if !strings.Contains(f.logs(&logs), "ALERT") {
		t.Fatal("no start-up ALERT for the entry from before the field")
	}
	r, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "again"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Disabled.Guard != guardLinkedOnly {
		t.Errorf("the entry acts %q, want %q", r.Disabled.Guard, guardLinkedOnly)
	}
	logs.Reset()
	f.s.warnUnlinkedEntries()
	if !strings.Contains(f.logs(&logs), "ALERT") {
		t.Error("the start-up ALERT is gone after disabling again")
	}
	if got := outcome(t, f, assertionOpts{eptid: "opaque-alice-2"}); got == outRefused {
		t.Errorf("a linked-only entry refused an identifier nothing links: %s", got)
	}
}
