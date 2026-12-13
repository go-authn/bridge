package app

import (
	"strings"
	"testing"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
)

// The refusal counter is also incremented by a refresh-token request, so its
// help says so.
func TestGuardRefusalHelpNamesRefreshRequests(t *testing.T) {
	h, ok := counterHelp["bridge_guard_refusals_total"]
	if !ok || !strings.Contains(h[0], "refresh-token requests") {
		t.Fatalf("help = %q", h)
	}
}

// Setting an entry to the mode it already has changes nothing, and says so
// rather than reporting the cut again.
func TestSetGuardToTheSameModeSaysNothingChanged(t *testing.T) {
	_, c, _ := disableFixture(t, false)
	gDisable(t, c, "nobody@"+idpScope, guardStrict)
	r, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: "nobody@" + idpScope, Guard: guardStrict})
	if err != nil || !r.GetFound() {
		t.Fatalf("SetGuard: %v, %v", r, err)
	}
	if r.GetCut() != 0 || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "nothing changed") {
		t.Fatalf("cut %d, warnings %q", r.GetCut(), r.Warnings)
	}
}

// An entry from before the field holds no mode but loads as linked-only:
// setting it linked-only is a change, not a no-op. It records the mode, so the
// start-up alert ends, and it says what the entry refuses.
func TestSetGuardLinkedOnlyOnAnEntryWithNoModeRecordsIt(t *testing.T) {
	f, c, file := disableFixture(t, false)
	legacyEntryFile(t, f, file)
	r, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: alice.eppn, Guard: guardLinkedOnly})
	if err != nil || !r.GetFound() {
		t.Fatalf("SetGuard: %v, %v", r, err)
	}
	if len(r.Warnings) != 1 || strings.Contains(r.Warnings[0], "nothing changed") {
		t.Errorf("warnings %q: want what the entry refuses, not 'nothing changed'", r.Warnings)
	}
	e, ok := f.s.disabled.get(alice.eppn, f.s.now())
	if !ok || e.Mode != guardLinkedOnly {
		t.Errorf("the entry holds mode %q (found %v): want %q recorded", e.Mode, ok, guardLinkedOnly)
	}
}
