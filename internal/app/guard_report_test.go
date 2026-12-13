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
