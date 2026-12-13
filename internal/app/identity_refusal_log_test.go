// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"bytes"
	"strings"
	"testing"
)

// The line that says a login was refused is throttled as the guard's own line
// is, at the login (acs.go) and at the account console (account.go): a campus
// turned away by a strict entry writes one of each per window, the counters
// still count every refusal.
func TestAGuardRefusalIsSaidOncePerWindowAtEveryEntryPoint(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	gDisable(t, c, alice.eppn, guardStrict)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	for i := 0; i < 5; i++ {
		if got := outcome(t, f, assertionOpts{eppn: "carol@" + idpScope}); got != outRefused {
			t.Fatalf("login %d: %s", i, got)
		}
	}
	for i := 0; i < 5; i++ {
		if _, res := f.federatedConfirm(assertionOpts{eptid: "opaque-newcomer"}); res.StatusCode != 403 {
			t.Fatalf("console %d: %d, want 403", i, res.StatusCode)
		}
	}
	out := f.logs(&logs)
	for _, line := range []string{"login: ", "account: "} {
		if n := strings.Count(out, line+"(no username) via") + strings.Count(out, line+"carol@"+idpScope+" via"); n > 1 {
			t.Errorf("%q: %d refusal lines for 5 refusals, want at most 1", line, n)
		}
	}
	if n := strings.Count(out, " refused: not linked"); n != 2 {
		t.Errorf("%d refused lines for 10 refusals at 2 entry points, want 2:\n%s", n, out)
	}
	if n := f.s.counters.get("bridge_guard_refusals_total")["unlinked"]; n != 10 {
		t.Errorf("the refusals counted: %d, want 10", n)
	}
}
