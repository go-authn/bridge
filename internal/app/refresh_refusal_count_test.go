// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"bytes"
	"testing"
)

// The line of a refused refresh is throttled per institution and reason, so
// the refusal of a second person inside the window is not written: it is still
// counted, as every refusal at the login is.
func TestAThrottledRefusalOfAnotherPersonIsStillCounted(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	tb, err := f.deviceLogin(bob)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := f.deviceLogin(assertionOpts{eppn: "carol@" + idpScope})
	if err != nil {
		t.Fatal(err)
	}
	f.s.identities = newIdentities(f.s.now)
	gDisable(t, c, "nobody@"+idpScope, guardStrict)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	before := f.s.counters.get("bridge_guard_refusals_total")["unlinked"]
	for range 20 {
		if f.refreshWorks(tb) {
			t.Fatal("a strict entry lets a grant of somebody it does not name be refreshed")
		}
	}
	if f.refreshWorks(tc) {
		t.Fatal("a strict entry lets a grant of somebody it does not name be refreshed")
	}
	f.logs(&logs)
	if n := f.s.counters.get("bridge_guard_refusals_total")["unlinked"] - before; n != 21 {
		t.Errorf("%d refusals counted for 21 refused refreshes of two people", n)
	}
}
