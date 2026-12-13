package app

import (
	"bytes"
	"runtime"
	"strings"
	"sync"
	"testing"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
)

// Strict reaches the grants bought before the disable: an access token and a
// refresh token bought through a row with no username are refused too.
func TestStrictReachesGrantsAlreadyIssued(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	gSeen(t, f, alice)
	tok, err := f.deviceLogin(assertionOpts{eptid: "opaque-alice"})
	if err != nil {
		t.Fatal(err)
	}
	if !f.userinfoWorks(tok) {
		t.Fatal("userinfo does not work before the disable")
	}
	gDisable(t, c, alice.eppn, guardStrict)
	if f.userinfoWorks(tok) {
		t.Error("userinfo answers with the access token of an unnamed row, after a strict disable")
	}
	if f.refreshWorks(tok) {
		t.Error("the refresh token of an unnamed row is exchanged, after a strict disable")
	}
}

// Under linked-only the same grant is left alone: the record does not tie it.
func TestLinkedOnlyLeavesTheGrantOfAnUntiedRow(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	gSeen(t, f, bob)
	tok, err := f.deviceLogin(assertionOpts{eptid: "opaque-carol"})
	if err != nil {
		t.Fatal(err)
	}
	gDisable(t, c, alice.eppn, guardLinkedOnly)
	if !f.userinfoWorks(tok) {
		t.Error("linked-only revoked a grant the record does not tie to the person")
	}
}

// Disabling again, with no mode given, keeps the mode in force.
func TestDisablingAgainKeepsTheMode(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	gSeen(t, f, alice, bob)
	gDisable(t, c, alice.eppn, guardLinkedOnly)
	r, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "a better reason"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Disabled.Guard != guardLinkedOnly {
		t.Errorf("mode after the second DisablePerson: %q", r.Disabled.Guard)
	}
	if got := outcome(t, f, assertionOpts{eppn: "dave@" + idpScope}); got != outIn {
		t.Errorf("a newcomer after it: %s", got)
	}
	r, err = c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "again", Guard: guardStrict})
	if err != nil || r.Disabled.Guard != guardStrict {
		t.Errorf("an explicit mode: %+v, %v", r, err)
	}
}

// SetGuard is attributed like the other admin actions.
func TestSetGuardNamesWhoChangedIt(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	gDisable(t, c, alice.eppn, guardStrict)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	if _, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: alice.eppn, Guard: guardLinkedOnly}); err != nil {
		t.Fatal(err)
	}
	out := f.logs(&logs)
	// The admin socket names its caller by peer uid; Windows has none on
	// AF_UNIX, and the caller is the network's name.
	by := "by uid="
	if runtime.GOOS == "windows" {
		by = "by unix"
	}
	if !strings.Contains(out, "guard set to linked-only") || !strings.Contains(out, by) {
		t.Errorf("the change is not attributed: %q", out)
	}
}

// SetGuard and EnablePerson are one locked step each: whatever their order,
// the entry that was lifted is not brought back.
func TestSetGuardDoesNotResurrectALiftedEntry(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	ctx := t.Context()
	for i := 0; i < 300; i++ {
		gDisable(t, c, alice.eppn, guardStrict)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = c.SetGuard(ctx, &adminv1.SetGuardRequest{Username: alice.eppn, Guard: guardLinkedOnly})
		}()
		go func() {
			defer wg.Done()
			_, _ = c.EnablePerson(ctx, &adminv1.EnablePersonRequest{Username: alice.eppn})
		}()
		wg.Wait()
		if _, ok := f.s.disabled.get(alice.eppn, f.s.now()); ok {
			t.Fatalf("round %d: the entry that was enabled is back", i)
		}
	}
}

// A guard refusal is counted in its own label of bridge_logins_total, and its
// log line is throttled: a campus refused 40 times writes one line a window.
func TestGuardRefusalsAreCountedApartAndLoggedOnce(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	gDisable(t, c, alice.eppn, guardStrict)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	for i := 0; i < 5; i++ {
		if got := outcome(t, f, assertionOpts{eppn: "carol@" + idpScope}); got != outRefused {
			t.Fatalf("round %d: %s", i, got)
		}
	}
	if n := f.s.counters.get("bridge_logins_total")["disabled"]; n != 0 {
		t.Errorf("a guard refusal is counted as a disabled login: %d", n)
	}
	if n := f.s.counters.get("bridge_logins_total")["guard_refused"]; n != 5 {
		t.Errorf("guard_refused = %d, want 5", n)
	}
	if n := f.s.counters.get("bridge_guard_refusals_total")["unlinked"]; n != 5 {
		t.Errorf("the refusals counted: %d, want 5", n)
	}
	if n := strings.Count(f.logs(&logs), "guard: refused a login"); n != 1 {
		t.Errorf("%d guard log lines for 5 refusals, want 1", n)
	}
}
