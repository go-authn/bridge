package app

import (
	"bytes"
	"os"
	"strings"
	"testing"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
)

// legacyEntryFile is the disabled file of the version before the guard modes:
// an entry listing identifiers, with no mode.
func legacyEntryFile(t *testing.T, f *fixture, file string) {
	t.Helper()
	old := `{"people":{"` + alice.eppn + `":{"since":"2026-01-01T00:00:00Z","subjects":["` + idpEntity + "!" + strings.ToLower(alice.subjectID) + `"],"idps":["` + otherIdP + `"]}}}`
	if err := os.WriteFile(file, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := loadDisabled(file)
	if err != nil {
		t.Fatal(err)
	}
	f.s.disabled = d
	f.s.identities = newIdentities(f.s.now)
}

// The database of the version before the guard modes has no identity rows, and
// its disabled entry has no mode. Under strict, every login but hers is refused
// before it is recorded: the record stays empty, nobody ever becomes named, and
// the outage never ends by itself. The entry loads as linked-only, and the
// start-up log says so and how to switch it.
func TestAnUpgradedEmptyRecordDoesNotLockEveryoneOut(t *testing.T) {
	f, c, file := disableFixture(t, false)
	legacyEntryFile(t, f, file)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	f.s.warnUnlinkedEntries()
	startUp := f.logs(&logs)
	for _, want := range []string{alice.eppn, "ALERT", guardLinkedOnly, "SetGuard", guardStrict} {
		if !strings.Contains(startUp, want) {
			t.Errorf("the start-up alert lacks %q: %q", want, startUp)
		}
	}
	if got := outcome(t, f, bob); got != outIn {
		t.Errorf("bob, never seen, under an entry from before the field: %s", got)
	}
	list, err := c.ListDisabled(t.Context(), &adminv1.ListDisabledRequest{})
	if err != nil || len(list.People) != 1 || list.People[0].Guard != guardLinkedOnly {
		t.Errorf("listed %+v, %v: want linked-only", list, err)
	}
	// Once the record is populated the operator switches it, and it holds.
	if _, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: alice.eppn, Guard: guardStrict}); err != nil {
		t.Fatal(err)
	}
	var again bytes.Buffer
	gLogInto(f, &again)
	f.s.warnUnlinkedEntries()
	if out := f.logs(&again); strings.Contains(out, "ALERT") {
		t.Errorf("a switched entry is still alerted: %q", out)
	}
	if got := outcome(t, f, assertionOpts{eppn: "carol@" + idpScope}); got != outRefused {
		t.Errorf("a stranger under the entry switched to strict: %s", got)
	}
}

// An entry made now is strict whatever the default of an entry with no mode.
func TestANewEntryIsStrictAndSaysSo(t *testing.T) {
	f, c, file := disableFixture(t, false)
	gDisable(t, c, alice.eppn, "")
	e, ok := f.s.disabled.get(alice.eppn, f.s.now())
	if !ok || e.Mode != defaultGuardMode || defaultGuardMode != guardStrict {
		t.Errorf("a new entry holds mode %q, %v", e.Mode, ok)
	}
	data, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(data), `"mode": "strict"`) && !strings.Contains(string(data), `"mode":"strict"`) {
		t.Errorf("the file does not hold the mode: %s, %v", data, err)
	}
}
