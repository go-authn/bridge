// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

// The two modes of a person entry (disable.go). Strict refuses, besides the
// person, every login the record cannot tie to a username its own institution
// released; linked-only refuses only what the record links to the person. Both
// are asserted on the same rows: the evasions found in review (an eptid-only
// row, a NameID, a homonym at another institution, the cap, a restart, an
// upgrade) are the rows where the two differ.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
	"github.com/go-authn/saml"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func gPerson(t *testing.T, f *fixture, idp string, attrs map[string][]string) *person {
	t.Helper()
	p, err := newPerson(&saml.Assertion{IdP: &saml.IdP{EntityID: idp}, Attributes: attrs}, f.s.cfg.Claims)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// gLogInto sends the server's log to into, under the lock the server logs
// under: the metrics goroutine of the fixture is already running.
func gLogInto(f *fixture, into *bytes.Buffer) {
	f.s.logMu.Lock()
	defer f.s.logMu.Unlock()
	f.s.log = into
}

// gLogin is the end of a login: "" when it is let in.
func gLogin(f *fixture, p *person) string { return f.s.loginRefused(p) }

func gSub(f *fixture, subject string) string {
	return (&person{subject: subject}).sub(f.s.cfg.salt, &clientBlock{Subject: "public"})
}

func gDisable(t *testing.T, c adminv1.AdminServiceClient, name, guard string) *adminv1.DisablePersonResponse {
	t.Helper()
	r, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: name, Reason: "test", Guard: guard})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func gSeen(t *testing.T, f *fixture, o ...assertionOpts) {
	t.Helper()
	for _, x := range o {
		if _, err := f.deviceLogin(x); err != nil {
			t.Fatal(err)
		}
	}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// The default for a NEW entry is one constant; an entry stored with no mode
// (written before the field) is linked-only, never the default.
func TestTheDefaultModeIsOneConstant(t *testing.T) {
	if got := (disabledEntry{}).guardMode(); got != guardLinkedOnly {
		t.Errorf("an entry with no mode is %q, want %q", got, guardLinkedOnly)
	}
	if defaultGuardMode != guardStrict {
		t.Errorf("the default for new entries is %q", defaultGuardMode)
	}
	if !validGuardMode(defaultGuardMode) || validGuardMode("") || validGuardMode("loose") {
		t.Error("only strict and linked-only are modes")
	}
}

// Disabled by username while her tokens are live: the oracle rows.
func TestGuardModesByUsernameWithLiveTokens(t *testing.T) {
	for _, tc := range []struct {
		mode, eptid, nid string
	}{
		{guardStrict, outRefused, outRefused},
		{guardLinkedOnly, outIn, outIn},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			gSeen(t, f, alice, assertionOpts{eptid: "opaque-alice"}, bob)
			gDisable(t, c, alice.eppn, tc.mode)
			runOutcomes(t, f, []outcomeCase{
				{"control: eppn + subject-id", alice, outRefused},
				{"subject-id withheld, eppn released", assertionOpts{eppn: alice.eppn}, outRefused},
				{"eppn withheld, the same subject-id", assertionOpts{subjectID: alice.subjectID}, outRefused},
				{"eppn withheld, an eptid seen before in a row of its own", assertionOpts{eptid: "opaque-alice"}, tc.eptid},
				{"a persistent NameID never seen", assertionOpts{nameID: persistentNameID(f, "opaque-alice-2")}, tc.nid},
				{"control: bob, recorded with his username", bob, outIn},
			})
		})
	}
}

// Disabled by username with nothing of hers live.
func TestGuardModesByUsernameWithNothingLive(t *testing.T) {
	for _, tc := range []struct{ mode, free string }{
		{guardStrict, outRefused},
		{guardLinkedOnly, outIn},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			gDisable(t, c, alice.eppn, tc.mode)
			runOutcomes(t, f, []outcomeCase{
				{"control: eppn + subject-id", alice, outRefused},
				{"eppn withheld, subject-id released", assertionOpts{subjectID: alice.subjectID}, tc.free},
				{"eppn withheld, eptid released", assertionOpts{eptid: "opaque-alice"}, tc.free},
				{"somebody never seen", bob, tc.free},
			})
		})
	}
}

// Disabled by sub, the way to name a person whose IdP releases no username.
func TestGuardModesBySub(t *testing.T) {
	for _, tc := range []struct{ mode, free string }{
		{guardStrict, outRefused},
		{guardLinkedOnly, outIn},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			carol := assertionOpts{subjectID: "Q1W2E3@" + idpScope}
			gSeen(t, f, carol, bob)
			gDisable(t, c, gSub(f, idpEntity+"!"+strings.ToLower(carol.subjectID)), tc.mode)
			runOutcomes(t, f, []outcomeCase{
				{"control: the same subject-id", carol, outRefused},
				{"subject-id withheld, eptid released", assertionOpts{eptid: "opaque-carol"}, tc.free},
				{"subject-id withheld, a persistent NameID", assertionOpts{nameID: persistentNameID(f, "opaque-carol-2")}, tc.free},
				{"subject-id withheld, an eppn now", assertionOpts{eppn: "carol@" + idpScope}, tc.free},
			})
		})
	}
}

// N1: two identifiers of one person, each seen before the disable and never
// together. Known is not "not the disabled person".
func TestAKnownIdentifierInAnotherRowIsStillGuarded(t *testing.T) {
	for _, mode := range []string{guardStrict, guardLinkedOnly} {
		t.Run(mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			eptidOnly := gPerson(t, f, idpEntity, map[string][]string{saml.EduPersonTargetedID: {"opaque-alice"}})
			named := gPerson(t, f, idpEntity, map[string][]string{saml.EduPersonPrincipalName: {alice.eppn}, saml.SubjectID: {alice.subjectID}})
			if why := gLogin(f, eptidOnly); why != "" {
				t.Fatal(why)
			}
			if why := gLogin(f, named); why != "" {
				t.Fatal(why)
			}
			gDisable(t, c, alice.eppn, mode)
			if why := gLogin(f, named); why != "person disabled" {
				t.Errorf("her username and subject-id: %q", why)
			}
			why := gLogin(f, eptidOnly)
			switch mode {
			case guardStrict:
				if why != refusalUnlinked {
					t.Errorf("her eptid, a row with no username: %q, want %q", why, refusalUnlinked)
				}
			case guardLinkedOnly:
				if why != "" {
					t.Errorf("linked-only cannot refuse a row nothing links: %q", why)
				}
			}
		})
	}
}

// N2: a homonym recorded at another institution does not narrow the guard.
func TestAHomonymElsewhereDoesNotNarrowTheGuard(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	f.s.cfg.Claims.Username = "uid"
	homonym := gPerson(t, f, otherIdP, map[string][]string{saml.SubjectID: {"h@other-univ.example"}, saml.UID: {"jdoe"}})
	if why := gLogin(f, homonym); why != "" {
		t.Fatal(why)
	}
	gDisable(t, c, "jdoe", guardStrict)
	for name, p := range map[string]*person{
		"the university's jdoe, uid withheld": gPerson(t, f, idpEntity, map[string][]string{saml.SubjectID: {"jdoe@" + idpScope}}),
		"an eptid at the university, no name": gPerson(t, f, idpEntity, map[string][]string{saml.EduPersonTargetedID: {"opaque-jdoe"}}),
		"a new person at the homonym's IdP":   gPerson(t, f, otherIdP, map[string][]string{saml.SubjectID: {"n@other-univ.example"}}),
	} {
		if why := gLogin(f, p); why == "" {
			t.Errorf("%s: let in", name)
		}
	}
	if why := gLogin(f, gPerson(t, f, idpEntity, map[string][]string{saml.SubjectID: {"jdoe@" + idpScope}, saml.UID: {"jdoe"}})); why != "person disabled" {
		t.Errorf("the university's jdoe, uid released: %q", why)
	}
}

// The cap: nothing more is recorded. Strict refuses, and says it is not the
// person; linked-only lets in what it cannot link.
func TestTheCapUnderBothModes(t *testing.T) {
	for _, mode := range []string{guardStrict, guardLinkedOnly} {
		t.Run(mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			f.s.identities.maxRows = 1
			filler := gPerson(t, f, idpEntity, map[string][]string{saml.SubjectID: {"filler@" + idpScope}})
			if why := gLogin(f, filler); why != "" {
				t.Fatal(why)
			}
			gDisable(t, c, alice.eppn, mode)
			eptid := gPerson(t, f, idpEntity, map[string][]string{saml.EduPersonTargetedID: {"opaque-alice"}})
			why := gLogin(f, eptid)
			if mode == guardStrict && (why == "" || why == "person disabled") {
				t.Errorf("strict, her eptid at the cap: %q, want a guard refusal", why)
			}
			if mode == guardLinkedOnly && why != "" {
				t.Errorf("linked-only, an eptid nothing links: %q", why)
			}
		})
	}
}

// A memory-only restart forgets every row: what the entry lists is all that is
// left to link.
func TestARestartWithoutAStateBlockUnderBothModes(t *testing.T) {
	for _, tc := range []struct{ mode, eptid, bob string }{
		{guardStrict, outRefused, outRefused},
		{guardLinkedOnly, outIn, outIn},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			gSeen(t, f, alice, bob)
			gDisable(t, c, alice.eppn, tc.mode)
			f.s.identities = newIdentities(f.s.now) // the process restarted
			runOutcomes(t, f, []outcomeCase{
				{"eppn + subject-id", alice, outRefused},
				{"subject-id alone (the entry lists it)", assertionOpts{subjectID: alice.subjectID}, outRefused},
				{"an eptid alone", assertionOpts{eptid: "opaque-alice"}, tc.eptid},
				{"bob, forgotten", bob, tc.bob},
			})
		})
	}
}

// An entry written before the mode field, and the database of that version
// with no identity rows: the default mode, and the way out.
func TestAnEntryFromBeforeTheFieldTakesTheDefaultAndCanBeSwitched(t *testing.T) {
	f, c, file := disableFixture(t, false)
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
	list, err := c.ListDisabled(t.Context(), &adminv1.ListDisabledRequest{})
	if err != nil || len(list.People) != 1 || list.People[0].Guard != guardLinkedOnly {
		t.Fatalf("listed %+v, %v: want %q", list, err, guardLinkedOnly)
	}
	runOutcomes(t, f, []outcomeCase{
		{"legacy entry: an eptid", assertionOpts{eptid: "opaque-alice"}, outIn},
		{"legacy entry: her subject-id, listed in the entry", assertionOpts{subjectID: alice.subjectID}, outRefused},
	})
	r, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: alice.eppn, Guard: guardLinkedOnly})
	if err != nil || !r.Found {
		t.Fatalf("SetGuard: %v, %v", r, err)
	}
	d2, err := loadDisabled(file)
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := d2.get(alice.eppn, f.s.now()); !ok || e.Mode != guardLinkedOnly {
		t.Errorf("after a reload: %+v, %v", e, ok)
	}
	if _, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: alice.eppn, Guard: guardStrict}); err != nil {
		t.Fatal(err)
	}
	if got := outcome(t, f, assertionOpts{eptid: "opaque-alice"}); got != outRefused {
		t.Errorf("back to strict: %s", got)
	}
}

func TestSetGuardRefusesWhatIsNotAMode(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	gDisable(t, c, alice.eppn, "")
	if _, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: alice.eppn, Guard: "loose"}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("a bad mode: %v", err)
	}
	if r, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: "nobody@" + idpScope, Guard: guardStrict}); err != nil || r.Found {
		t.Errorf("nobody disabled: %v, %v", r, err)
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: bob.eppn, Guard: "loose"}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("disabling in a bad mode: %v", err)
	}
	if _, ok := f.s.disabled.get(bob.eppn, f.s.now()); ok {
		t.Error("a refused disable left an entry")
	}
}

// An old file's duplicate entries keep the stricter mode.
func TestTheStricterModeWinsAtLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "d.json")
	data := `{"people":{"Alice":{"since":"2026-01-01T00:00:00Z","mode":"linked-only"},"alice":{"since":"2026-01-01T00:00:00Z","mode":"strict"}}}`
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := loadDisabled(file)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := d.get("alice", time.Now()); e.guardMode() != guardStrict {
		t.Errorf("merged to %q", e.guardMode())
	}
}

// N3: a merge past the identifier cap is refused and leaves two rows. Strict
// refuses the login that asked for it; linked-only lets it in. Either way the
// two rows stay apart, which the log says (ALERT).
func TestAMergePastTheCapStaysTwoRows(t *testing.T) {
	mk := func(prefix string, n int) *person {
		p := &person{subject: prefix + "0", idp: idpEntity, username: "u" + prefix}
		for i := 0; i < n; i++ {
			p.ids = append(p.ids, fmt.Sprintf("%s%d", prefix, i))
		}
		return p
	}
	for _, mode := range []string{guardStrict, guardLinkedOnly} {
		t.Run(mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			var logs bytes.Buffer
			gLogInto(f, &logs)
			if err := f.s.identities.observe(mk("a", 40)); err != nil {
				t.Fatal(err)
			}
			noName := mk("b", 40)
			noName.username = ""
			if err := f.s.identities.observe(noName); err != nil {
				t.Fatal(err)
			}
			link := &person{subject: "a0", ids: []string{"a0", "b0"}, idp: idpEntity, username: "ua"}
			if err := f.s.identities.observe(link); err != errIdentityTooMany {
				t.Fatalf("the merge: %v, want %v", err, errIdentityTooMany)
			}
			gLogin(f, link) // the login that asked for the merge is alerted
			// The two rows are one person, apart for good. Disable her by the
			// username of the first; the second is a row with no username.
			gDisable(t, c, "ua", mode)
			other := &person{subject: "b0", ids: []string{"b0"}, idp: idpEntity}
			why := gLogin(f, other)
			if mode == guardStrict && why != refusalUnlinked {
				t.Errorf("strict, the row the merge left apart: %q, want %q", why, refusalUnlinked)
			}
			if mode == guardLinkedOnly && why != "" {
				t.Errorf("linked-only, a row nothing links: %q", why)
			}
			if !strings.Contains(f.logs(&logs), "ALERT") {
				t.Error("the refused merge is not alerted")
			}
		})
	}
}

// N4: a guard refusal is not "person disabled": its own reason, log line and
// counter, so that an operator can tell a lock-out from a disabled person.
func TestAGuardRefusalIsNamedCountedAndLogged(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	gDisable(t, c, alice.eppn, guardStrict)
	stranger := gPerson(t, f, idpEntity, map[string][]string{saml.SubjectID: {"stranger@" + idpScope}})
	if why := gLogin(f, stranger); why != refusalUnlinked {
		t.Errorf("a stranger: %q", why)
	}
	if n := f.s.counters.get("bridge_guard_refusals_total")["unlinked"]; n != 1 {
		t.Errorf("counter unlinked = %d, want 1", n)
	}
	if !strings.Contains(f.logs(&logs), "guard: refused a login via "+idpEntity) {
		t.Errorf("no guard line in %q", f.logs(&logs))
	}
	if _, ok := counterHelp["bridge_guard_refusals_total"]; !ok {
		t.Error("the counter has no help text")
	}
	gLogin(f, gPerson(t, f, idpEntity, map[string][]string{saml.EduPersonPrincipalName: {alice.eppn}}))
	if n := f.s.counters.get("bridge_guard_refusals_total")["unlinked"]; n != 1 {
		t.Errorf("the disabled person counted as a guard refusal: %d", n)
	}
}

// N5: the account console is a login too, through the same guard.
func TestTheAccountConsoleIsGuarded(t *testing.T) {
	f := newFixture(t, localClients+fmt.Sprintf("disabled_file = %q\n", filepath.ToSlash(filepath.Join(t.TempDir(), "disabled.json"))))
	confirm := func(o assertionOpts) int {
		t.Helper()
		_, res := f.federatedConfirm(o)
		return res.StatusCode
	}
	if st := confirm(bob); st != 200 {
		t.Fatalf("bob before: %d", st)
	}
	away := gPerson(t, f, otherIdP, map[string][]string{saml.EduPersonPrincipalName: {"jdoe@other-univ.example"}})
	if why := gLogin(f, away); why != "" {
		t.Fatal(why)
	}
	if _, _, err := f.s.disablePersonAs("jdoe@other-univ.example", "test", "test", time.Time{}, guardStrict); err != nil {
		t.Fatal(err)
	}
	if st := confirm(assertionOpts{eptid: "opaque-newcomer"}); st != 403 {
		t.Errorf("an unrecorded login at the console under a strict disable: %d, want 403", st)
	}
	if st := confirm(bob); st != 200 {
		t.Errorf("bob, recorded: %d", st)
	}
	if _, err := f.s.setGuard("jdoe@other-univ.example", guardLinkedOnly, "test"); err != nil {
		t.Fatal(err)
	}
	if st := confirm(assertionOpts{eptid: "opaque-newcomer"}); st != 200 {
		t.Errorf("linked-only: %d, want 200", st)
	}
}

// A disable that links nothing says so, to the operator and in the log.
func TestADisableThatLinksNothingWarns(t *testing.T) {
	for _, mode := range []string{guardStrict, guardLinkedOnly} {
		t.Run(mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			var logs bytes.Buffer
			gLogInto(f, &logs)
			gSeen(t, f, alice)
			r := gDisable(t, c, "ghost@"+idpScope, mode)
			if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], mode) {
				t.Errorf("warnings %q", r.Warnings)
			}
			if !strings.Contains(f.logs(&logs), "WARNING") {
				t.Errorf("no warning in the log: %q", f.logs(&logs))
			}
			if r := gDisable(t, c, alice.eppn, mode); len(r.Warnings) != 0 {
				t.Errorf("an entry that links her says %q", r.Warnings)
			}
		})
	}
}

// At start-up, the strict entries that list nothing are named.
func TestStartUpNamesTheStrictEntriesThatLinkNothing(t *testing.T) {
	f, _, _ := disableFixture(t, false)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	now := f.s.now()
	for k, e := range map[string]disabledEntry{
		"strict-empty@x":  {Since: now, Mode: guardStrict},
		"linked-empty@x":  {Since: now, Mode: guardLinkedOnly},
		"strict-listed@x": {Since: now, Mode: guardStrict, Subjects: []string{"i!s"}},
		"legacy@x":        {Since: now, Subjects: []string{"i!s"}},
	} {
		if err := f.s.disabled.set(false, k, e, now); err != nil {
			t.Fatal(err)
		}
	}
	f.s.warnUnlinkedEntries()
	out := f.logs(&logs)
	if !strings.Contains(out, "strict-empty@x") {
		t.Errorf("strict-empty@x is not named: %q", out)
	}
	if !strings.Contains(out, "ALERT") || !strings.Contains(out, "legacy@x") || !strings.Contains(out, "SetGuard") {
		t.Errorf("the entry from before the field is not alerted: %q", out)
	}
	for _, not := range []string{"linked-empty@x", "strict-listed@x"} {
		if strings.Contains(out, not) {
			t.Errorf("%s is named: %q", not, out)
		}
	}
}

// MINOR 2: one institution cannot fill the table.
func TestOneInstitutionCannotFillTheRecord(t *testing.T) {
	r := newIdentities(time.Now)
	r.maxRowsPerIdP = 2
	at := func(idp, id string) *person { return &person{subject: id, username: id, idp: idp} }
	for _, id := range []string{"a1", "a2"} {
		if err := r.observe(at("A", id)); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.observe(at("A", "a3")); !errors.Is(err, errIdentityIdPFull) {
		t.Errorf("a third row at A: %v, want %v", err, errIdentityIdPFull)
	}
	if err := r.observe(at("B", "b1")); err != nil {
		t.Errorf("a row at B: %v", err)
	}
	if err := r.observe(at("A", "a1")); err != nil {
		t.Errorf("a login already recorded at A: %v", err)
	}
	if err := r.observe(&person{subject: "a1", ids: []string{"a1", "a1b"}, username: "a1", idp: "A"}); err != nil {
		t.Errorf("a known person at A with a new identifier: %v", err)
	}
	if n := r.perIdP["A"]; n != 2 {
		t.Errorf("A holds %d rows, want 2", n)
	}
}

// ... and what that costs a login depends on the mode.
func TestAnInstitutionAtItsShareUnderBothModes(t *testing.T) {
	for _, mode := range []string{guardStrict, guardLinkedOnly} {
		t.Run(mode, func(t *testing.T) {
			f, c, _ := disableFixture(t, false)
			f.s.identities.maxRowsPerIdP = 1
			gDisable(t, c, "nobody@"+idpScope, mode)
			first := &person{subject: "one", username: "one", idp: idpEntity}
			second := &person{subject: "two", username: "two", idp: idpEntity}
			if mode == guardLinkedOnly {
				if why := gLogin(f, first); why != "" {
					t.Fatal(why)
				}
				if why := gLogin(f, second); why != "" {
					t.Errorf("linked-only at the share: %q", why)
				}
				return
			}
			if why := gLogin(f, first); why != refusalUnlinked {
				t.Errorf("strict, a first login: %q", why)
			}
		})
	}
}

// A login that names no institution is tied to no username released by one.
func TestNoInstitutionIsNamedAtNoInstitution(t *testing.T) {
	r := newIdentities(time.Now)
	p := &person{subject: "s", username: "u", idp: ""}
	if err := r.observe(p); err != nil {
		t.Fatal(err)
	}
	if r.namedAt(p, "") {
		t.Error("a username with no institution was read as released by one")
	}
}

// Changing the guard of an entry the file cannot be written for is an error,
// and the entry keeps its mode.
func TestSetGuardSaysWhenItCannotSave(t *testing.T) {
	f, _, file := disableFixture(t, false)
	if _, _, err := f.s.disablePersonAs("alice@"+idpScope, "test", "test", time.Time{}, guardStrict); err != nil {
		t.Fatal(err)
	}
	f.s.disabled.mu.Lock()
	f.s.disabled.path = filepath.Join(file, "under-a-file.json")
	f.s.disabled.mu.Unlock()
	if c, err := f.s.setGuard("alice@"+idpScope, guardLinkedOnly, "test"); err == nil || c.found {
		t.Errorf("a guard change that was not saved: %v, %v", c.found, err)
	}
	if e, _ := f.s.disabled.get("alice@"+idpScope, time.Now()); e.guardMode() != guardStrict {
		t.Errorf("the mode changed though nothing was saved: %q", e.guardMode())
	}
}
