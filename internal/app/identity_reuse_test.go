// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

// A person disabled stays disabled when their IdP releases another identifier
// next time (subject-id, pairwise-id, eduPersonPrincipalName,
// eduPersonTargetedID, a persistent NameID): every identifier of a login is
// held to the disabled list, every identifier ever seen is recorded per
// person (identities.go), and a login without the username from an IdP that
// released one is refused while anybody is disabled.

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
	"github.com/go-authn/saml/samltest"
)

const (
	outIn      = "in"
	outRefused = "refused"
)

// outcome is a whole device login as o: in, or refused with access_denied.
// Anything else is a broken test, not an answer.
func outcome(t *testing.T, f *fixture, o assertionOpts) string {
	t.Helper()
	tok, err := f.deviceLogin(o)
	switch {
	case err == nil && tok.AccessToken != "":
		return outIn
	case err != nil && strings.Contains(err.Error(), "access_denied"):
		return outRefused
	}
	t.Fatalf("neither a token nor access_denied: %v", err)
	return ""
}

type outcomeCase struct {
	name string
	o    assertionOpts
	want string
}

func runOutcomes(t *testing.T, f *fixture, cases []outcomeCase) {
	t.Helper()
	for _, tc := range cases {
		if got := outcome(t, f, tc.o); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func persistentNameID(f *fixture, value string) *samltest.NameID {
	return &samltest.NameID{Value: value, Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", SPNameQualifier: f.s.cfg.SAML.EntityID}
}

// Disabled by username while her tokens are live.
func TestDisabledByUsernameWithLiveTokens(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	if _, err := f.deviceLogin(alice); err != nil {
		t.Fatal(err)
	}
	if got := outcome(t, f, assertionOpts{eppn: alice.eppn, eptid: "opaque-alice"}); got != outIn {
		t.Fatalf("before any disabling, a login with a new identifier is %s", got)
	}
	if got := outcome(t, f, bob); got != outIn {
		t.Fatalf("bob before any disabling: %s", got)
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	runOutcomes(t, f, []outcomeCase{
		{"eppn + subject-id, as before", alice, outRefused},
		{"subject-id withheld, eppn released", assertionOpts{eppn: alice.eppn}, outRefused},
		{"eppn withheld, the same subject-id released", assertionOpts{subjectID: alice.subjectID}, outRefused},
		{"eduPersonTargetedID seen with her eppn", assertionOpts{eptid: "opaque-alice"}, outRefused},
		// Nothing ties this one to her: the guard refuses what is not known.
		{"a persistent NameID never seen", assertionOpts{nameID: persistentNameID(f, "opaque-alice-2")}, outRefused},
		{"bob", bob, outIn},
	})
}

// Every identifier of a login counts, not the first one: alice is disabled
// under her subject-id, and comes back with it withheld but her eppn, her
// eduPersonTargetedID or her persistent NameID released next to another.
func TestEveryIdentifierOfALoginIsChecked(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	both := assertionOpts{subjectID: "Z9Y8X7@" + idpScope, eptid: "opaque-zed", nameID: persistentNameID(f, "nid-zed")}
	if got := outcome(t, f, both); got != outIn {
		t.Fatalf("first login: %s", got)
	}
	other := assertionOpts{eppn: "other@" + idpScope, subjectID: "OTHER1@" + idpScope, eptid: "opaque-other"}
	if got := outcome(t, f, other); got != outIn {
		t.Fatalf("somebody else, first login: %s", got)
	}
	subject := idpEntity + "!z9y8x7@" + idpScope
	sub := (&person{subject: subject}).sub(f.s.cfg.salt, &clientBlock{Subject: "public"})
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: sub, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	runOutcomes(t, f, []outcomeCase{
		{"the same identifiers", both, outRefused},
		{"subject-id withheld, eduPersonTargetedID released", assertionOpts{eptid: "opaque-zed"}, outRefused},
		{"subject-id withheld, persistent NameID only", assertionOpts{nameID: persistentNameID(f, "nid-zed")}, outRefused},
		{"first identifier unknown, another one is a disabled person's", assertionOpts{eppn: "new@" + idpScope, eptid: "opaque-zed"}, outRefused},
		{"somebody else", other, outIn},
	})
}

// The record is made at a login that carries several identifiers, and read by
// the disable that comes later: identifiers seen at different times are tied
// by the login that carried them together, and survive the tokens.
func TestIdentifiersSeenLaterAreRecordedForThePerson(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	if _, err := f.deviceLogin(alice); err != nil { // eppn + subject-id
		t.Fatal(err)
	}
	// A later login ties a targeted ID to the same person.
	if got := outcome(t, f, assertionOpts{eppn: alice.eppn, eptid: "opaque-alice"}); got != outIn {
		t.Fatalf("login with a new identifier: %s", got)
	}
	// Everything she holds lapses.
	if _, err := f.s.revokePerson(alice.eppn); err != nil {
		t.Fatal(err)
	}
	if got := f.s.entrySubjects(alice.eppn); len(got) != 3 {
		t.Fatalf("entrySubjects after the tokens are gone: %q, want eppn, subject-id and targeted ID", got)
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	runOutcomes(t, f, []outcomeCase{
		{"subject-id alone", assertionOpts{subjectID: alice.subjectID}, outRefused},
		{"targeted ID alone", assertionOpts{eptid: "opaque-alice"}, outRefused},
	})
	people, _ := f.s.disabled.list(f.s.now())
	if len(people) != 1 || len(people[0].Subjects) != 3 {
		t.Fatalf("the entry holds %+v, want the three identifiers", people)
	}
}

// The record is in the state database: it outlives a restart.
func TestIdentityRecordSurvivesARestart(t *testing.T) {
	f, _ := stateFixture(t)
	f.deviceTokenAs("rclone", assertionOpts{eppn: alice.eppn, subjectID: alice.subjectID, eptid: "opaque-alice"}, "openid")
	f.restart(t) // a new provider on the same database, nothing in memory
	names, ids := f.s.identities.closure(&person{subject: idpEntity + "!" + strings.ToLower(alice.subjectID)})
	if len(names) != 1 || len(ids) < 3 {
		t.Errorf("closure after a restart: %q %q", names, ids)
	}
}

// While a person is disabled, an institution they were recorded at lets in
// what is already recorded, and nothing else; lifting the entry lets it in.
func TestUnknownIdentityAtAGuardedIdPIsRefused(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	known := assertionOpts{subjectID: "KNOWN@" + idpScope}
	for _, o := range []assertionOpts{alice, known} {
		if got := outcome(t, f, o); got != outIn {
			t.Fatalf("nobody disabled: %s", got)
		}
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test", Guard: guardStrict}); err != nil {
		t.Fatal(err)
	}
	runOutcomes(t, f, []outcomeCase{
		// Recorded, but with no username its own institution released: strict
		// cannot tell it from the disabled person's other identifier.
		{"recorded without a username", known, outRefused},
		{"never recorded, with a username", bob, outRefused},
		{"never recorded, without one", assertionOpts{subjectID: "NEWBIE@" + idpScope}, outRefused},
	})
	if _, err := c.EnablePerson(t.Context(), &adminv1.EnablePersonRequest{Username: alice.eppn}); err != nil {
		t.Fatal(err)
	}
	if got := outcome(t, f, bob); got != outIn {
		t.Errorf("after the entry is lifted: %s", got)
	}
}

// A person never seen here, disabled by name or by sub, arrives under an
// identifier nothing ties to the name, whichever the IdP releases: the guard
// refuses them (it was the evasion of a disable by sub that 4e03d38 left).
func TestAnUnlinkedIdentifierOfADisabledPersonIsRefused(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	runOutcomes(t, f, []outcomeCase{
		{"never seen, subject-id only", assertionOpts{subjectID: alice.subjectID}, outRefused},
		{"by name", alice, outRefused},
	})
}

// Disabled by sub, a person the IdP never released a username for comes back
// under every other identifier: the three rows of the advisory's third scenario.
func TestDisabledBySubIsEvadedByNoIdentifier(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	first := assertionOpts{subjectID: "SUBONLY@" + idpScope}
	if got := outcome(t, f, first); got != outIn {
		t.Fatalf("first login: %s", got)
	}
	sub := (&person{subject: idpEntity + "!subonly@" + idpScope}).sub(f.s.cfg.salt, &clientBlock{Subject: "public"})
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: sub, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	runOutcomes(t, f, []outcomeCase{
		{"as before", first, outRefused},
		{"subject-id withheld, eptid released", assertionOpts{eptid: "opaque-sub"}, outRefused},
		{"persistent NameID only", assertionOpts{nameID: persistentNameID(f, "opaque-sub-2")}, outRefused},
		{"eppn released", assertionOpts{eppn: "subonly@" + idpScope}, outRefused},
	})
}

// A restart without a state block, or on a database written before the record
// existed, forgets who is who; the disabled entry does not forget where.
func TestTheGuardOutlivesAnEmptyRecord(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	if got := outcome(t, f, assertionOpts{eppn: alice.eppn, eptid: "opaque-alice"}); got != outIn {
		t.Fatalf("first login: %s", got)
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	f.s.identities = newIdentities(f.s.now)
	runOutcomes(t, f, []outcomeCase{
		{"eptid alone", assertionOpts{eptid: "opaque-alice"}, outRefused},
		{"persistent NameID alone", assertionOpts{nameID: persistentNameID(f, "opaque-alice-2")}, outRefused},
	})
}

// A refused login ties nobody to anybody: a disabled person who sends the
// address of somebody else is refused and records nothing.
func TestARefusedLoginIsNotRecorded(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	for _, o := range []assertionOpts{alice, bob} {
		if got := outcome(t, f, o); got != outIn {
			t.Fatalf("first login: %s", got)
		}
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	before := f.s.identities.bytes
	if got := outcome(t, f, assertionOpts{eppn: alice.eppn, subjectID: bob.subjectID, eptid: "attacker-eptid"}); got != outRefused {
		t.Fatalf("disabled person with bob's subject-id: %s", got)
	}
	if after := f.s.identities.bytes; after != before {
		t.Errorf("a refused login changed the record: %d bytes, then %d", before, after)
	}
	if got := outcome(t, f, bob); got != outIn {
		t.Errorf("bob after: %s", got)
	}
}

// At a bound the record says so: a login is let in while nobody is disabled,
// and refused once somebody is.
func TestAFullRecordFailsClosedWhileAPersonIsDisabled(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	for _, o := range []assertionOpts{alice, bob} {
		if got := outcome(t, f, o); got != outIn {
			t.Fatalf("first login: %s", got)
		}
	}
	f.s.identities.maxBytes = f.s.identities.bytes
	more := assertionOpts{eppn: bob.eppn, subjectID: bob.subjectID, eptid: "bob-more"}
	if got := outcome(t, f, more); got != outIn {
		t.Fatalf("a full record, nobody disabled: %s", got)
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	more.eptid = "bob-more-again"
	if got := outcome(t, f, more); got != outRefused {
		t.Errorf("a full record, somebody disabled: %s", got)
	}
	if got := outcome(t, f, bob); got != outIn {
		t.Errorf("a login the record already holds: %s", got)
	}
}

// The same username at two institutions is two people.
func TestTheSameUsernameAtTwoIdPsIsTwoPeople(t *testing.T) {
	f, _, _ := disableFixture(t, false)
	a := &person{subject: idpEntity + "!a", username: "jdoe", idp: idpEntity}
	b := &person{subject: otherIdP + "!b", username: "jdoe", idp: otherIdP}
	for _, p := range []*person{a, b} {
		if err := f.s.identities.observe(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, ids := f.s.identities.closure(b); slices.Contains(ids, a.subject) {
		t.Errorf("closure of B holds A: %q", ids)
	}
	sub := a.sub(f.s.cfg.salt, &clientBlock{Subject: "public"})
	if _, _, err := f.s.disablePerson(sub, "test", "test", time.Time{}); err != nil {
		t.Fatal(err)
	}
	now := f.s.now()
	if !f.s.disabledPerson(a, now) {
		t.Error("A is not disabled by her sub")
	}
	if f.s.disabledPerson(b, now) {
		t.Error("B, who has A's username at another institution, is disabled")
	}
}

// The bounds are errors, never a silent drop: past 64 identifiers, past the
// length of one, past the rows and the bytes.
func TestTheRecordBoundsAreErrors(t *testing.T) {
	ids := func(prefix string, n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("%s%d", prefix, i))
		}
		return out
	}
	r := newIdentities(time.Now)
	if err := r.observe(&person{subject: "s", ids: ids("x", maxIdentityIDs), idp: "i"}); !errors.Is(err, errIdentityTooMany) {
		t.Errorf("65 identifiers in one assertion: %v", err)
	}
	// 64 identifiers and a username: 65 keys, though neither list passes 64.
	if err := r.observe(&person{subject: "s", ids: ids("y", maxIdentityIDs-1), username: "u", idp: "i"}); !errors.Is(err, errIdentityTooMany) {
		t.Errorf("65 keys in one assertion: %v", err)
	}
	if err := r.observe(&person{subject: "s", ids: []string{strings.Repeat("l", maxIdentityLen+1)}, idp: "i"}); !errors.Is(err, errIdentityTooLong) {
		t.Errorf("a long identifier: %v", err)
	}
	// Two groups of 40, then a login that ties them: 80 do not fit.
	for _, g := range []string{"a", "b"} {
		if err := r.observe(&person{subject: g, ids: ids(g, 39), idp: "i"}); err != nil {
			t.Fatal(err)
		}
	}
	tie := &person{subject: "a", ids: []string{"b0"}, idp: "i"}
	if err := r.observe(tie); !errors.Is(err, errIdentityTooMany) {
		t.Errorf("a merge past 64: %v", err)
	}
	if _, got := r.closure(&person{subject: "b"}); slices.Contains(got, "a0") {
		t.Errorf("a refused merge was done: %q", got)
	}
	small := newIdentities(time.Now)
	small.maxRows = 1
	if err := small.observe(&person{subject: "s1", idp: "i"}); err != nil {
		t.Fatal(err)
	}
	if err := small.observe(&person{subject: "s2", idp: "i"}); !errors.Is(err, errIdentityFull) {
		t.Errorf("past the rows: %v", err)
	}
	if err := small.observe(&person{subject: "s1", ids: []string{"more"}, idp: "i"}); err != nil {
		t.Errorf("a person already there, at the bound: %v", err)
	}
	tiny := newIdentities(time.Now)
	tiny.maxBytes = 10
	if err := tiny.observe(&person{subject: "s", idp: "i"}); !errors.Is(err, errIdentityFull) {
		t.Errorf("past the bytes: %v", err)
	}
}

// Rows that share an identifier (a crash between the two writes of a merge)
// become one person at load, whatever order the map gives them.
func TestLoadMergesRowsThatShareAnIdentifier(t *testing.T) {
	for range 40 {
		r := newIdentities(time.Now)
		later := time.Now().Add(time.Hour)
		for k, row := range map[string]identityRow{
			"p-1": {IDs: []string{"a", "b"}},
			"p-2": {IDs: []string{"b"}},
			"p-3": {IDs: []string{"c", "a"}},
		} {
			if err := r.rows.put(k, row, later); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.index(); err != nil {
			t.Fatal(err)
		}
		_, ids := r.closure(&person{subject: "b"})
		for _, want := range []string{"a", "b", "c"} {
			if !slices.Contains(ids, want) {
				t.Fatalf("closure of b: %q, want a, b and c", ids)
			}
		}
		if len(r.groups) != 1 {
			t.Fatalf("%d groups, want 1", len(r.groups))
		}
	}
}

// A lookup never queues behind the writers: closure answers while a writer
// holds the writers' lock (wmu), which is held across the database. (It may
// wait for the one row write in progress, never for the writers' queue.)
func TestClosureDoesNotWaitForAWriter(t *testing.T) {
	r := newIdentities(time.Now)
	r.wmu.Lock()
	defer r.wmu.Unlock()
	done := make(chan struct{})
	go func() {
		r.closure(&person{subject: "s", username: "u", idp: "i"})
		recorded(r, &person{subject: "s"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("closure waits for the writers' lock")
	}
}

// The confirmation for the account page is a login too: a disabled person, by
// any of their identifiers, does not get a handle, and somebody else does.
func TestAccountConfirmationRefusesADisabledPerson(t *testing.T) {
	f := newFixture(t, localClients+fmt.Sprintf("disabled_file = %q\n", filepath.ToSlash(filepath.Join(t.TempDir(), "disabled.json"))))
	confirm := func(o assertionOpts) (int, bool) {
		t.Helper()
		_, res := f.federatedConfirm(o)
		body := readBody(res)
		return res.StatusCode, openHandleField.MatchString(body)
	}
	for _, o := range []assertionOpts{alice, bob} {
		if st, h := confirm(o); st != 200 || !h {
			t.Fatalf("before any disabling: %d, handle %v", st, h)
		}
	}
	if _, _, err := f.s.disablePerson(alice.eppn, "test", "test", time.Time{}); err != nil {
		t.Fatal(err)
	}
	for name, o := range map[string]assertionOpts{
		"eppn + subject-id":     alice,
		"subject-id alone":      {subjectID: alice.subjectID},
		"a username-less login": {subjectID: "NEWBIE@" + idpScope},
	} {
		if st, h := confirm(o); st != 403 || h {
			t.Errorf("%s: %d, handle %v, want 403 and none", name, st, h)
		}
	}
	if st, h := confirm(bob); st != 200 || !h {
		t.Errorf("somebody else: %d, handle %v", st, h)
	}
}

// A login with no subject is not recorded, and an empty name names nobody.
func TestIdentityRecordEdges(t *testing.T) {
	r := newIdentities(time.Now)
	if err := r.observe(&person{username: "u", idp: "i"}); err != nil {
		t.Fatal(err)
	}
	if recorded(r, &person{username: "u", idp: "i"}) {
		t.Error("a login with no subject was recorded")
	}
	if ids := r.subjectsFor("", nil); ids != nil {
		t.Errorf("subjectsFor an empty name: %q", ids)
	}
	if err := r.observe(&person{subject: "s", username: "U", idp: "i"}); err != nil {
		t.Fatal(err)
	}
	if ids := r.subjectsFor("", func(string) []string { return []string{""} }); ids != nil {
		t.Errorf("subjectsFor an empty name: %q", ids)
	}
	names, ids := r.closure(&person{subject: "s", idp: "i"})
	if len(names) != 1 || names[0] != "u" || len(ids) != 2 {
		t.Errorf("closure: %q %q (the name is kept without its institution, folded)", names, ids)
	}
	// A name is not matched as a sub when the caller says it is an address.
	called := false
	r.subjectsFor("u@x", nil)
	r.subjectsFor("zz", func(string) []string { called = true; return nil })
	if !called {
		t.Error("a sub is never looked for")
	}
}

// A record that cannot be read from the state database is an error, not an
// empty record.
func TestIdentityRecordUnreadableStateIsAnError(t *testing.T) {
	f, _ := stateFixture(t)
	if err := f.s.state.b.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.s.identities.persist(f.s.state); err == nil {
		t.Error("no error from a closed database")
	}
}

// persistStores stops at an identity record it cannot read, though every other
// store reads fine.
func TestPersistStoresStopsAtAnUnreadableIdentityRecord(t *testing.T) {
	f, _ := stateFixture(t)
	db := f.s.state.b.db
	if _, err := db.Exec(`INSERT INTO bridge_state (kind, k, v, expires) VALUES ('identity', 'bad', 'x', 'not-a-time')`); err != nil {
		t.Fatal(err)
	}
	if err := f.s.persistStores(); err == nil {
		t.Error("persistStores read an identity row it cannot scan")
	}
}

// The checks cost nothing while nobody is disabled: no identifier is looked up
// and no sub is computed.
func TestChecksAreFreeWhileNobodyIsDisabled(t *testing.T) {
	f, _, _ := disableFixture(t, false)
	who := &person{subject: idpEntity + "!x", username: "x@u.test", ids: []string{"a", "b"}}
	now := f.s.now()
	if n := testing.AllocsPerRun(20, func() { f.s.disabledPerson(who, now) }); n != 0 {
		t.Errorf("disabledPerson allocates %v times with nobody disabled", n)
	}
	ids := []string{idpEntity + "!x", idpEntity + "!y"}
	if n := testing.AllocsPerRun(20, func() { f.s.disabledBySub(ids, now) }); n != 0 {
		t.Errorf("disabledBySub allocates %v times with no sub disabled", n)
	}
}

// The two lookups behind the checks, on their own: an entry that lists an
// identifier, and an entry that is a sub (public, or pairwise for a client).
func TestDisabledListLookups(t *testing.T) {
	f, _, _ := disableFixture(t, false)
	f.s.cfg.Clients = append(f.s.cfg.Clients, clientBlock{ID: "pw-client", Subject: "pairwise"})
	now := f.s.now()
	d := f.s.disabled
	if err := d.set(false, "listed@u.test", disabledEntry{Since: now, Subjects: []string{"idp!listed"}}, now); err != nil {
		t.Fatal(err)
	}
	if err := d.set(false, "gone@u.test", disabledEntry{Since: now, Until: now.Add(-1), Subjects: []string{"idp!gone"}}, now); err != nil {
		t.Fatal(err)
	}
	if !d.personAny(nil, []string{"idp!other", "idp!listed"}, now) {
		t.Error("an identifier an entry lists is not found")
	}
	if d.personAny(nil, []string{"idp!other"}, now) {
		t.Error("an identifier nobody lists is found")
	}
	if d.personAny(nil, []string{"idp!gone"}, now) {
		t.Error("an identifier of an entry no longer in force is found")
	}
	if !d.personAny([]string{"LISTED@u.test"}, nil, now) {
		t.Error("a username is not folded")
	}

	subject := idpEntity + "!sub-person"
	public := (&person{subject: subject}).sub(f.s.cfg.salt, &clientBlock{Subject: "public"})
	pairwise := (&person{subject: subject}).sub(f.s.cfg.salt, &clientBlock{ID: "pw-client", Subject: "pairwise"})
	if f.s.disabledBySub([]string{subject}, now) {
		t.Fatal("disabled by a sub nobody disabled")
	}
	for name, sub := range map[string]string{"public": public, "pairwise": pairwise} {
		if err := d.set(false, "by-"+name, disabledEntry{Since: now, Sub: sub}, now); err != nil {
			t.Fatal(err)
		}
		if !f.s.disabledBySub([]string{"", idpEntity + "!x", subject}, now) {
			t.Errorf("a %s sub is not matched", name)
		}
		if f.s.disabledBySub([]string{"", idpEntity + "!x"}, now) {
			t.Errorf("a %s sub matches somebody else", name)
		}
		if _, err := d.lift(false, "by-"+name, now); err != nil {
			t.Fatal(err)
		}
	}
	if !d.anyPerson(now) {
		t.Error("anyPerson: an entry is in force")
	}
}

// A write the database refuses is an error and changes nothing; a login the
// record already holds is not written at all.
func TestIdentityWritesThatFail(t *testing.T) {
	f, _ := stateFixture(t)
	r := f.s.identities
	a := &person{subject: "s1", ids: []string{"e1"}, idp: "i"}
	if err := r.observe(a); err != nil {
		t.Fatal(err)
	}
	writes := 0
	f.s.state.fail = func(kind, k string) error { writes++; return nil }
	if err := r.observe(a); err != nil {
		t.Errorf("a login the record holds: %v", err)
	}
	if writes != 0 {
		t.Errorf("a login the record holds was written %d times", writes)
	}
	if err := r.observe(&person{subject: "s1", ids: []string{"e2"}, idp: "i"}); err != nil || writes != 1 {
		t.Errorf("a new identifier of a person: %v, %d writes", err, writes)
	}
	// The table at its bound refuses a new row, and the login is not indexed.
	r.rows.max = len(r.rows.m)
	b := &person{subject: "s2", idp: "i"}
	if err := r.observe(b); !errors.Is(err, errFull) {
		t.Errorf("a row the table refuses: %v", err)
	}
	if recorded(r, b) {
		t.Error("a refused row was indexed")
	}
}

// recorded says whether any identifier or username of who is in the record.
func recorded(r *identities, who *person) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range who.identityKeys() {
		if _, ok := r.byKey[k]; ok {
			return true
		}
	}
	return false
}

// What is live under an identifier the record has never seen is still listed
// in the entry: the entry lists both identifiers.
func TestAnEntryListsAnUnrecordedLiveIdentifier(t *testing.T) {
	f, _, _ := disableFixture(t, false)
	if err := f.s.identities.observe(&person{subject: "s1", username: "carol", idp: idpEntity}); err != nil {
		t.Fatal(err)
	}
	f.s.issued.put("jti-x", issuedToken{subject: "s-unrecorded", username: "carol", idp: idpEntity}, f.s.now().Add(time.Hour))
	if ids := f.s.entrySubjects("carol"); len(ids) != 2 {
		t.Errorf("entrySubjects: %q; want both identifiers", ids)
	}
}
