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
	"fmt"
	"path/filepath"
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
	if got := outcome(t, f, assertionOpts{eptid: "opaque-alice"}); got != outIn {
		t.Fatalf("before any disabling, a login without a username is %s", got)
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	runOutcomes(t, f, []outcomeCase{
		{"eppn + subject-id, as before", alice, outRefused},
		{"subject-id withheld, eppn released", assertionOpts{eppn: alice.eppn}, outRefused},
		{"eppn withheld, the same subject-id released", assertionOpts{subjectID: alice.subjectID}, outRefused},
		{"eppn + subject-id withheld, eduPersonTargetedID released", assertionOpts{eptid: "opaque-alice"}, outRefused},
		{"eppn + subject-id withheld, persistent NameID only", assertionOpts{nameID: persistentNameID(f, "opaque-alice-2")}, outRefused},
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
		{"somebody else", assertionOpts{eppn: "other@" + idpScope, subjectID: "OTHER1@" + idpScope, eptid: "opaque-other"}, outIn},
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
	if !f.s.identities.releasedUsername(idpEntity) {
		t.Error("the IdP that released a username is forgotten")
	}
	names, ids := f.s.identities.closure(&person{subject: idpEntity + "!" + strings.ToLower(alice.subjectID)})
	if len(names) != 1 || len(ids) < 3 {
		t.Errorf("closure after a restart: %q %q", names, ids)
	}
}

// A username the IdP released before and now withholds is refused while
// anybody is disabled -- and not before, nor for an IdP that never released one.
func TestMissingUsernameFailsClosed(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	if _, err := f.deviceLogin(alice); err != nil {
		t.Fatal(err)
	}
	only := assertionOpts{subjectID: "NEWBIE@" + idpScope}
	if got := outcome(t, f, only); got != outIn {
		t.Fatalf("nobody disabled: %s", got)
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: "somebody-else@" + idpScope, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	if got := outcome(t, f, only); got != outRefused {
		t.Errorf("username withheld while a person is disabled: %s", got)
	}
	if got := outcome(t, f, bob); got != outIn {
		t.Errorf("a login with a username: %s", got)
	}
}

// Not every case can be decided: a person never seen here, disabled by name,
// arrives under an identifier nothing ties to the name. What is refused is
// stated in the tests above; this one states what is not, so that a change to
// it is deliberate.
func TestUnlinkableIdentifierIsNotRefused(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	// First, while no IdP has released a username here (the fail-closed rule
	// of loginRefused would otherwise refuse it).
	if got := outcome(t, f, assertionOpts{subjectID: alice.subjectID}); got != outIn {
		t.Errorf("never seen, subject-id only: nothing ties it to the name: %s, want %s", got, outIn)
	}
	if got := outcome(t, f, alice); got != outRefused {
		t.Errorf("by name: %s", got)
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
	if st, h := confirm(alice); st != 200 || !h {
		t.Fatalf("before any disabling: %d, handle %v", st, h)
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

// A provider with no record (nil) answers as one with an empty record, and a
// login with no subject is not recorded.
func TestIdentityRecordEdges(t *testing.T) {
	var none *identities
	if err := none.observe(&person{subject: "s", username: "u", idp: "i"}); err != nil {
		t.Error(err)
	}
	if err := none.persist(nil); err != nil {
		t.Error(err)
	}
	if none.releasedUsername("i") || none.subjectsFor("u", nil) != nil {
		t.Error("a nil record knows something")
	}
	names, ids := none.closure(&person{subject: "s", username: "U", ids: []string{"a"}})
	if len(names) != 1 || names[0] != "u" || len(ids) != 2 {
		t.Errorf("closure of a nil record: %q %q", names, ids)
	}

	r := newIdentities(time.Now)
	if err := r.observe(&person{username: "u", idp: "i"}); err != nil {
		t.Fatal(err)
	}
	if r.releasedUsername("i") {
		t.Error("a login with no subject was recorded")
	}
	if got := r.subjectsFor("", nil); got != nil {
		t.Errorf("subjectsFor an empty name: %q", got)
	}
	if err := r.observe(&person{subject: "s", username: "u", idp: "i"}); err != nil {
		t.Fatal(err)
	}
	if got := r.subjectsFor("", func(string) []string { return []string{""} }); got != nil {
		t.Errorf("subjectsFor an empty name: %q", got)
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
