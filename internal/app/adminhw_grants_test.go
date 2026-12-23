// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/fido/mds"
	"github.com/go-authn/webauthn/webauthntest"
)

// Regression tests of the security review of pull request 197 (each was a
// proof of concept that PASSED while the weakness was present).

// What an administrator bought before the rule (a refresh token, a ticket, a
// certificate: everything refused() guards) is held to the rule: a key that no
// longer signs in no longer renews a grant.
func TestAGrantOfAnAdministratorWhoseKeyIsRefusedIsRefused(t *testing.T) {
	for _, c := range []struct {
		name string
		f    func(e *adminEnv, r *passkeyRecord)
	}{
		{"unproven", func(e *adminEnv, r *passkeyRecord) { r.AttestedAAGUID = "" }},
		{"synced", func(e *adminEnv, r *passkeyRecord) { r.BackupEligible = true }},
		{"model removed", func(e *adminEnv, r *passkeyRecord) { r.AttestedAAGUID = someOtherAA }},
		{"model revoked", func(e *adminEnv, r *passkeyRecord) {
			e.mds.set(e.mds.entry(yubikeyBio, "REVOKED", e.attCA.cert))
			e.mds.load(e.s.attest)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newAdminEnv(t)
			bob := e.keyOf("bob", yubikeyBio)
			dave := e.keyOf("dave", yubikeyBio)
			grantOf := func(a *webauthntest.Authenticator, login string) *person {
				rec, ok, err := e.s.passkeys.passkey(passkeyKey(a.ID))
				if err != nil || !ok {
					t.Fatal(err)
				}
				acct, _ := e.s.cfg.Local.store.get(login)
				return e.s.localPerson(acct, rec)
			}
			who, other := grantOf(bob, "bob"), grantOf(dave, "dave")
			if why := e.s.grantRefused(who); why != "" {
				t.Fatalf("control: the clean key's grant is refused: %s", why)
			}
			e.tweak(bob, func(r *passkeyRecord) { c.f(e, r) })
			e.tweak(dave, func(r *passkeyRecord) { c.f(e, r) })
			rec, _, _ := e.s.passkeys.passkey(passkeyKey(bob.ID))
			if e.s.adminKeyCheck(rec, false) == nil {
				t.Fatal("control: the key still signs in, the fixture is wrong")
			}
			if why := e.s.grantRefused(who); why != refusalAdminKey {
				t.Errorf("the grant of a refused administrator key: %q, want %q", why, refusalAdminKey)
			}
			// dave is not an administrator: his grant is not asked for any of it.
			if why := e.s.grantRefused(other); why != "" {
				t.Errorf("a non-administrator's grant: %q", why)
			}
		})
	}
}

// Every token passes issue(), so it refuses an administrator whose key no
// longer signs in, and says why.
func TestIssueRefusesAnAdministratorWhoseKeyIsRefused(t *testing.T) {
	e := newAdminEnv(t)
	bob := e.keyOf("bob", yubikeyBio)
	client, ok := e.s.cfg.client("web")
	if !ok {
		t.Fatal("fixture has no web client")
	}
	grant := func() *person {
		rec, _, _ := e.s.passkeys.passkey(passkeyKey(bob.ID))
		acct, _ := e.s.cfg.Local.store.get("bob")
		return e.s.localPerson(acct, rec)
	}
	if _, _, err := e.s.issue(client, grant(), []string{"openid"}, "", "x"); errors.Is(err, errDisabled) {
		t.Fatalf("control: the clean key's token is refused: %v", err)
	}
	e.tweak(bob, func(r *passkeyRecord) { r.BackupEligible = true })
	_, _, err := e.s.issue(client, grant(), []string{"openid"}, "", "x")
	if !errors.Is(err, errDisabled) || !strings.Contains(err.Error(), refusalAdminKey) {
		t.Errorf("a token for a refused administrator key: %v, want errDisabled naming %q", err, refusalAdminKey)
	}
}

// issue asks about the key BEFORE the kind of account: a refused administrator
// key at a client that takes no local account is a refused key, not a refused
// kind. (The look after the token is stored would otherwise give the same
// refusal, so only the order tells the two guards apart.)
func TestIssueAsksAboutTheAdministratorKeyBeforeTheKind(t *testing.T) {
	e := newAdminEnv(t)
	bob := e.keyOf("bob", yubikeyBio)
	client, _ := e.s.cfg.client("web")
	fed := *client
	fed.Accounts = []string{accountsFederated}
	e.tweak(bob, func(r *passkeyRecord) { r.BackupEligible = true })
	rec, _, _ := e.s.passkeys.passkey(passkeyKey(bob.ID))
	acct, _ := e.s.cfg.Local.store.get("bob")
	who := e.s.localPerson(acct, rec)
	if _, _, err := e.s.issue(&fed, who, []string{"openid"}, "", "x"); !errors.Is(err, errDisabled) {
		t.Fatalf("a refused key at a client taking no local account: %v, want errDisabled", err)
	}
}

// A grant that records no passkey cannot be shown to come from a proven key.
func TestAnAdministratorGrantWithNoPasskeyIsRefused(t *testing.T) {
	e := newAdminEnv(t)
	bob := e.keyOf("bob", yubikeyBio)
	rec, _, _ := e.s.passkeys.passkey(passkeyKey(bob.ID))
	acct, _ := e.s.cfg.Local.store.get("bob")
	who := e.s.localPerson(acct, rec)
	who.credential = ""
	if why := e.s.grantRefused(who); why != refusalAdminKey {
		t.Errorf("an administrator grant with no passkey: %q, want %q", why, refusalAdminKey)
	}
}

// With no current metadata the grant is refused for the service's fault, with
// its own reason (a 503 where a token is asked for).
func TestAnAdministratorGrantDuringAMetadataOutageIsAnOutage(t *testing.T) {
	e := newAdminEnv(t)
	bob := e.keyOf("bob", yubikeyBio)
	rec, _, _ := e.s.passkeys.passkey(passkeyKey(bob.ID))
	acct, _ := e.s.cfg.Local.store.get("bob")
	who := e.s.localPerson(acct, rec)
	if why := e.s.grantRefused(who); why != "" {
		t.Fatalf("control: %q", why)
	}
	e.s.attest = e.mds.verifier(t, t.TempDir(), e.s.logf) // nothing loaded
	if why := e.s.grantRefused(who); why != refusalAdminOutage {
		t.Errorf("during the outage: %q, want %q", why, refusalAdminOutage)
	}
}

// admins_only is asked at every sign-in, not only when the file is loaded.
func TestAdminsOnlyIsAskedAtSignIn(t *testing.T) {
	e := newAdminEnv(t)
	dave := e.keyOf("dave", yubikeyBio)
	bob := e.keyOf("bob", yubikeyBio)
	l := e.s.cfg.Local
	l.AdminsOnly, l.Admins = true, []string{"alice", "bob", "carol"}
	l.adminSet = map[string]bool{"alice": true, "bob": true, "carol": true}
	l.store.only = l.adminSet
	if st, body := e.localLogin(bob, "bob", webauthntest.Options{}); st != 302 {
		t.Fatalf("control: an administrator: %d %s", st, body)
	}
	e.resetThrottle()
	if st, body := e.localLogin(dave, "dave", webauthntest.Options{}); st == 302 {
		t.Errorf("a login outside admins signed in under admins_only: %d %s", st, body)
	}
}

// ... and when the accounts file is read again while running.
func TestAdminsOnlyIsAskedWhenTheFileChanges(t *testing.T) {
	path := writeAccountsFile(t, adminAccountsText())
	st, err := newLocalStore(path, localScope, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	st.now = func() time.Time { return clock }
	var logged []string
	st.logf = func(f string, a ...any) { logged = append(logged, f+" "+strings.Join(argStrings(a), " ")) }
	l := localBlock{Admins: []string{"alice", "bob", "carol", "dave"}, AdminAAGUIDs: []string{yubikeyBio}, AdminsOnly: true, store: st}
	if err := l.checkAdmins(&config{}); err != nil {
		t.Fatalf("control: %v", err)
	}
	if _, ok := st.get("dave"); !ok {
		t.Fatal("control: an administrator is not served")
	}
	if err := os.WriteFile(path, []byte(adminAccountsText()+"\naccount \"mallory\" {\n  name = \"Mallory\"\n}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(5 * time.Second)
	if _, ok := st.get("mallory"); ok {
		t.Error("a login outside admins is served from the changed file under admins_only")
	}
	if !strings.Contains(strings.Join(logged, "\n"), "mallory") {
		t.Errorf("not logged: %v", logged)
	}
	if _, ok := st.get("dave"); !ok {
		t.Error("an administrator is no longer served")
	}
}

// The reason and the kind of each refusal of a grant are the service's answer
// (a 503 for an outage, a sign-in again for a refusal): asserted one by one.
func TestAdminGrantRefusalSaysWhyAndWhetherItIsAnOutage(t *testing.T) {
	e := newAdminEnv(t)
	bob := e.keyOf("bob", yubikeyBio)
	rec, _, _ := e.s.passkeys.passkey(passkeyKey(bob.ID))
	acct, _ := e.s.cfg.Local.store.get("bob")
	who := e.s.localPerson(acct, rec)
	if r := e.s.adminGrantRefusal(who); r != nil {
		t.Fatalf("control: %v", r)
	}
	noKey := *who
	noKey.credential = ""
	if r := e.s.adminGrantRefusal(&noKey); r == nil || r.outage || !strings.Contains(r.Error(), "records no passkey") {
		t.Errorf("a grant with no passkey: %v", r)
	}
	gone := *who
	gone.credential = "no-such-row"
	recovered(t, func() {
		if r := e.s.adminGrantRefusal(&gone); r == nil || r.outage || !strings.Contains(r.Error(), "reading the passkey of a grant: no such passkey") {
			t.Errorf("a grant whose row is absent: %v", r)
		}
	})
	saved := e.s.passkeys
	e.s.passkeys = nil
	var r *adminKeyRefusal
	recovered(t, func() { r = e.s.adminGrantRefusal(who) })
	e.s.passkeys = saved
	if r == nil || !r.outage || !strings.Contains(r.Error(), "no passkey database") {
		t.Errorf("no passkey database: %v", r)
	}
}

// The client gate answers a metadata outage 503, and does not hold it against
// the address.
func TestTheClientGateAnswersAMetadataOutageWith503(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("one"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	// The metadata is current for the session's own check (adminRefusal) and
	// has expired by the time the gate asks about the credential it was handed:
	// the clock jumps only inside adminKeyCheck.
	real := e.s.attest.now
	e.s.attest.now = func() time.Time {
		pcs := make([]uintptr, 32)
		frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
		for {
			f, more := frames.Next()
			if strings.HasSuffix(f.Function, ".adminKeyCheck") {
				return real().AddDate(10, 0, 0)
			}
			if !more {
				return real()
			}
		}
	}
	before := e.failedAttempts()
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusServiceUnavailable {
		t.Fatalf("finish during the outage: %d %s", st, body)
	}
	if e.ranCount() != 0 {
		t.Errorf("the action ran %d times during the outage", e.ranCount())
	}
	if e.failedAttempts() != before {
		t.Errorf("an outage counted against the address: %d -> %d", before, e.failedAttempts())
	}
}

// Without admins_only a reload says nothing about outsiders.
func TestAReloadWithoutAdminsOnlyLogsNoOutsiders(t *testing.T) {
	path := writeAccountsFile(t, adminAccountsText())
	st, err := newLocalStore(path, localScope, nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	st.now = func() time.Time { return clock }
	var logged []string
	st.logf = func(f string, a ...any) { logged = append(logged, f+" "+strings.Join(argStrings(a), " ")) }
	if err := os.WriteFile(path, []byte(adminAccountsText()+"\naccount \"mallory\" {\n  name = \"Mallory\"\n}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(5 * time.Second)
	if _, ok := st.get("mallory"); !ok {
		t.Fatal("control: a new account is served without admins_only")
	}
	if strings.Contains(strings.Join(logged, "\n"), "admins_only refuses") {
		t.Errorf("outsiders logged without admins_only: %v", logged)
	}
}

func argStrings(a []any) []string {
	var out []string
	for _, v := range a {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// mds-aaguids --fetch stores as the invoking user: refused unless that user
// owns the directory, or the service could not refresh the blob later.
func TestMDSDirProblem(t *testing.T) {
	dir := t.TempDir()
	recovered(t, func() {
		if p := mdsDirProblem(dir, os.Getuid()); p != "" {
			t.Errorf("a directory of the user: %q", p)
		}
		if p := mdsDirProblem(dir+"/absent", os.Getuid()); p == "" {
			t.Error("a missing directory was accepted")
		}
		file := dir + "/file"
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if p := mdsDirProblem(file, os.Getuid()); !strings.Contains(p, "not a directory") {
			t.Errorf("a regular file was accepted as the directory: %q", p)
		}
	})
}

func TestMDSAAGUIDsFetchRefusesAForeignDirectory(t *testing.T) {
	called := false
	old := mdsLoad
	// A usable blob, so that a command that goes past the refusal succeeds and
	// the test fails on its answer.
	blob := bioMDS(t)
	mdsLoad = func(context.Context, string, bool) (*mds.Blob, error) { called = true; return blob, nil }
	t.Cleanup(func() { mdsLoad = old })
	_, _, err := runLocal("mds-aaguids", "--match", "x", "--fetch", "--mds-dir", t.TempDir()+"/absent")
	if err == nil || !strings.Contains(err.Error(), "--fetch refused") {
		t.Errorf("a fetch into a missing directory: %v", err)
	}
	if called {
		t.Error("the download ran")
	}
}

// A description is one line of the --hcl block, whatever the metadata holds.
func TestOneLineKeepsAHCLCommentOnOneLine(t *testing.T) {
	got := oneLine("Key\nadmin_aaguids = [\"x\"]\r  \x00 end")
	if strings.ContainsAny(got, "\n\r  \x00") {
		t.Errorf("a control character survived: %q", got)
	}
	if !strings.Contains(got, "end") {
		t.Errorf("text lost: %q", got)
	}
}
