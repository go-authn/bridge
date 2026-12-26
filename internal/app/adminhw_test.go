// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/fido/mds"
	"github.com/go-authn/webauthn"
	"github.com/go-authn/webauthn/webauthntest"
)

// Local accounts are administrators, and an administrator signs in only with a
// proven hardware authenticator of an allowed model: no synced passkey (BE/BS),
// no unproven key, no model that left admin_aaguids or that the metadata now
// distrusts. Every refusal below is asserted with a control that is NOT refused,
// so that the refusal is the rule's and not the fixture's.

const (
	bioMulti   = "d8522d9f-575b-4866-88a9-ba99fa02f35b"
	bioRevoked = "11111111-2222-4333-8444-555555555555"
	notInMDS   = "22222222-3333-4444-8555-666666666666"
)

// described is the metadata of one model, with a description and its status
// reports in order (the last is the current one).
func (m *testMDS) described(aaguid, desc string, root *x509.Certificate, statuses ...string) string {
	var reports []map[string]string
	for i, s := range statuses {
		reports = append(reports, map[string]string{"status": s, "effectiveDate": fmt.Sprintf("2024-0%d-06", i+1)})
	}
	b, err := json.Marshal(map[string]any{
		"aaguid": aaguid,
		"metadataStatement": map[string]any{
			"description":                 desc,
			"attestationRootCertificates": []string{base64.StdEncoding.EncodeToString(root.Raw)},
		},
		"statusReports": reports,
	})
	if err != nil {
		m.t.Fatal(err)
	}
	return string(b)
}

// blob is the metadata as the service has now loaded it.
func (m *testMDS) blob(t testing.TB) *mds.Blob {
	t.Helper()
	v := m.verifier(t, t.TempDir(), func(string, ...any) {})
	m.load(v)
	return v.current()
}

// bioMDS is a metadata blob with three Bio editions (one of which has a
// REVOKED report after a good one) and an unrelated model.
func bioMDS(t *testing.T) *mds.Blob {
	t.Helper()
	now := time.Now()
	m := newTestMDS(t, func() time.Time { return now })
	ca := newAttCA(t, now)
	m.set(
		m.described(yubikeyBio, "YubiKey Bio - FIDO Edition", ca.cert, "FIDO_CERTIFIED_L1"),
		m.described(bioMulti, "YubiKey Bio - Multi-protocol Edition", ca.cert, "FIDO_CERTIFIED_L2"),
		m.described(bioRevoked, "YubiKey Bio - old firmware", ca.cert, "FIDO_CERTIFIED_L1", "REVOKED"),
		m.described(someOtherAA, "Other Key", ca.cert, "FIDO_CERTIFIED_L1"),
	)
	return m.blob(t)
}

// withMDS makes the commands read b (or fail with err) instead of the cache.
func withMDS(t *testing.T, b *mds.Blob, err error) {
	t.Helper()
	old := mdsLoad
	mdsLoad = func(context.Context, string, bool) (*mds.Blob, error) { return b, err }
	t.Cleanup(func() { mdsLoad = old })
}

// tweak edits the stored record of a's key.
func (e *adminEnv) tweak(a *webauthntest.Authenticator, f func(*passkeyRecord)) {
	e.t.Helper()
	rec, ok, err := e.s.passkeys.passkey(passkeyKey(a.ID))
	if err != nil || !ok {
		e.t.Fatalf("the key is not stored: %v", err)
	}
	f(rec)
	if err := e.s.passkeys.savePasskey(rec); err != nil {
		e.t.Fatal(err)
	}
}

// localLogin is a whole sign-in at /local/login/finish.
func (e *adminEnv) localLogin(a *webauthntest.Authenticator, login string, o webauthntest.Options) (int, string) {
	e.t.Helper()
	r := newRP(e.t, e.fixture, "web", "a-secret-long-enough-to-pass", e.redirect)
	b := newBrowser(e.t)
	csrf := e.openLocal(b, r.authURL())
	res := e.passkeyLogin(b, a, login, csrf, o)
	return res.StatusCode, readBody(res)
}

func (e *adminEnv) stepUp(a *webauthntest.Authenticator, login string, o webauthntest.Options) (int, string) {
	e.t.Helper()
	res := e.stepUpRaw(a, login, o)
	return res.StatusCode, readBody(res)
}

func (e *adminEnv) refusedCount() uint64 {
	return e.s.counters.get("bridge_logins_total")["local_admin_refused"]
}

// failedAttempts is what the throttle holds against the test's address.
func (e *adminEnv) failedAttempts() int {
	t := e.s.localLimit
	t.mu.Lock()
	defer t.mu.Unlock()
	fine, _ := limitKeys("127.0.0.1")
	return len(t.hosts[fine])
}

var beOptions = webauthntest.Options{NoDefaultFlags: true, Flags: webauthn.FlagUP | webauthn.FlagUV | webauthn.FlagBE}

const adminRefusalText = "exige une clé de sécurité matérielle"

// wantAdminRefusal: 403, the fixed message and nothing of the reason, the audit
// line and the counter.
func (e *adminEnv) wantAdminRefusal(status int, body, why string, before uint64) {
	e.t.Helper()
	if status != http.StatusForbidden {
		e.t.Fatalf("status %d, want 403: %s\n%s", status, body, e.log())
	}
	if !strings.Contains(body, adminRefusalText) {
		e.t.Errorf("the answer is not the fixed message: %s", body)
	}
	for _, leak := range []string{why, "admin_aaguids", yubikeyBio, someOtherAA, "REVOKED"} {
		if strings.Contains(body, leak) {
			e.t.Errorf("the answer reveals %q: %s", leak, body)
		}
	}
	log := e.log()
	if !strings.Contains(log, "admin sign-in REFUSED") || !strings.Contains(log, why) {
		e.t.Errorf("the audit line does not say why (%q):\n%s", why, log)
	}
	if got := e.refusedCount(); got != before+1 {
		e.t.Errorf("local_admin_refused = %d, want %d", got, before+1)
	}
}

type signInSite struct {
	name string
	ok   int
	do   func(e *adminEnv, a *webauthntest.Authenticator, login string, o webauthntest.Options) (int, string)
}

var signInSites = []signInSite{
	{"local login", http.StatusFound, (*adminEnv).localLogin},
	{"step-up", http.StatusOK, (*adminEnv).stepUp},
}

func TestAnAdministratorsKeyThatIsNotProvenHardwareDoesNotSignIn(t *testing.T) {
	for _, site := range signInSites {
		for _, c := range []struct {
			name, why string
			arrange   func(e *adminEnv, a *webauthntest.Authenticator) webauthntest.Options
		}{
			{"a key with no proven model", "no proven model", func(e *adminEnv, a *webauthntest.Authenticator) webauthntest.Options {
				e.tweak(a, func(r *passkeyRecord) { r.AttestedAAGUID = "" })
				return webauthntest.Options{}
			}},
			{"a model that left admin_aaguids", "is not in admin_aaguids", func(e *adminEnv, a *webauthntest.Authenticator) webauthntest.Options {
				e.tweak(a, func(r *passkeyRecord) { r.AttestedAAGUID = someOtherAA })
				return webauthntest.Options{}
			}},
			{"a model the metadata now reports compromised", "REVOKED", func(e *adminEnv, a *webauthntest.Authenticator) webauthntest.Options {
				e.mds.set(e.mds.entry(yubikeyBio, "REVOKED", e.attCA.cert))
				e.mds.load(e.s.attest)
				return webauthntest.Options{}
			}},
			{"a backup-eligible key (a synced passkey)", "backup eligible", func(e *adminEnv, a *webauthntest.Authenticator) webauthntest.Options {
				e.tweak(a, func(r *passkeyRecord) { r.BackupEligible = true })
				return beOptions
			}},
		} {
			t.Run(site.name+"/"+c.name, func(t *testing.T) {
				e := newAdminEnv(t)
				good := e.keyOf("carol", yubikeyBio)
				bad := e.keyOf("bob", yubikeyBio)
				dave := e.keyOf("dave", yubikeyBio)
				// The control: a clean hardware key signs in at this very site.
				if st, body := site.do(e, good, "carol", webauthntest.Options{}); st != site.ok {
					t.Fatalf("the control key: status %d, want %d: %s\n%s", st, site.ok, body, e.log())
				}
				o := c.arrange(e, bad)
				before := e.refusedCount()
				e.resetThrottle()
				st, body := site.do(e, bad, "bob", o)
				e.wantAdminRefusal(st, body, c.why, before)
				if got := e.failedAttempts(); site.name == "local login" && got == 0 {
					t.Error("a refused key was not counted as a failed attempt")
				}
				// Somebody who is not an administrator is not asked for any of it.
				e.resetThrottle()
				if st, body := site.do(e, dave, "dave", webauthntest.Options{}); st != site.ok {
					t.Errorf("a non-administrator: status %d, want %d: %s", st, site.ok, body)
				}
			})
		}
	}
}

// With no current metadata the answer is the service's fault, not the key's:
// 503, not a failed attempt, administrators only.
func TestAnAdministratorIsRefusedWith503WhileTheMetadataIsUnavailable(t *testing.T) {
	for _, site := range signInSites {
		t.Run(site.name, func(t *testing.T) {
			e := newAdminEnv(t)
			bob := e.keyOf("bob", yubikeyBio)
			dave := e.keyOf("dave", yubikeyBio)
			if st, body := site.do(e, bob, "bob", webauthntest.Options{}); st != site.ok {
				t.Fatalf("the control: status %d: %s", st, body)
			}
			e.s.attest = e.mds.verifier(t, t.TempDir(), e.s.logf) // nothing loaded
			e.resetThrottle()
			before := e.refusedCount()
			st, body := site.do(e, bob, "bob", webauthntest.Options{})
			if st != http.StatusServiceUnavailable {
				t.Fatalf("status %d, want 503: %s\n%s", st, body, e.log())
			}
			if !strings.Contains(body, "réessayez plus tard") || strings.Contains(body, "metadata") {
				t.Errorf("the message: %s", body)
			}
			if !strings.Contains(e.log(), "admin sign-in REFUSED") || e.refusedCount() != before+1 {
				t.Errorf("not audited:\n%s", e.log())
			}
			if got := e.failedAttempts(); got != 0 {
				t.Errorf("the outage was counted as %d failed attempt(s)", got)
			}
			if st, body := site.do(e, dave, "dave", webauthntest.Options{}); st != site.ok {
				t.Errorf("a non-administrator during the outage: status %d: %s", st, body)
			}
		})
	}
}

// The client gate asks for a fresh assertion too: a synced passkey does not
// run an action.
func TestTheClientGateRefusesAnAdministratorsSyncedPasskey(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("one"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Fatalf("the control: %d %s", st, body)
	}
	e.tweak(e.alice, func(r *passkeyRecord) { r.BackupEligible = true })
	st, h, ch = e.begin(e.sess, e.probeReq("two"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	before := e.refusedCount()
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, beOptions, nil)
	if st != http.StatusUnauthorized {
		t.Fatalf("finish: %d %s", st, body)
	}
	if e.ranCount() != 1 {
		t.Errorf("the action ran %d times, want 1 (the control's)", e.ranCount())
	}
	if !strings.Contains(e.log(), "admin sign-in REFUSED") || !strings.Contains(e.log(), "backup eligible") || e.refusedCount() != before+1 {
		t.Errorf("not audited:\n%s", e.log())
	}
}

// BS without BE is refused by the library; the check refuses it too.
func TestAnAssertionBackedUpIsRefusedForAnAdministratorOnly(t *testing.T) {
	e := newAdminEnv(t)
	rec, ok, err := e.s.passkeys.passkey(passkeyKey(e.alice.ID))
	if err != nil || !ok {
		t.Fatal(err)
	}
	if r := e.s.adminKeyCheck(rec, false); r != nil {
		t.Fatalf("the control: %v", r)
	}
	r := e.s.adminKeyCheck(rec, true)
	if r == nil || r.status() != http.StatusForbidden || !strings.Contains(r.Error(), "backed up") {
		t.Fatalf("a backed-up assertion: %v", r)
	}
	dave := *rec
	dave.Login = "dave"
	if r := e.s.adminKeyCheck(&dave, true); r != nil {
		t.Errorf("a non-administrator: %v", r)
	}
}

func TestAnAdministratorCannotEnrolASyncedPasskey(t *testing.T) {
	e := newAdminEnv(t)
	if st, attested, _, _ := e.enrolAs("bob", e.attestedBy(e.attCA, yubikeyBio)); st != http.StatusOK || !attested {
		t.Fatalf("the control (BE=0): %d %v\n%s", st, attested, e.log())
	}
	packedAOFlags = 0x45 | 0x08 // UP, UV, AT, BE
	t.Cleanup(func() { packedAOFlags = 0x45 })
	st, body, a, tok := e.enrolRefused("carol", e.attestedBy(e.attCA, yubikeyBio))
	e.wantRefusedUnstored(st, body, a, tok, http.StatusForbidden, "backup eligible (BE=1)")
}

// ---- admins_only ----

func TestAdminsOnlyIsChecked(t *testing.T) {
	st, err := newLocalStore(writeAccountsFile(t, adminAccountsText()), localScope, nil)
	if err != nil {
		t.Fatal(err)
	}
	all := []string{"alice", "bob", "carol", "dave"}
	for _, c := range []struct {
		name    string
		l       localBlock
		wantErr string
	}{
		{"every account is an administrator", localBlock{Admins: all, AdminAAGUIDs: []string{yubikeyBio}, AdminsOnly: true}, ""},
		{"accounts that are not", localBlock{Admins: []string{"alice", "bob"}, AdminAAGUIDs: []string{yubikeyBio}, AdminsOnly: true}, "admins_only: carol, dave in accounts_file but not in admins"},
		{"without admins", localBlock{AdminsOnly: true}, "admins_only without admins"},
		{"the same accounts without the setting", localBlock{Admins: []string{"alice"}, AdminAAGUIDs: []string{yubikeyBio}}, ""},
	} {
		l := c.l
		l.store = st
		err := l.checkAdmins(&config{})
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: %v, want %q", c.name, err, c.wantErr)
		}
	}
}

func TestTheInvitationOfANonAdministratorIsRefusedUnderAdminsOnly(t *testing.T) {
	e := newAdminEnv(t)
	// The control: without the setting the page creates the account.
	if st, body := e.invitePost(e.sess, "erin", "erin@elsewhere.example", "Erin"); st != http.StatusOK || !e.exists("erin") {
		t.Fatalf("the control: %d %s", st, body)
	}
	l := e.s.cfg.Local
	l.AdminsOnly, l.Admins = true, []string{"alice", "bob", "carol"}
	e.advance(time.Hour)
	mails := len(e.sent())
	st, body := e.invitePost(e.forge("alice", passkeyKey(e.alice.ID)), "frank", "frank@elsewhere.example", "Frank")
	if st != http.StatusForbidden {
		t.Fatalf("status %d, want 403: %s", st, body)
	}
	if e.exists("frank") {
		t.Error("the account was created")
	}
	if got := len(e.sent()); got != mails {
		t.Errorf("a mail was sent")
	}
	if !strings.Contains(e.log(), "admins_only") {
		t.Errorf("not logged:\n%s", e.log())
	}
}

func adminsOnlyConfig(t *testing.T, admins string) (cfg, accounts string) {
	t.Helper()
	accounts = writeAccountsFile(t, "")
	cfg = filepath.Join(t.TempDir(), "bridge.hcl")
	body := fmt.Sprintf("issuer = %q\nlocal {\n accounts_file = %q\n scope = %q\n admins = %s\n admin_aaguids = [%q]\n admins_only = true\n}\n%s",
		cliIssuer, filepath.ToSlash(accounts), localScope, admins, yubikeyBio, stateExtra(t))
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return cfg, accounts
}

func TestTheCLIInvitationOfANonAdministratorIsRefusedUnderAdminsOnly(t *testing.T) {
	cfg, accounts := adminsOnlyConfig(t, `["alice"]`)
	out, _, err := runLocal("local-account", "invite", "--config", cfg, "--name", "Alice Martin", "--mail", "alice@example.org", "--group", localGroup, "alice")
	if err != nil {
		t.Fatalf("the administrator: %v", err)
	}
	tokenOf(t, cliIssuer, out)
	_, _, err = runLocal("local-account", "invite", "--config", cfg, "--name", "Carol", "--mail", "carol@example.org", "--group", localGroup, "carol")
	if err == nil || !strings.Contains(err.Error(), "admins_only") || !strings.Contains(err.Error(), "carol") {
		t.Fatalf("a non-administrator: %v", err)
	}
	if b, _ := os.ReadFile(accounts); strings.Contains(string(b), "carol") {
		t.Errorf("the account was written:\n%s", b)
	}
}

// ---- check ----

func checkWith(t *testing.T, localBody string) (string, error) {
	t.Helper()
	f := newFixture(t, "")
	base, err := os.ReadFile(f.cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "bridge.hcl")
	body := string(base) + fmt.Sprintf("\nlocal {\n accounts_file = %q\n scope = %q\n%s}\n", filepath.ToSlash(writeAccountsFile(t, adminAccountsText())), localScope, localBody) + stateExtra(t)
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return runCmd(t, "check", "--config", cfg)
}

func TestCheckRefusesAdminsOnlyWithAccountsThatAreNotAdministrators(t *testing.T) {
	withMDS(t, bioMDS(t), nil)
	body := fmt.Sprintf(" admins = [\"alice\"]\n admin_aaguids = [%q]\n admins_only = true\n", yubikeyBio)
	if _, err := checkWith(t, body); err == nil || !strings.Contains(err.Error(), "bob, carol, dave") || !strings.Contains(err.Error(), "admins_only") {
		t.Fatalf("check: %v", err)
	}
	ok := strings.Replace(body, `["alice"]`, `["alice","bob","carol","dave"]`, 1)
	out, err := checkWith(t, ok)
	if err != nil {
		t.Fatalf("every account an administrator: %v", err)
	}
	if !strings.Contains(out, "admins_only") {
		t.Errorf("check does not report admins_only:\n%s", out)
	}
}

func TestCheckWarnsOfAnAdminAAGUIDTheMetadataDoesNotTrust(t *testing.T) {
	withMDS(t, bioMDS(t), nil)
	body := fmt.Sprintf(" admins = [\"alice\"]\n admin_aaguids = [%q, %q, %q]\n", yubikeyBio, bioRevoked, notInMDS)
	out, err := checkWith(t, body)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"warning       admin_aaguids: " + bioRevoked, "REVOKED", "warning       admin_aaguids: " + notInMDS + " is not in the FIDO metadata"} {
		if !strings.Contains(out, want) {
			t.Errorf("check does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "admin_aaguids: "+yubikeyBio) {
		t.Errorf("a good model is warned of:\n%s", out)
	}
	// The metadata cannot be read: said, not an error.
	withMDS(t, nil, errors.New("no cache"))
	out, err = checkWith(t, body)
	if err != nil || !strings.Contains(out, "admin_aaguids not checked against the FIDO metadata: no cache") {
		t.Errorf("without metadata: %v\n%s", err, out)
	}
}

func TestAdminAAGUIDWarnings(t *testing.T) {
	b := bioMDS(t)
	l2, _ := mds.ParseLevel("L2")
	all := []string{yubikeyBio, bioMulti, bioRevoked, notInMDS}
	now := time.Now()
	got := adminAAGUIDWarnings(b, all, mds.LevelNone, now)
	if len(got) != 2 || !strings.Contains(got[0], bioRevoked) || !strings.Contains(got[0], "REVOKED") || !strings.Contains(got[1], notInMDS) {
		t.Errorf("without a minimum: %q", got)
	}
	got = adminAAGUIDWarnings(b, all, l2, now)
	if len(got) != 3 || !strings.Contains(got[0], yubikeyBio) || !strings.Contains(got[0], "below admin_min_certification") {
		t.Errorf("with a minimum of L2: %q", got)
	}
	if got := adminAAGUIDWarnings(b, []string{bioMulti}, l2, now); len(got) != 0 {
		t.Errorf("a good model: %q", got)
	}
}

// ---- mds-aaguids ----

func TestMDSAAGUIDsListsTheMatchingModels(t *testing.T) {
	withMDS(t, bioMDS(t), nil)
	out, errOut, err := runLocal("mds-aaguids", "--match", "yubikey bio")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"AAGUID", yubikeyBio, bioMulti, "Multi-protocol", "FIDO_CERTIFIED_L2", bioRevoked, "REVOKED (refused)"} {
		if !strings.Contains(out, want) {
			t.Errorf("the table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, someOtherAA) {
		t.Errorf("an unrelated model is listed:\n%s", out)
	}
	if !strings.Contains(errOut, "3 model(s) match") {
		t.Errorf("stderr: %q", errOut)
	}
}

func TestMDSAAGUIDsPrintsABlockToPaste(t *testing.T) {
	withMDS(t, bioMDS(t), nil)
	out, _, err := runLocal("mds-aaguids", "--match", "YubiKey Bio", "--hcl")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out, "admin_aaguids = [\n") || !strings.HasSuffix(out, "]\n") {
		t.Fatalf("not a block:\n%s", out)
	}
	for _, want := range []string{
		fmt.Sprintf("  %q, # YubiKey Bio - FIDO Edition, certification L1", yubikeyBio),
		fmt.Sprintf("  %q, # YubiKey Bio - Multi-protocol Edition, certification L2", bioMulti),
		fmt.Sprintf("  # REFUSED (REVOKED) %q", bioRevoked),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the block lacks %q:\n%s", want, out)
		}
	}
	// The revoked model is a comment, never a value: pasted, it would be refused.
	if strings.Contains(out, fmt.Sprintf("\n  %q,", bioRevoked)) {
		t.Errorf("a revoked model is a live entry:\n%s", out)
	}
}

func TestMDSAAGUIDsRefuses(t *testing.T) {
	withMDS(t, bioMDS(t), nil)
	if _, _, err := runLocal("mds-aaguids"); err == nil || !strings.Contains(err.Error(), "--match is required") {
		t.Errorf("without --match: %v", err)
	}
	if _, _, err := runLocal("mds-aaguids", "--match", "no such model"); err == nil || !strings.Contains(err.Error(), "no model of the FIDO metadata matches") {
		t.Errorf("without a match: %v", err)
	}
	// A usable blob beside the error, so that a command that goes on after the
	// error succeeds and fails here on its answer, not by a crash.
	noCache := errors.New("no cache")
	withMDS(t, bioMDS(t), noCache)
	if _, _, err := runLocal("mds-aaguids", "--match", "YubiKey Bio"); !errors.Is(err, noCache) || !strings.Contains(err.Error(), "FIDO metadata") {
		t.Errorf("without metadata: %v", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// A table that cannot be written is an error, not a silent success.
func TestMDSAAGUIDsReportsAWriteError(t *testing.T) {
	withMDS(t, bioMDS(t), nil)
	var errb bytes.Buffer
	cmd := newRootCmd(failingWriter{})
	cmd.SetOut(failingWriter{})
	cmd.SetErr(&errb)
	cmd.SetArgs([]string{"mds-aaguids", "--match", "YubiKey Bio"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("a failed write: %v", err)
	}
}

func TestMDSStatus(t *testing.T) {
	e := func(ss ...string) *mds.Entry {
		var en mds.Entry
		for _, s := range ss {
			en.StatusReports = append(en.StatusReports, mds.StatusReport{Status: s})
		}
		return &en
	}
	for _, c := range []struct {
		in       *mds.Entry
		cur, bad string
	}{
		{e(), "", ""},
		{e("FIDO_CERTIFIED_L1"), "FIDO_CERTIFIED_L1", ""},
		{e("FIDO_CERTIFIED_L1", "REVOKED"), "REVOKED", "REVOKED"},
		{e("REVOKED", "FIDO_CERTIFIED_L1"), "FIDO_CERTIFIED_L1", "REVOKED"},
	} {
		if cur, bad := mdsStatus(c.in); cur != c.cur || bad != c.bad {
			t.Errorf("%v: %q, %q; want %q, %q", c.in.StatusReports, cur, bad, c.cur, c.bad)
		}
	}
}
