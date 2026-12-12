// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These tests inject the failures the registry and the lease must refuse on:
// a dead database, a trigger that refuses or silently ignores a write, an
// unwritable registry file. The triggers are SQLite's, so they are skipped on
// the Postgres run.
func sqliteOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("BRIDGE_TEST_POSTGRES") != "" {
		t.Skip("the triggers are SQLite's")
	}
}

func (r *regFixture) sql(t *testing.T, q string) {
	t.Helper()
	if _, err := r.s.state.b.db.Exec(q); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func TestTheLeaseOnADeadDatabase(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	l := r.lease
	if err := r.s.state.b.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.renew(); err == nil {
		t.Error("a renewal on a dead database succeeded")
	}
	if _, err := acquireLease(r.s.state, r.clock); err == nil || errors.Is(err, errLeaseHeld) {
		t.Errorf("acquiring on a dead database: %v, want a database error", err)
	}
	if _, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {}); err == nil {
		t.Error("opening the registry on a dead database succeeded")
	}
}

func TestALeaseThatCannotBeWritten(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	r.lease.release()
	r.sql(t, `CREATE TRIGGER nolease BEFORE INSERT ON bridge_state WHEN NEW.kind = '`+leaseKind+`' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	if _, err := acquireLease(r.s.state, r.clock); err == nil || !strings.Contains(err.Error(), "could not be written") {
		t.Fatalf("a refused INSERT: %v", err)
	}
}

// A stale lease row that the delete did not take (it raced with another start)
// is taken over by a conditional UPDATE; a refused UPDATE is an error, and one
// that touches no row is a lease held by the start that got there first.
func TestAStaleLeaseTakeoverIsConditional(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	r.off.Store(int64(2 * leaseTTL / time.Second)) // the held lease is now stale

	// A delete of the stale row that the database refuses is an error of its own,
	// not a lease held: acquiring would otherwise go on to take it over.
	r.sql(t, `CREATE TRIGGER nodelete BEFORE DELETE ON bridge_state WHEN OLD.kind = '`+leaseKind+`' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	if l, err := acquireLease(r.s.state, r.clock); err == nil || errors.Is(err, errLeaseHeld) {
		if l != nil {
			l.release()
		}
		t.Fatalf("a refused delete of the stale lease: %v, want the database's error", err)
	}
	r.sql(t, `DROP TRIGGER nodelete`)

	r.sql(t, `CREATE TRIGGER keepstale BEFORE DELETE ON bridge_state WHEN OLD.kind = '`+leaseKind+`' BEGIN SELECT RAISE(IGNORE); END`)

	r.sql(t, `CREATE TRIGGER noupdate BEFORE UPDATE ON bridge_state WHEN OLD.kind = '`+leaseKind+`' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	if _, err := acquireLease(r.s.state, r.clock); err == nil || errors.Is(err, errLeaseHeld) {
		t.Fatalf("a refused takeover: %v, want the database's error", err)
	}
	r.sql(t, `DROP TRIGGER noupdate`)

	r.sql(t, `CREATE TRIGGER ignoreupdate BEFORE UPDATE ON bridge_state WHEN OLD.kind = '`+leaseKind+`' BEGIN SELECT RAISE(IGNORE); END`)
	if _, err := acquireLease(r.s.state, r.clock); !errors.Is(err, errLeaseHeld) || !strings.Contains(err.Error(), "taken over") {
		t.Fatalf("a takeover that matched no row: %v", err)
	}
	r.sql(t, `DROP TRIGGER ignoreupdate`)

	l, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatalf("the takeover itself: %v", err)
	}
	l.release()
}

func TestTheRegistryWithoutItsKeysOrCeiling(t *testing.T) {
	r := newRegFixture(t)
	cp := *r.s.cfg
	cp.salt = []byte("short")
	if _, err := openRegistry(&cp, r.s.state, r.clock, func(string, ...any) {}); err == nil {
		t.Error("a registry was opened with a short salt")
	}
	if _, err := clientSecretKey(make([]byte, 31)); err == nil {
		t.Error("a 31-byte salt gave a secret key")
	}
	if _, err := clientSecretKey(make([]byte, 32)); err != nil {
		t.Errorf("a 32-byte salt: %v", err)
	}
	r.reg.ceiling = nil
	if _, _, err := r.reg.create(newClientIn{Name: "x"}); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("create without a block: %v", err)
	}
	if err := r.reg.setStatus("bc-x", "a", clientDisabled); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("setStatus without a block: %v", err)
	}
	if err := r.reg.acceptRollback("a"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Errorf("acceptRollback without a block: %v", err)
	}
	if err := r.reg.begin(r.lease); err != nil {
		t.Errorf("begin without a block: %v", err)
	}
}

// A rolled-back registry writes nothing at start-up, not even the file.
func TestBeginWritesNoFileWhileRolledBack(t *testing.T) {
	r := newRegFixture(t)
	r.newClient(t, "Rolled app", "client_secret_basic")
	if err := os.Remove(r.s.cfg.registryFilePath()); err != nil {
		t.Fatal(err)
	}
	reg, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.begin(r.lease); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r.s.cfg.registryFilePath()); !os.IsNotExist(err) {
		t.Errorf("begin wrote a file over a rolled-back registry: %v", err)
	}
	if err := reg.acceptRollback("a"); err != nil {
		t.Fatal(err)
	}
	if err := reg.acceptRollback("a"); err == nil || !strings.Contains(err.Error(), "not rolled back") {
		t.Errorf("accepting a rollback that is not one: %v", err)
	}
}

func TestAQuarantinedRowIsNamedNotServed(t *testing.T) {
	r := newRegFixture(t)
	id := storedClientPrefix + "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := r.s.state.putMany([]rowPut{{clientRowKind, id, []byte("not a signed row"), registryExpiry}}); err != nil {
		t.Fatal(err)
	}
	reg, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.lookup(id); !errors.Is(err, errClientQuarantined) {
		t.Errorf("lookup of a quarantined row: %v", err)
	}
	if !reg.exists(id) {
		t.Error("a quarantined row does not exist")
	}
}

func TestABlockOfABadRowIsRefused(t *testing.T) {
	if _, err := blockOf(&storedClient{ID: "bc-x", RefreshLifetime: "forever"}); err == nil {
		t.Error("a refresh lifetime that is no duration gave a block")
	}
	if _, err := blockOf(&storedClient{ID: "bc-x", JWKS: []byte(`{"keys":[`)}); err == nil {
		t.Error("a JWKS that is no JSON gave a block")
	}
}

func TestAWriteThatTheDatabaseRefusesLeavesTheRegistryAsItWas(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Steady app", "client_secret_basic")
	for _, ev := range []string{"INSERT", "UPDATE"} {
		r.sql(t, `CREATE TRIGGER no`+ev+` BEFORE `+ev+` ON bridge_state WHEN NEW.kind = '`+clientRowKind+`' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	}
	if err := r.reg.setStatus(c.ID, "alice", clientDisabled); err == nil {
		t.Fatal("a refused write was reported as done")
	}
	if _, _, err := r.reg.create(newClientIn{
		Name: "Other app", Auth: "client_secret_basic", RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientPending,
	}); err == nil {
		t.Fatal("a refused create was reported as done")
	}
	if _, err := r.reg.lookup(c.ID); err != nil {
		t.Errorf("the client changed although the write was refused: %v", err)
	}
}

// The rows are stored, then the file is written; a file that cannot be written
// is reported, and the stored change is the one served.
func TestAnUnwritableRegistryFileIsReportedAndTheChangeIsServed(t *testing.T) {
	r := newRegFixture(t)
	if runtime.GOOS == "windows" {
		t.Skip("a read-only directory is not how Windows refuses a write")
	}
	c, _ := r.newClient(t, "File app", "client_secret_basic")
	dir := filepath.Dir(r.s.cfg.registryFilePath())
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	err := r.reg.setStatus(c.ID, "alice", clientDisabled)
	if err == nil || !strings.Contains(err.Error(), "is stored") {
		t.Fatalf("an unwritable file: %v", err)
	}
	if _, lerr := r.reg.lookup(c.ID); !errors.Is(lerr, errClientDisabled) {
		t.Errorf("the stored change is not the one served: %v", lerr)
	}
}

func TestACreateOrChangeThatDoesNotValidateIsRefused(t *testing.T) {
	r := newRegFixture(t)
	in := newClientIn{
		Name: "Bad app", Auth: "client_secret_basic", RedirectURIs: []string{"http://insecure.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientPending,
	}
	if _, _, err := r.reg.create(in); err == nil || !strings.Contains(err.Error(), `redirect URI "http://insecure.example.org/cb"`) {
		t.Errorf("a redirect URI over http: %v, want it named", err)
	}
	in.RedirectURIs = []string{"https://app.example.org/cb"}
	in.Auth = "bogus"
	if _, _, err := r.reg.create(in); err == nil {
		t.Error("an unknown auth method was accepted")
	}
	c, _ := r.newClient(t, "Good app", "client_secret_basic")
	if err := r.reg.setStatus(c.ID, "alice", "bogus"); err == nil {
		t.Error("an unknown status was accepted")
	}
}

func TestAConfiguredClientResolvesFirst(t *testing.T) {
	r := newRegFixture(t)
	id := r.s.cfg.Clients[0].ID
	c, err := r.s.resolveClient(id)
	if err != nil || c.ID != id || c.stored {
		t.Fatalf("a configured client: %v %v", c, err)
	}
}

func TestTheClientsCommandOnABrokenSetUp(t *testing.T) {
	r := newRegFixture(t)
	r.lease.release()
	old := clientsConfig
	t.Cleanup(func() { clientsConfig = old })
	run := func(edit func(*config), failLoad bool) error {
		clientsConfig = func([]string, bool) (*config, error) {
			if failLoad {
				return nil, errors.New("no such config")
			}
			cp := *r.s.cfg
			st := *r.s.cfg.State
			if err := st.check(); err != nil {
				return nil, err
			}
			cp.State = &st
			if edit != nil {
				edit(&cp)
			}
			return &cp, nil
		}
		cmd := newClientsCmd(func() []string { return nil })
		cmd.SetArgs([]string{"accept-rollback"})
		cmd.SetOut(new(strings.Builder))
		cmd.SetErr(new(strings.Builder))
		return cmd.Execute()
	}
	if err := run(nil, true); err == nil || !strings.Contains(err.Error(), "no such config") {
		t.Errorf("a configuration that does not load: %v", err)
	}
	if err := run(func(c *config) { c.salt = nil }, false); err == nil {
		t.Error("the command ran without a salt")
	}
	// Not rolled back: the command says so, and says nothing was done.
	if err := run(func(*config) {}, false); err == nil || !strings.Contains(err.Error(), "not rolled back") {
		t.Errorf("accept-rollback of a healthy registry: %v", err)
	}
}

// A registry that is rolled back AND whose file lags by one generation writes
// nothing at start-up: the lagging file is evidence, not something to repair.
func TestBeginKeepsTheFileOfARolledBackRegistryThatLags(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	r.newClient(t, "Lagging app", "client_secret_basic")
	path := r.s.cfg.registryFilePath()
	old, err := signRegistryFile(r.reg.km, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRegistryFile(path, old); err != nil {
		t.Fatal(err)
	}
	r.sql(t, `DELETE FROM bridge_state WHERE kind = '`+clientRowKind+`'`)
	reg, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	sn := reg.snap.Load()
	if !sn.rolledBack || !sn.updateFile {
		t.Fatalf("the fixture is rolled back %v and lagging %v, want both", sn.rolledBack, sn.updateFile)
	}
	if err := reg.begin(r.lease); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(old) {
		t.Error("begin rewrote the file of a rolled-back registry")
	}
}

// A callback that refuses leaves the row as it was.
func TestAChangeWhoseCallbackRefusesWritesNothing(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Callback app", "client_secret_basic")
	err := r.reg.change(c.ID, "alice", func(*storedClient, time.Time) error { return errors.New("callback refused") })
	if err == nil || !strings.Contains(err.Error(), "callback refused") {
		t.Fatalf("a callback that refuses: %v", err)
	}
	if _, err := r.reg.lookup(c.ID); err != nil {
		t.Errorf("the client changed although the callback refused: %v", err)
	}
}

// The change is stored in one transaction; if the rows cannot be read back, the
// error says so and the snapshot stays the one served before.
func TestACommitWhoseReadBackFailsIsReportedAndKeepsTheSnapshot(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Readback app", "client_secret_basic")
	r.sql(t, `INSERT INTO bridge_state (kind, k, v, expires) VALUES ('sentinel', 's', 'x', 253402300799)`)
	r.sql(t, `CREATE TRIGGER keepsentinel BEFORE DELETE ON bridge_state WHEN OLD.kind = 'sentinel' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
	for _, ev := range []string{"INSERT", "UPDATE"} {
		r.sql(t, `CREATE TRIGGER lapse`+ev+` AFTER `+ev+` ON bridge_state WHEN NEW.kind = '`+registryKind+`' BEGIN UPDATE bridge_state SET expires = 0 WHERE kind = 'sentinel'; END`)
	}
	if err := r.reg.setStatus(c.ID, "alice", clientDisabled); err == nil {
		t.Fatal("a commit whose read-back failed was reported as done")
	}
	if _, err := r.reg.lookup(c.ID); err != nil {
		t.Errorf("the snapshot changed although the read-back failed: %v", err)
	}
}

// The offline command writes the file at its start when the registry is new; a
// file it cannot write stops it before it does anything else.
func TestTheClientsCommandStopsWhenItCannotStartTheRegistry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a read-only directory is not how Windows refuses a write")
	}
	r := newRegFixture(t)
	r.lease.release()
	path := r.s.cfg.registryFilePath()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	old := clientsConfig
	t.Cleanup(func() { clientsConfig = old })
	clientsConfig = func([]string, bool) (*config, error) {
		cp := *r.s.cfg
		st := *r.s.cfg.State
		if err := st.check(); err != nil {
			return nil, err
		}
		cp.State = &st
		return &cp, nil
	}
	cmd := newClientsCmd(func() []string { return nil })
	cmd.SetArgs([]string{"accept-rollback"})
	cmd.SetOut(new(strings.Builder))
	cmd.SetErr(new(strings.Builder))
	err := cmd.Execute()
	if err == nil || strings.Contains(err.Error(), "not rolled back") {
		t.Fatalf("a registry whose file cannot be written: %v, want the write's error", err)
	}
}

// A secret is matched only when it has the shape this provider issues and the
// client has a secret of its own.
func TestASecretMatchNeedsItsShapeAndACurrentHash(t *testing.T) {
	k := make([]byte, 32)
	now := time.Now()
	secret, err := newClientSecret()
	if err != nil {
		t.Fatal(err)
	}
	c := &clientBlock{ID: "bc-x", secretHash: hashClientSecret(k, "bc-x", secret)}
	if !c.matchesSecret(k, secret, now) {
		t.Fatal("the issued secret does not match")
	}
	short := &clientBlock{ID: "bc-x", secretHash: hashClientSecret(k, "bc-x", "short")}
	if short.matchesSecret(k, "short", now) {
		t.Error("a secret of another shape matched its own tag")
	}
	prevOnly := &clientBlock{ID: "bc-x", secretHashPrev: hashClientSecret(k, "bc-x", secret), secretPrevUntil: now.Add(time.Minute)}
	if prevOnly.matchesSecret(k, secret, now) {
		t.Error("a client with no current secret matched its previous one")
	}
}

func swapSeams(t *testing.T) {
	t.Helper()
	rr, mr, dk := randRead, marshalRow, deriveKey
	t.Cleanup(func() { randRead, marshalRow, deriveKey = rr, mr, dk })
}

func regIn(name string) newClientIn {
	return newClientIn{
		Name: name, Auth: "client_secret_basic", RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientPending,
	}
}

// Every draw of random bytes can fail, and each failure refuses the step that
// needed it; none is read as a secret of zeros.
func TestARandomSourceThatFailsRefusesEachDraw(t *testing.T) {
	r := newRegFixture(t)
	swapSeams(t)
	failAt := func(n int) {
		randRead = func(b []byte) (int, error) {
			if len(b) == n {
				return 0, errors.New("no entropy")
			}
			return len(b), nil
		}
	}
	failAt(32)
	if _, err := newClientSecret(); err == nil || !strings.Contains(err.Error(), "no entropy") {
		t.Errorf("a secret from a failing source: %v", err)
	}
	if _, _, err := r.reg.create(regIn("Secret app")); err == nil || !strings.Contains(err.Error(), "no entropy") {
		t.Errorf("a client secret from a failing source: %v", err)
	}
	failAt(16)
	if _, _, err := r.reg.create(regIn("Id app")); err == nil || !strings.Contains(err.Error(), "no entropy") {
		t.Errorf("a client id from a failing source: %v", err)
	}
	failAt(32)
	r.lease.release()
	if l, err := acquireLease(r.s.state, r.clock); err == nil || !strings.Contains(err.Error(), "no entropy") {
		if l != nil {
			l.release()
		}
		t.Errorf("a lease nonce from a failing source: %v", err)
	}
}

// A row that cannot be marshalled is not written: not a client row, not the
// registry row, not the file.
func TestAMarshalThatFailsWritesNothing(t *testing.T) {
	r := newRegFixture(t)
	swapSeams(t)
	failOn := func(f func(v any) bool) {
		marshalRow = func(v any) ([]byte, error) {
			if f(v) {
				return nil, errors.New("cannot marshal")
			}
			return json.Marshal(v)
		}
	}
	failOn(func(v any) bool { _, ok := v.(*storedClient); return ok })
	if _, _, err := r.reg.create(regIn("Row app")); err == nil || !strings.Contains(err.Error(), "cannot marshal") {
		t.Errorf("a client row that cannot be marshalled: %v", err)
	}
	failOn(func(v any) bool { _, ok := v.(*registryMeta); return ok })
	if _, _, err := r.reg.create(regIn("Meta app")); err == nil || !strings.Contains(err.Error(), "cannot marshal") {
		t.Errorf("a registry row that cannot be marshalled: %v", err)
	}
	if n := len(r.reg.list()); n != 0 {
		t.Errorf("%d clients were stored by creates that failed", n)
	}

	failOn(func(v any) bool { _, ok := v.(*registryState); return ok })
	path := r.s.cfg.registryFilePath()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	reg, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.begin(r.lease); err == nil || !strings.Contains(err.Error(), "cannot marshal") {
		t.Errorf("a registry file that cannot be marshalled: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a file was written by a marshal that failed: %v", err)
	}
}

// Either derivation of a key can fail, and the registry does not open on a
// half of its keys.
func TestAKeyThatCannotBeDerivedRefusesTheRegistry(t *testing.T) {
	r := newRegFixture(t)
	swapSeams(t)
	for _, label := range []string{clientRowLabel, clientSecretLabel, clientAuditLabel} {
		deriveKey = func(salt []byte, l string) ([]byte, error) {
			if l == label {
				return nil, errors.New("cannot derive")
			}
			return make([]byte, 32), nil
		}
		if _, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {}); err == nil || !strings.Contains(err.Error(), "cannot derive") {
			t.Errorf("a registry opened although %q could not be derived: %v", label, err)
		}
	}
}

// Each of the two reads of the stored registry refuses on its own: a row whose
// expiry is not a number fails the read of its kind, whatever the other kind says.
func TestEachReadOfTheStoredRegistryRefusesOnItsOwn(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	for _, kind := range []string{clientRowKind, registryKind} {
		r.sql(t, `INSERT INTO bridge_state (kind, k, v, expires) VALUES ('`+kind+`', 'junk', 'v', 'soon')`)
		if _, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {}); err == nil {
			t.Errorf("a registry opened over an unreadable %s row", kind)
		}
		r.sql(t, `DELETE FROM bridge_state WHERE kind = '`+kind+`' AND k = 'junk'`)
	}
}

// Only a regular file is the registry file: a link to a good one, a path that
// cannot be looked at, and a directory are each a file that cannot be trusted.
func TestOnlyARegularFileIsTheRegistryFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are not made the same way on Windows")
	}
	r := newRegFixture(t)
	km := r.reg.km
	content, err := signRegistryFile(km, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := writeRegistryFile(real, content); err != nil {
		t.Fatal(err)
	}
	if st, bad := readRegistryFile(km, real); st == nil || bad {
		t.Fatalf("the good file: %v %v", st, bad)
	}
	if st, bad := readRegistryFile(km, filepath.Join(dir, "absent")); st != nil || bad {
		t.Errorf("an absent file is not a file that cannot be trusted: %v %v", st, bad)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if st, bad := readRegistryFile(km, link); st != nil || !bad {
		t.Errorf("a link to a good file was trusted: %v %v", st, bad)
	}
	if st, bad := readRegistryFile(km, filepath.Join(real, "under")); st != nil || !bad {
		t.Errorf("a path under a file was read as absent: %v %v", st, bad)
	}
	if st, bad := readRegistryFile(km, dir); st != nil || !bad {
		t.Errorf("a directory was trusted: %v %v", st, bad)
	}
}

// A name outside ASCII is refused, down to the first character that is not.
func TestAnObjectNameOutsideASCIIIsRefused(t *testing.T) {
	var v map[string]any
	for _, name := range []string{"\u0080", "ſ", "aK"} {
		raw, _ := json.Marshal(map[string]any{name: 1})
		if err := strictDecode(raw, &v); err == nil || !strings.Contains(err.Error(), "outside ASCII") {
			t.Errorf("the name %q: %v", name, err)
		}
	}
	if err := strictDecode([]byte(`{"a":1,"~":2,"\u007f":3}`), &v); err != nil {
		t.Errorf("names that are ASCII: %v", err)
	}
}
