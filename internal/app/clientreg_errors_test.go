// SPDX-License-Identifier: BSD-3-Clause

package app

import (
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
	if _, _, err := r.reg.create(in); err == nil {
		t.Error("a redirect URI over http was accepted")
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
