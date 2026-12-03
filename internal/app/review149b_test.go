// SPDX-License-Identifier: BSD-3-Clause

package app

// Review B of go-authn/bridge#149 (head ca2b7ff): one test per finding, and the
// hardening of the guards that were held only by a panic.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// B1 (the same finding as A1, reproduced with the slice's own fixture): a client
// deleted before the lease was taken is not served, and the stale process's next
// write does not leave a false rollback alarm.
func TestReview149SnapshotReadBeforeTheLease(t *testing.T) {
	r := newRegFixture(t)
	a, _ := r.newClient(t, "Deleted offline", "client_secret_basic")
	stale, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {}) // newServer
	if err != nil {
		t.Fatal(err)
	}
	if err := r.reg.remove(a.ID, "cli:op"); err != nil { // offline command, under the lease
		t.Fatal(err)
	}
	r.lease.release()
	l, err := acquireLease(r.s.state, r.clock) // serve
	if err != nil {
		t.Fatal(err)
	}
	defer l.release()
	if err := stale.begin(l); err != nil {
		t.Fatal(err)
	}
	if _, err := stale.lookup(a.ID); err == nil {
		t.Errorf("a client deleted before the lease was taken is still served")
	}
	if _, _, err := stale.create(newClientIn{Name: "After", Auth: "client_secret_basic",
		RedirectURIs: []string{"https://app.example.org/cb"}, Scopes: []string{"openid"},
		Accounts: []string{accountsLocal, accountsFederated}, CreatedBy: "alice",
		Status: clientActive, ApprovedBy: "bob"}); err != nil {
		t.Fatal(err)
	}
	fresh, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	if sn := fresh.snap.Load(); sn.rolledBack {
		t.Errorf("the next start sees a rollback: %s", sn.why)
	}
}

// B3: /readyz reports a degraded registry (design 5.2): a quarantined row, or a
// rollback alarm.
func TestReadyzReportsADegradedRegistry(t *testing.T) {
	r := newRegFixture(t)
	if err := r.s.readiness(); errors.Is(err, errRegistryDegraded) {
		t.Fatalf("a healthy registry is degraded: %v", err)
	}
	was := r.reg.snap.Load()
	for name, mut := range map[string]func(*regSnap){
		"rollback":   func(s *regSnap) { s.rolledBack, s.why = true, "the file is older" },
		"quarantine": func(s *regSnap) { s.quarantined = map[string]string{"bc-x": "bc-x: junk"} },
	} {
		cp := *was
		mut(&cp)
		r.reg.snap.Store(&cp)
		if err := r.s.readiness(); !errors.Is(err, errRegistryDegraded) {
			t.Errorf("%s: /readyz says %v, want degraded", name, err)
		}
	}
	r.reg.snap.Store(was)
	if err := r.s.readiness(); errors.Is(err, errRegistryDegraded) {
		t.Errorf("a registry that recovered is still degraded: %v", err)
	}
}

// B4: a client removed after the token was issued, while the refresh token is
// made, gets no 200 and no refresh family: the whole request fails.
func TestAClientRemovedBeforeTheRefreshTokenIsMadeGetsNo200(t *testing.T) {
	r := newRegFixture(t)
	c, secret, err := r.reg.create(newClientIn{
		Name: "Refresh window", Auth: "client_secret_basic", RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal, accountsFederated},
		RefreshLifetime: "1h", CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.reg.lookup(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	// The client is past its review date from the moment a refresh family exists:
	// that is after issue's own checks, inside newRefresh.
	flipped := false
	r.reg.now = func() time.Time {
		if r.s.families.count() > 0 {
			flipped = true
		}
		if flipped {
			return time.Now().Add(defaultReviewAfter + time.Hour)
		}
		return time.Now()
	}
	st, body := r.exchange(t, b, secret, "basic")
	if st == http.StatusOK {
		t.Fatalf("a client gone while its refresh token was made got a 200")
	}
	if st != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Errorf("%d %v, want 401 invalid_client", st, body["error"])
	}
	if n := r.s.families.count(); n != 0 {
		t.Errorf("%d refresh families stay for a client that is gone", n)
	}
}

// B10: the wrong secret at /token is one the shape check lets through, so that
// the hash comparison is what refuses it.
func TestAWellShapedWrongSecretIsRefusedByTheHashCompare(t *testing.T) {
	r := newRegFixture(t)
	for _, place := range []string{"basic", "post"} {
		// One client per placement, the right secret first: a refused attempt
		// slows the client's next one down, which is not what is measured here.
		c, secret := r.newClient(t, "Wrong secret app "+place, "client_secret_"+place)
		b, _ := r.reg.lookup(c.ID)
		wrong := strings.Repeat("A", len(secret))
		if wrong == secret || !wellFormedSecret(wrong) {
			t.Fatalf("the control: %q is not a well-shaped wrong secret", wrong)
		}
		if st, _ := r.exchange(t, b, secret, place); st != http.StatusOK {
			t.Errorf("%s: the right secret: %d", place, st)
		}
		if st, _ := r.exchange(t, b, wrong, place); st != http.StatusUnauthorized {
			t.Errorf("%s: a well-shaped wrong secret: %d, want 401", place, st)
		}
	}
}

// Guards held by an assertion: with the check deleted, the failure is a failed
// assertion here, not a nil dereference somewhere else.
func TestServeWithoutTheLeaseFailsByItsErrorNotAPanic(t *testing.T) {
	r := newRegFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cfg := r.serveConfig(t)
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("serve panicked: %v", p)
			}
		}()
		err = serve(ctx, cfg, io.Discard)
	}()
	if !errors.Is(err, errLeaseHeld) {
		t.Errorf("serve without the lease: %v, want errLeaseHeld", err)
	}
	if err := r.reg.begin(nil); err == nil {
		t.Errorf("begin accepted no lease")
	}
}

// The two database errors of the lease-first fix: the fence's UPDATE failing
// (a write is refused, and no nil result is read) and begin's re-read failing
// (no lease is kept, and the error says so).
func TestTheFenceAndTheBeginReReadFailByTheirErrors(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	l := r.reg.lease
	if _, err := r.s.state.b.db.Exec(`DROP TABLE bridge_state`); err != nil {
		t.Fatal(err)
	}
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("a fenced write on a broken database panicked: %v", p)
			}
		}()
		err = r.s.state.putManyFenced([]rowPut{{kind: "zz", k: "a", v: []byte("x"), expires: time.Now().Add(time.Hour)}}, l)
	}()
	if err == nil || errors.Is(err, errLeaseLost) {
		t.Errorf("a fenced write on a broken database: %v, want the database's error", err)
	}
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("begin on a broken database panicked: %v", p)
			}
		}()
		err = r.reg.begin(l)
	}()
	if err == nil {
		t.Errorf("begin re-read a registry it cannot read and said nothing")
	}
	if r.reg.lease != nil {
		t.Errorf("begin kept the lease after its re-read failed")
	}
}

func TestPutManyOnAnUnbeginnableDatabaseFailsByItsError(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	if err := r.s.state.b.db.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("putMany panicked: %v", p)
			}
		}()
		err = r.s.state.putMany([]rowPut{{kind: "zz", k: "a", v: []byte("x"), expires: time.Now().Add(time.Hour)}})
	}()
	if err == nil {
		t.Error("putMany on a database that cannot begin succeeded")
	}
}
