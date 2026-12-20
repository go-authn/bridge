// SPDX-License-Identifier: BSD-3-Clause

package app

// Review A of go-authn/bridge#149 (head ca2b7ff): one failing test per finding.

import (
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func nopLog(string, ...any) {}

// A1. The registry is READ before the lease is taken (newServer reads, serve
// takes the lease afterwards; the offline command does the same). A change
// another process commits between the two is not in the snapshot, and begin
// does not read again: a client the administrator just disabled is served as
// active by the provider that starts.
func TestReviewA1_AClientDisabledBetweenTheReadAndTheLeaseIsNotServed(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Race app", "none")
	r.lease.release() // the provider is stopped

	// The provider starts: newServer reads the registry.
	starting, err := openRegistry(r.s.cfg, r.s.state, r.clock, nopLog)
	if err != nil {
		t.Fatal(err)
	}
	// `authn-bridge clients disable` runs meanwhile, start to finish.
	cli, err := openRegistry(r.s.cfg, r.s.state, r.clock, nopLog)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.begin(lc); err != nil {
		t.Fatal(err)
	}
	if err := cli.setStatus(c.ID, "cli:root", clientDisabled); err != nil {
		t.Fatal(err)
	}
	lc.release()
	// serve takes the lease and begins.
	ls, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatal(err)
	}
	defer ls.release()
	if err := starting.begin(ls); err != nil {
		t.Fatal(err)
	}
	if _, err := starting.lookup(c.ID); err == nil {
		t.Errorf("the provider serves %s as active; the database says disabled", c.ID)
	}
}

// A1, second consequence: the stale holder's next write records a digest over
// the rows it READ, at a generation the other writer already used; the next
// start sees rows the registry row does not record: a false rollback alarm,
// every client pending.
func TestReviewA1_AStaleSnapshotWritesAFalseRollback(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "First app", "none")
	d, _ := r.newClient(t, "Second app", "none")
	r.lease.release()

	stale, err := openRegistry(r.s.cfg, r.s.state, r.clock, nopLog)
	if err != nil {
		t.Fatal(err)
	}
	other, err := openRegistry(r.s.cfg, r.s.state, r.clock, nopLog)
	if err != nil {
		t.Fatal(err)
	}
	lo, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.begin(lo); err != nil {
		t.Fatal(err)
	}
	if err := other.setStatus(c.ID, "cli:one", clientDisabled); err != nil {
		t.Fatal(err)
	}
	lo.release()

	ls, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatal(err)
	}
	defer ls.release()
	if err := stale.begin(ls); err != nil {
		t.Fatal(err)
	}
	// Two sequential, lease-holding, honest writers.
	stale.setStatus(d.ID, "cli:two", clientDisabled)

	again, err := openRegistry(r.s.cfg, r.s.state, r.clock, nopLog)
	if err != nil {
		t.Fatal(err)
	}
	if sn := again.snap.Load(); sn.rolledBack {
		t.Errorf("two sequential writers under the lease left a rollback alarm: %s", sn.why)
	}
}

// A2. Nothing ties a write to the lease: held() is this process's clock against
// the expiry it last wrote, and the transaction does not name the lease row. A
// holder that another start has displaced (its clock is behind by more than the
// TTL, or it was paused past it) still writes until its next heartbeat.
func TestReviewA2_ADisplacedLeaseHolderDoesNotWrite(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Fence app", "none")
	ahead := func() time.Time { return r.clock().Add(2 * leaseTTL) }
	l2, err := acquireLease(r.s.state, ahead)
	if err != nil {
		t.Fatalf("the takeover: %v", err)
	}
	defer l2.release()
	// The row is l2's now. The first holder has not heard.
	if err := r.reg.setStatus(c.ID, "cli:old", clientDisabled); err == nil {
		t.Errorf("a holder whose lease row belongs to another process wrote the registry")
	}
}

// A3. A login that ends for a client that is gone answers THROUGH that client's
// redirect URI (acs.go:154 finishError). The consent answer was fixed in this
// very pull request for the same reason ("an error must not be sent to a URI it
// no longer registers"); RFC 6749 4.1.2.1 says the same of an invalid client.
func TestReviewA3_AGoneClientIsNotRedirectedTo(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Redirect app", "none")
	b, err := r.reg.lookup(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, ch := pkce()
	mk := func() *login {
		return &login{kind: "authorize", client: b, redirectURI: "https://app.example.org/cb", state: "st",
			nonce: "n", challenge: ch, scopes: []string{"openid"}, maxAge: -1}
	}
	who := &person{idp: idpEntity, subject: "alice@" + idpScope, username: "alice"}
	// A first login, approved, so that the next one is past the interstitial.
	page := httptest.NewRecorder()
	r.s.finishLogin(page, httptest.NewRequest("GET", r.s.cfg.Issuer+"/saml/acs", nil), mk(), who)
	if loc := locationOf(t, answer(r.fixture, page, url.Values{"consent": {"yes"}})); loc.Query().Get("code") == "" {
		t.Fatalf("no code at the first login: %s", loc)
	}
	// The client is deleted while a second login is at the IdP.
	if err := r.reg.remove(c.ID, "cli:test"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r.s.finishLogin(w, httptest.NewRequest("GET", r.s.cfg.Issuer+"/saml/acs", nil), mk(), who)
	if loc := w.Header().Get("Location"); strings.Contains(loc, "app.example.org") {
		t.Errorf("the browser is sent to the deleted client's URI: %d %s", w.Code, loc)
	}
}

// A4. The overlap of a previous secret has no bound at load: validate asks only
// that secret_prev_until is not negative, and matchesSecret honours whatever
// the row says. The design (6.6) allows 0, 1 h, 24 h or 7 days.
func TestReviewA4_TheOverlapOfAPreviousSecretIsBounded(t *testing.T) {
	r := newRegFixture(t)
	c, secret := r.newClient(t, "Overlap app", "client_secret_basic")
	row := *c
	row.SecretHashPrev = row.SecretHash
	row.SecretHash = hashClientSecret(r.reg.sk, row.ID, "another")
	row.SecretPrevUntil = registryExpiry.Unix() // the year 9999
	if err := row.validate(); err == nil {
		b, err := blockOf(&row)
		if err != nil {
			t.Fatal(err)
		}
		in := r.clock().Add(50 * 365 * 24 * time.Hour)
		t.Errorf("a row whose previous secret is good until %s loads; that secret matches in fifty years: %v",
			time.Unix(row.SecretPrevUntil, 0).UTC().Format(time.DateOnly), b.matchesSecret(r.reg.sk, secret, in))
	}
}

// A5. FuzzRegistryRows: what its seeds reach. The target unmarshals the input
// into the struct and marshals it AGAIN before loading, so the loader only ever
// reads encoding/json's own output: no repeated name, no name outside ASCII, no
// unknown member, no trailing data -- everything strictDecode exists to refuse.
// And none of the seeds is a row the loader serves, so the one assertion of the
// target (an active client passes validate) starts from nothing.
func TestReviewA5_TheSeedsOfFuzzRegistryRowsReachAServedClient(t *testing.T) {
	seeds := [][]byte{[]byte(servedRowSeed)}
	files, err := filepath.Glob("testdata/fuzz/FuzzRegistryRows/*")
	if err != nil || len(files) == 0 {
		t.Fatalf("no corpus: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 2 {
			t.Fatalf("%s: %d lines", f, len(lines))
		}
		lit := strings.TrimSuffix(strings.TrimPrefix(lines[1], "[]byte("), ")")
		s, err := strconv.Unquote(lit)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		seeds = append(seeds, []byte(s))
	}
	km := make([]byte, 32)
	cfg := regConfig(true, "alice", "bob")
	blk := &clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}}
	lenient(blk)
	if err := blk.check(cfg); err != nil {
		t.Fatal(err)
	}
	decoded, served, active, grants := 0, 0, 0, 0
	for _, raw := range seeds {
		// The fuzzer's own bytes are signed, not what encoding/json makes of them.
		signed, ok := signRawRow(km, fuzzRowKey, raw)
		if !ok {
			continue
		}
		res := loadRawRow(km, blk, signed)
		var again storedClient
		if strictDecode(signed, &again) == nil {
			decoded++
		}
		for _, lc := range res.Clients {
			if len(lc.GrantTypes) > 0 {
				grants++
			}
			served++
			if lc.Effective == clientActive {
				active++
			}
		}
	}
	t.Logf("%d seeds: %d pass strictDecode, %d set grant_types, %d served, %d served as active", len(seeds), decoded, grants, served, active)
	if grants == 0 {
		t.Errorf(`no seed sets grant_types (the seeds spell it "grants", which the row does not have)`)
	}
	if served == 0 {
		t.Errorf("no seed is a row the loader serves: validate is never passed")
	}
	if active == 0 {
		t.Errorf("no seed is served as active: the target's only assertion is never evaluated on the corpus")
	}
}
