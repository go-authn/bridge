// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/oauth2"
	"modernc.org/sqlite"
)

// Two instances of the provider on ONE state database, behind one URL: what a
// load balancer in front of two nodes is (docs/design/ha.md). Each test asserts
// what a highly available deployment needs, and fails at v0.46.0, whose state
// is read from the database at start and from memory after (state.go:33-36,
// store.go:15-19). They are the failing half of the design proposal: they turn
// green when the stores read through to the shared database.
//
// HA_DESIGN_EXPECT_FAIL unset, they are skipped, so that the branch's CI says
// what the rest of the suite says; set, they run.

func haTwoNodes(t *testing.T) *fixture {
	t.Helper()
	if os.Getenv("HA_DESIGN_EXPECT_FAIL") == "" {
		t.Skip("a design-proposal test that fails by design at v0.46.0; HA_DESIGN_EXPECT_FAIL=1 runs it")
	}
	f, _ := stateFixture(t)
	return f
}

// node starts another provider on f's configuration and database: the second
// node, started now, so that it has loaded what the database holds now.
func (f *fixture) node(t *testing.T) *server {
	t.Helper()
	s, err := newServer(f.s.cfg, io.Discard)
	if err != nil {
		t.Fatalf("a second node: %v", err)
	}
	s.poll = f.s.poll
	if err := s.refreshMetadata(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s
}

// serveBy routes every later request to s, as a load balancer may.
func (f *fixture) serveBy(s *server) {
	f.s = s
	f.setHandler(s.handler())
}

// ⛔ SECURITY. A SAML response accepted by node A, posted again to node B,
// must be refused (saml-profiles 4.1.4.5: the one-time use of an assertion
// with a bearer subject confirmation). At v0.46.0 node B holds the replay
// cache and the used-login handles in memory, as loaded at ITS start, and
// accepts the replay: a second authorization code for the same assertion.
func TestHATwoNodesSAMLReplayIsRefused(t *testing.T) {
	f := haTwoNodes(t)
	a := f.s
	b := f.node(t) // started BEFORE the assertion exists, as a peer node is

	r := newRP(t, f, "web", "a-secret-long-enough-to-pass", f.redirect)
	br := newBrowser(t)
	reqID, relay := f.startTo(t, br, r.authURL())
	cookie := br.cookieOf(f.s.cfg.Issuer) // what an attacker who saw the POST holds
	resp := f.respond(reqID, alice)

	first := location(t, br.post(f.s.cfg.Issuer+"/saml/acs", url.Values{"SAMLResponse": {resp}, "RelayState": {relay}}))
	if first.Query().Get("code") == "" {
		t.Fatalf("the genuine response was not accepted on node A: %s", first)
	}

	// The control: the same replay against node A is refused, so the check
	// below can see a refusal.
	again := newBrowser(t)
	again.setCookie(f.s.cfg.Issuer, cookie)
	if res := again.post(f.s.cfg.Issuer+"/saml/acs", url.Values{"SAMLResponse": {resp}, "RelayState": {relay}}); res.StatusCode == http.StatusFound && location(t, res).Query().Get("code") != "" {
		t.Fatal("control: node A itself accepted the replay")
	}

	f.serveBy(b)
	replay := newBrowser(t)
	replay.setCookie(f.s.cfg.Issuer, cookie)
	res := replay.post(f.s.cfg.Issuer+"/saml/acs", url.Values{"SAMLResponse": {resp}, "RelayState": {relay}})
	if res.StatusCode == http.StatusFound && location(t, res).Query().Get("code") != "" {
		t.Errorf("node B accepted a SAML response node A had already accepted: a second code for one assertion")
	}
	_ = a
}

// ⛔ SECURITY. A refresh token rotated on node A, presented again on node B,
// is a reuse (RFC 9700 4.14.2): refused, and its family revoked. At v0.46.0
// node B still holds the retired token in memory and rotates it.
func TestHATwoNodesRefreshReuseIsDetected(t *testing.T) {
	f := haTwoNodes(t)
	tok := f.deviceToken("rclone", "openid")
	b := f.node(t) // has loaded tok's refresh grant

	if _, err := f.refreshWith(t, tok.RefreshToken); err != nil { // rotated on A
		t.Fatalf("refresh on node A: %v", err)
	}
	f.serveBy(b)
	if _, err := f.refreshWith(t, tok.RefreshToken); err == nil {
		t.Error("node B rotated a refresh token node A had already rotated: reuse not detected")
	}
}

// ⛔ SECURITY. A person revoked on node A is revoked on node B. At v0.46.0
// node B keeps honouring the access token at /userinfo -- what motley-cue
// asks at every ssh-oidc login -- until it restarts or the token expires.
func TestHATwoNodesRevocationReachesEveryNode(t *testing.T) {
	f := haTwoNodes(t)
	tok := f.deviceToken("rclone", "openid")
	b := f.node(t)

	if _, err := f.s.revokePerson("alice@" + idpScope); err != nil {
		t.Fatal(err)
	}
	f.serveBy(b)
	if s := f.userinfoStatus(t, tok.AccessToken); s != http.StatusUnauthorized {
		t.Errorf("node B answered /userinfo with %d for a token revoked on node A", s)
	}
}

// AVAILABILITY. A code minted by node A is redeemed at node B (the browser's
// redirect and the client's back-channel POST need not reach the same node).
// At v0.46.0 codes live in memory only (state.go:30-31): invalid_grant.
func TestHATwoNodesCodeRedeemsOnTheOtherNode(t *testing.T) {
	f := haTwoNodes(t)
	b := f.node(t)
	r := newRP(t, f, "web", "a-secret-long-enough-to-pass", f.redirect)
	back := f.login(newBrowser(t), r.authURL(), alice)
	f.serveBy(b)
	if _, err := r.cfg.Exchange(t.Context(), back.Query().Get("code"), oauth2.VerifierOption(r.verifier)); err != nil {
		t.Errorf("a code minted on node A, redeemed on node B: %v", err)
	}
}

// AVAILABILITY. A token issued by node A after node B started is honoured by
// node B. At v0.46.0 node B never reads what was written after its start: 401.
func TestHATwoNodesTokenIssuedElsewhereIsKnown(t *testing.T) {
	f := haTwoNodes(t)
	b := f.node(t)
	tok := f.deviceToken("rclone", "openid")
	f.serveBy(b)
	if s := f.userinfoStatus(t, tok.AccessToken); s != http.StatusOK {
		t.Errorf("node B answered /userinfo with %d for a token node A issued after B started", s)
	}
	if _, err := f.refreshWith(t, tok.RefreshToken); err != nil {
		t.Errorf("node B refused a refresh token node A issued after B started: %v", err)
	}
}

// --- The latency budget: database round trips per step of a login. ---

// countingDriver wraps the SQLite driver and counts what reaches the database:
// every statement, BEGIN and COMMIT/ROLLBACK is one round trip on a network
// database (PostgreSQL's extended protocol pipelines parse/bind/execute into
// one; database/sql sends BEGIN and COMMIT as their own).
type countingDriver struct{ n *atomic.Int64 }

var (
	haCount     atomic.Int64
	haCountOnce sync.Once
)

func (d countingDriver) Open(name string) (driver.Conn, error) {
	c, err := (&sqlite.Driver{}).Open(name)
	if err != nil {
		return nil, err
	}
	return countingConn{c, d.n}, nil
}

type countingConn struct {
	driver.Conn
	n *atomic.Int64
}

func (c countingConn) Prepare(q string) (driver.Stmt, error) {
	c.n.Add(1)
	return c.Conn.Prepare(q)
}

func (c countingConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	c.n.Add(1)
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, o)
	if err != nil {
		return nil, err
	}
	return countingTx{tx, c.n}, nil
}

func (c countingConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.n.Add(1)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c countingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.n.Add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

type countingTx struct {
	driver.Tx
	n *atomic.Int64
}

func (t countingTx) Commit() error   { t.n.Add(1); return t.Tx.Commit() }
func (t countingTx) Rollback() error { t.n.Add(1); return t.Tx.Rollback() }

// TestHALoginRoundTrips measures, it does not judge: how many database round
// trips each step of a federated login costs at v0.46.0, written through.
// docs/design/ha.md multiplies them by the inter-site RTT.
func TestHALoginRoundTrips(t *testing.T) {
	f, dbFile := stateFixture(t)
	if dbFile == "" {
		t.Skip("counts through the SQLite driver")
	}
	haCountOnce.Do(func() { sql.Register("sqlite-counting", countingDriver{&haCount}) })
	db, err := sql.Open("sqlite-counting", "file:"+filepath.ToSlash(dbFile))
	if err != nil {
		t.Fatal(err)
	}
	f.s.cfg.State.db.Close()
	f.s.cfg.State.db = db

	step := func(name string, do func()) {
		t.Helper()
		before := haCount.Load()
		do()
		t.Logf("round trips: %-34s %d", name, haCount.Load()-before)
	}
	r := newRP(t, f, "web", "a-secret-long-enough-to-pass", f.redirect)
	b := newBrowser(t)
	var reqID, relay string
	step("authorize + discovery -> IdP", func() { reqID, relay = f.startTo(t, b, r.authURL()) })
	var back *url.URL
	step("ACS (assertion accepted, code)", func() {
		back = location(t, b.post(f.s.cfg.Issuer+"/saml/acs", url.Values{"SAMLResponse": {f.respond(reqID, alice)}, "RelayState": {relay}}))
	})
	var tok *oauth2.Token
	step("token (code exchange)", func() {
		tok, err = r.cfg.Exchange(t.Context(), back.Query().Get("code"), oauth2.VerifierOption(r.verifier))
		if err != nil {
			t.Fatal(err)
		}
	})
	step("userinfo", func() { f.userinfoStatus(t, tok.AccessToken) })
	dev := f.deviceToken("rclone", "openid") // a client that holds a refresh token
	step("refresh (rotation)", func() {
		if _, err := f.refreshWith(t, dev.RefreshToken); err != nil {
			t.Fatal(err)
		}
	})
}
