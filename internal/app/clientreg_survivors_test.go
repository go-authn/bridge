// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These tests hold the refusals mutsweep found unheld in the registry slice:
// each fails when its guard is deleted.

func survivorPerson() *person {
	return &person{subject: "s", idp: "https://idp.example", username: "u"}
}

// call runs a token-endpoint handler directly with a client block that was
// authenticated a moment before -- the block a handler holds when the client is
// deleted between the authentication and the token.
func callTokenHandler(h func(http.ResponseWriter, *http.Request, *clientBlock), b *clientBlock, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/token", nil)
	req.PostForm = form
	w := httptest.NewRecorder()
	h(w, req, b)
	return w
}

func wantInvalidClient(t *testing.T, w *httptest.ResponseRecorder, what string) {
	t.Helper()
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"invalid_client"`) {
		t.Errorf("%s: %d %s, want 401 invalid_client", what, w.Code, w.Body.String())
	}
}

// A client deleted after it authenticated gets 401 invalid_client, not a 500, at
// the code exchange, at the refresh and at the device poll.
func TestAClientDeletedAfterItAuthenticatedIsInvalidClient(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Stale app", "client_secret_basic")
	b, _ := r.reg.lookup(c.ID)
	v, ch := pkce()

	code := token()
	r.s.codes.put(code, &grant{
		client: b, redirectURI: "https://app.example.org/cb", challenge: ch,
		scopes: []string{"openid"}, who: survivorPerson(),
	}, r.clock().Add(time.Minute))

	rt, family := token(), token()
	until := r.clock().Add(time.Hour)
	r.s.refresh.put(hashToken(rt), &refreshGrant{client: b, who: survivorPerson(), scopes: []string{"openid"}, family: family, until: until, created: r.clock()}, until)
	r.s.families.put(family, []string{"j"}, until.Add(time.Hour))

	dc := token()
	r.s.devices.put(dc, &deviceGrant{client: b, scopes: []string{"openid"}, who: survivorPerson(), interval: time.Second}, until)

	if err := r.reg.remove(c.ID, "cli:test"); err != nil {
		t.Fatal(err)
	}
	wantInvalidClient(t, callTokenHandler(r.s.exchangeCode, b, url.Values{
		"code": {code}, "code_verifier": {v}, "redirect_uri": {"https://app.example.org/cb"}}), "code exchange")
	wantInvalidClient(t, callTokenHandler(r.s.rotate, b, url.Values{"refresh_token": {rt}}), "refresh")
	wantInvalidClient(t, callTokenHandler(r.s.pollDevice, b, url.Values{"device_code": {dc}}), "device poll")
}

// issue asks about the client BEFORE it looks at the person: a gone client
// that also fails the kind-of-account check is gone, not a refused kind. (The
// second look, after the token is stored, would otherwise give the same error.)
func TestIssueAsksAboutTheClientFirst(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "First app", "client_secret_basic")
	b, _ := r.reg.lookup(c.ID)
	local := *b
	local.Accounts = []string{accountsLocal} // survivorPerson is federated
	if _, _, err := r.s.issue(&local, survivorPerson(), []string{"openid"}, "", "x"); !errors.Is(err, errKindRefused) {
		t.Fatalf("the control, a live client: %v, want errKindRefused", err)
	}
	if err := r.reg.remove(c.ID, "cli:test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.s.issue(&local, survivorPerson(), []string{"openid"}, "", "x"); !errors.Is(err, errClientGone) {
		t.Fatalf("a gone client: %v, want errClientGone", err)
	}
}

// A client that goes between the first look and the end of issue gets no token,
// and the token already stored is taken back. The clock moves past the review
// date once a token has been stored, which is exactly that moment.
func TestAClientGoneWhileATokenIsMadeGetsNone(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Race app", "client_secret_basic")
	b, _ := r.reg.lookup(c.ID)
	clk := func() time.Time {
		if r.s.issued.count() > 0 {
			return time.Now().Add(defaultReviewAfter + time.Hour)
		}
		return time.Now()
	}
	r.reg.now = clk
	if _, _, err := r.s.issue(b, survivorPerson(), []string{"openid"}, "", "x"); !errors.Is(err, errClientGone) {
		t.Fatalf("a client that went while the token was made: %v, want errClientGone", err)
	}
	if n := r.s.issued.count(); n != 0 {
		t.Errorf("%d tokens stay stored for a client that is gone", n)
	}
}

// No refresh token is begun for a client that is gone.
func TestNoRefreshTokenForAGoneClient(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Refresh app", "client_secret_basic")
	b, _ := r.reg.lookup(c.ID)
	withRefresh := *b
	withRefresh.refreshTTL = time.Hour
	if rt, fam := r.s.newRefresh(&withRefresh, survivorPerson(), []string{"openid"}, nil, "j"); rt == "" || fam == "" {
		t.Fatal("the control: a live client got no refresh token")
	}
	if err := r.reg.remove(c.ID, "cli:test"); err != nil {
		t.Fatal(err)
	}
	if rt, fam := r.s.newRefresh(&withRefresh, survivorPerson(), []string{"openid"}, nil, "j"); rt != "" || fam != "" {
		t.Errorf("a gone client got a refresh token %q in family %q", rt, fam)
	}
	if _, ok := r.s.refresh.get(hashToken("")); ok {
		t.Error("an empty token is stored")
	}
}

// putMany reports a database that cannot begin, and a delete the database
// refuses -- by that error, not by the primary key the insert would then hit.
func TestPutManyReportsItsOwnFailures(t *testing.T) {
	sqliteOnly(t)
	r := newRegFixture(t)
	row := rowPut{kind: "zz", k: "a", v: []byte("x"), expires: time.Now().Add(time.Hour)}
	if err := r.s.state.putMany([]rowPut{row}); err != nil {
		t.Fatal(err)
	}
	r.sql(t, `CREATE TRIGGER nodel BEFORE DELETE ON bridge_state WHEN OLD.kind = 'zz' BEGIN SELECT RAISE(ABORT, 'delete refused'); END`)
	if err := r.s.state.putMany([]rowPut{row}); err == nil || !strings.Contains(err.Error(), "delete refused") {
		t.Errorf("a refused delete: %v, want the database's own message", err)
	}
	r.sql(t, `DROP TRIGGER nodel`)
	if err := r.s.state.b.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.s.state.putMany([]rowPut{row}); err == nil {
		t.Error("putMany on a dead database succeeded")
	}
}

// serveConfig is a copy of the fixture's configuration with a state database of
// its own to open (serve closes it).
func (r *regFixture) serveConfig(t *testing.T) *config {
	t.Helper()
	cp := *r.s.cfg
	st := *r.s.cfg.State
	st.db = nil
	if err := st.check(); err != nil {
		t.Fatal(err)
	}
	cp.State = &st
	cp.Listen = "127.0.0.1:0"
	return &cp
}

// A start that cannot take the registry's lease does not serve, and one that
// cannot begin the registry frees the lease it took.
func TestServeRefusesWithoutTheRegistryLease(t *testing.T) {
	r := newRegFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	// Held by the fixture: a second provider must not serve.
	if err := serve(ctx, r.serveConfig(t), io.Discard); err == nil || !strings.Contains(err.Error(), "client registry") || !errors.Is(err, errLeaseHeld) {
		t.Fatalf("served although the lease is held: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatal("serve ran until its context ended")
	}
}

func TestServeRefusesAndFreesTheLeaseWhenTheRegistryCannotBegin(t *testing.T) {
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
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cfg := r.serveConfig(t)
	err := serve(ctx, cfg, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "client registry") {
		t.Fatalf("a registry that cannot begin: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatal("serve ran until its context ended")
	}
	// The lease taken for the failed start is free again.
	st := *r.s.cfg.State
	st.db = nil
	if cerr := st.check(); cerr != nil {
		t.Fatal(cerr)
	}
	l, lerr := acquireLease(&persister{b: &st}, r.clock)
	if lerr != nil {
		t.Fatalf("the failed start kept the lease: %v", lerr)
	}
	l.release()
}

// A registry that cannot be opened stops the server being built.
func TestNewServerRefusesAnUnopenableRegistry(t *testing.T) {
	r := newRegFixture(t)
	cfg := r.serveConfig(t)
	defer cfg.close()
	cfg.salt = []byte("short")
	if s, err := newServer(cfg, io.Discard); err == nil {
		t.Errorf("a server was built on a registry that cannot be opened: %v", s != nil)
	}
}
