// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// A refresh of an administrator while the FIDO metadata is not current is the
// service's fault: 503, and the refresh token is NOT spent, so it is still good
// when the outage ends. Shown to any other client, the answer is the one a
// bogus token gets, and the token is spent (a wrong client must not tell a live
// grant from a bogus one).
func TestARefreshDuringAMetadataOutageIsA503AndKeepsTheToken(t *testing.T) {
	e := newAdminEnv(t)
	bob := e.keyOf("bob", yubikeyBio)
	rec, _, _ := e.s.passkeys.passkey(passkeyKey(bob.ID))
	acct, _ := e.s.cfg.Local.store.get("bob")
	who := e.s.localPerson(acct, rec)
	client, _ := e.s.cfg.client("web")
	other := *client
	other.ID = "someone-else"

	put := func() string {
		rt, family, until := token(), token(), e.s.now().Add(time.Hour)
		e.s.refresh.put(hashToken(rt), &refreshGrant{client: client, who: who, scopes: []string{"openid"}, family: family, until: until, created: e.s.now()}, until)
		e.s.families.put(family, []string{token()}, until.Add(e.s.cfg.tokenTTL))
		return rt
	}
	rotate := func(c *clientBlock, rt string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		// A crash here (a guard gone in entry) must read as a wrong answer,
		// not kill the binary before the tests that assert the guard run.
		recovered(t, func() { e.s.rotate(w, r, c) })
		return w
	}

	good := e.s.attest
	e.s.attest = e.mds.verifier(t, t.TempDir(), e.s.logf) // nothing loaded: an outage
	rt := put()
	if w := rotate(client, rt); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "temporarily_unavailable") {
		t.Errorf("a refresh during the outage: %d %s, want 503 temporarily_unavailable", w.Code, w.Body.String())
	}
	if _, ok := e.s.refresh.get(hashToken(rt)); !ok {
		t.Error("the refresh token was spent by an outage that is not its fault")
	}
	// Another client is not told: the token is spent, and the answer is invalid_grant.
	rt2 := put()
	if w := rotate(&other, rt2); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
		t.Errorf("another client's refresh during the outage: %d %s, want 400 invalid_grant", w.Code, w.Body.String())
	}
	if _, ok := e.s.refresh.get(hashToken(rt2)); ok {
		t.Error("a refresh token shown to another client was kept")
	}
	// The outage over, the refresh is served.
	e.s.attest = good
	if w := rotate(client, rt); w.Code != http.StatusOK {
		t.Errorf("a refresh after the outage: %d %s", w.Code, w.Body.String())
	}
}

// issue looks at the administrator's key again once the token is stored: a key
// refused between the first look and the put gets no token (the disable would
// not find a token that was not stored yet).
func TestIssueLooksAtTheAdministratorKeyAgainAfterTheToken(t *testing.T) {
	e := newAdminEnv(t)
	bob := e.keyOf("bob", yubikeyBio)
	rec, _, _ := e.s.passkeys.passkey(passkeyKey(bob.ID))
	acct, _ := e.s.cfg.Local.store.get("bob")
	who := e.s.localPerson(acct, rec)
	client, _ := e.s.cfg.client("web")
	if _, _, err := e.s.issue(client, who, []string{"openid"}, "", "x"); err != nil {
		t.Fatalf("control: %v", err)
	}
	var done atomic.Bool
	e.s.now = func() time.Time {
		pcs := make([]uintptr, 4)
		frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
		if f, _ := frames.Next(); strings.HasSuffix(f.Function, "(*server).issue") && done.CompareAndSwap(false, true) {
			// The key becomes a synced one right after the first look.
			e.tweak(bob, func(r *passkeyRecord) { r.BackupEligible = true })
		}
		return time.Now()
	}
	_, _, err := e.s.issue(client, who, []string{"openid"}, "", "x")
	if !done.Load() {
		t.Fatal("the key never changed: the test did not reach the point it is about")
	}
	if !errors.Is(err, errDisabled) {
		t.Errorf("a key refused after the first look got a token: %v, want errDisabled", err)
	}
}

// The gate asks about the key a second time, after the assertion is verified:
// metadata that is current for the first look and gone by the second refuses.
func TestTheClientGateAsksAboutTheKeyAgainAfterTheAssertion(t *testing.T) {
	run := func(jumpAfter int64) (int, int) {
		e := newGateEnv(t)
		st, h, ch := e.begin(e.sess, e.probeReq("one"))
		if st != http.StatusOK {
			t.Fatalf("begin: %d %s", st, h)
		}
		real := e.s.attest.now
		var n atomic.Int64
		e.s.attest.now = func() time.Time {
			pcs := make([]uintptr, 32)
			frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
			for {
				f, more := frames.Next()
				if strings.HasSuffix(f.Function, ".adminKeyCheck") {
					if k := n.Add(1); jumpAfter >= 0 && k > jumpAfter {
						return real().AddDate(10, 0, 0)
					}
					return real()
				}
				if !more {
					return real()
				}
			}
		}
		st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
		return int(n.Load()), e.ranCount()*1000 + st
	}
	total, control := run(-1)
	if total == 0 || total%2 != 0 || control/1000 != 1 {
		t.Fatalf("control: %d clock reads, ran*1000+status %d: want an even count and one run", total, control)
	}
	_, got := run(int64(total / 2))
	if got/1000 != 0 || got%1000 == http.StatusOK {
		t.Errorf("metadata gone after the assertion: ran*1000+status %d, want the action refused", got)
	}
}

// With no metadata loaded the answer for a model is the outage, not a crash.
func TestEntryWithNoMetadataIsTheOutage(t *testing.T) {
	e := newAdminEnv(t)
	v := e.mds.verifier(t, t.TempDir(), e.s.logf) // nothing loaded
	recovered(t, func() {
		if _, err := v.entry(yubikeyBio); !errors.Is(err, errMetadataUnavailable) {
			t.Errorf("a model asked with no metadata: %v, want errMetadataUnavailable", err)
		}
	})
}

// recovered fails the test, as an assertion, when f panics: a guard that is
// gone must be seen as a wrong answer, not as a crash.
func recovered(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("the code gave way where it should have refused: %v", r)
		}
	}()
	f()
}
