// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// Review of PR #150 (findings of the two reviews): each test fails without the
// guard it names.

// The ceremony is bound to the SESSION that began it, not only to the
// administrator: the same administrator signed in a second time (another
// session, with a fresh step-up of its own) cannot finish what the first began.
func TestAnActionIsBoundToTheSessionThatBeganIt(t *testing.T) {
	e := newGateEnv(t)
	other := e.signedIn(e.alice, "alice")
	if other.cookie == e.sess.cookie {
		t.Fatal("the second sign-in is the same session")
	}
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	st, body := e.finish(other, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusUnauthorized || e.ranCount() != 0 {
		t.Errorf("another session of the same administrator finished the action: %d %s, ran %d", st, body, e.ranCount())
	}
	if !strings.Contains(e.log(), "another administrator or session") {
		t.Errorf("not refused for the session binding:\n%s", e.log())
	}
}

// An administrator may have maxPendingActionsPerAdmin actions waiting; the next
// begin is refused, the earlier ones still finish, another administrator is not
// affected, and the table stays far below the shared ceiling.
func TestAnAdministratorHasABoundedNumberOfPendingActions(t *testing.T) {
	e := newGateEnv(t)
	type pend struct {
		h  string
		ch []byte
	}
	var held []pend
	for i := 0; i < maxPendingActionsPerAdmin; i++ {
		st, h, ch := e.begin(e.sess, e.probeReq("n"))
		if st != http.StatusOK {
			t.Fatalf("begin %d: %d %s", i, st, h)
		}
		held = append(held, pend{h, ch})
	}
	if st, body, _ := e.begin(e.sess, e.probeReq("n")); st != http.StatusServiceUnavailable {
		t.Errorf("a begin past the per-administrator bound: %d %s", st, body)
	}
	if n := e.s.actions.count(); n != maxPendingActionsPerAdmin {
		t.Errorf("the table holds %d, want %d", n, maxPendingActionsPerAdmin)
	}
	if maxPendingActions > 1024 {
		t.Errorf("the table is not small: %d", maxPendingActions)
	}
	// Another administrator is not affected.
	bobKey := e.keyOf("bob", yubikeyBio)
	bobSess := e.signedIn(bobKey, "bob")
	if st, h, _ := e.begin(bobSess, e.probeReq("n")); st != http.StatusOK {
		t.Errorf("another administrator's begin: %d %s", st, h)
	}
	// The held ones still finish, and finishing frees a place.
	if st, body := e.finish(e.sess, e.alice, "alice", held[0].h, held[0].ch, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Fatalf("the first held action: %d %s", st, body)
	}
	if st, h, _ := e.begin(e.sess, e.probeReq("n")); st != http.StatusOK {
		t.Errorf("a begin after one finished: %d %s", st, h)
	}
}

// With the shared table full of other administrators' actions, a begin is
// refused (503) and nothing is evicted.
func TestAFullActionTableRefusesABeginWithoutEvicting(t *testing.T) {
	e := newGateEnv(t)
	for i := 0; i < maxPendingActions; i++ {
		c := &ceremony{login: fmt.Sprintf("other%d", i)}
		if err := e.s.actions.put(fmt.Sprintf("k%d", i), c, e.s.now().Add(ceremonyTTL)); err != nil {
			t.Fatalf("filling the table at %d: %v", i, err)
		}
	}
	if st, body, _ := e.begin(e.sess, e.probeReq("n")); st != http.StatusServiceUnavailable {
		t.Errorf("a begin on a full table: %d %s", st, body)
	}
	if n := e.s.actions.count(); n != maxPendingActions {
		t.Errorf("the table holds %d, want %d", n, maxPendingActions)
	}
}

// The checks that the JSON decoder and the other layers would otherwise hide are
// asserted on the function itself, with the message each one gives.
func TestTheRequestChecksEachRefuseOnTheirOwn(t *testing.T) {
	e := newGateEnv(t)
	spec := &clientActionSpec{Params: map[string]int{"Bad-Name": 16, "ok": 16}}
	for _, c := range []struct {
		name   string
		params map[string]string
		want   string
	}{
		{"a declared name outside the grammar", map[string]string{"Bad-Name": "x"}, "a parameter this action does not take"},
		{"a value that is not UTF-8", map[string]string{"ok": "a\xffb"}, "a parameter is not valid UTF-8"},
		{"a good one", map[string]string{"ok": "fine"}, ""},
	} {
		if got := checkActionParams(spec, c.params); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if _, aerr := e.s.checkClientAction(&clientActionRequest{Action: "probe", Client: strings.Repeat("a", clientIDMax+1)}); aerr == nil || aerr.msg != "the client ID is too long" {
		t.Errorf("an ID past the bound: %v", aerr)
	}
	if _, aerr := e.s.checkClientAction(&clientActionRequest{Action: "probe", Client: "bc-aaaaaaaaaaaaaaaaaaaaaaaaaa"}); aerr == nil || aerr.status != http.StatusNotFound {
		t.Errorf("a client that is not there: %v", aerr)
	}
}

// A passkey that cannot be written is a 500 and runs nothing.
func TestAPasskeyThatCannotBeStoredRunsNothing(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	e.s.gateFault = func(p string) error {
		if p == "touch" {
			return errors.New("disk full")
		}
		return nil
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.gateFault = nil
	if st != http.StatusInternalServerError || e.ranCount() != 0 {
		t.Errorf("a passkey that cannot be stored: %d %s, ran %d", st, body, e.ranCount())
	}
}

// touchPasskey reports an encoding that fails and a store that fails, and a row
// that is not there is `false` without an error.
func TestTouchPasskeyReportsItsErrors(t *testing.T) {
	e := newGateEnv(t)
	rec, found, err := e.s.passkeys.passkey(passkeyKey(e.alice.ID))
	if err != nil || !found {
		t.Fatalf("reading the key: %v %v", found, err)
	}
	if still, err := e.s.passkeys.touchPasskey(rec); err != nil || !still {
		t.Fatalf("touching a present key: %v %v", still, err)
	}
	real := touchMarshal
	touchMarshal = func(any) ([]byte, error) { return nil, errors.New("no encoding") }
	still, err := e.s.passkeys.touchPasskey(rec)
	touchMarshal = real
	if err == nil || still {
		t.Errorf("an encoding that fails: %v %v", still, err)
	}
	if err := e.s.passkeys.b.db.Close(); err != nil {
		t.Fatal(err)
	}
	if still, err := e.s.passkeys.touchPasskey(rec); err == nil || still {
		t.Errorf("a store that fails: %v %v", still, err)
	}
}

// A client written by anybody between begin and finish is refused, not only one
// deleted: the action was confirmed for the row the administrator saw.
func TestAClientChangedAfterBeginIsNotActedOn(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	if err := e.reg.setStatus(e.client, "bob", clientDisabled); err != nil {
		t.Fatal(err)
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusConflict || e.ranCount() != 0 {
		t.Errorf("an action ran on a client written since begin: %d %s, ran %d", st, body, e.ranCount())
	}
}

// changeIf is the write half of the same promise: under the writer lock, a row
// that is not the one confirmed is refused.
func TestChangeIfRefusesARowThatIsNotTheConfirmedOne(t *testing.T) {
	e := newGateEnv(t)
	fp, ok := e.reg.fingerprint(e.client)
	if !ok {
		t.Fatal("no fingerprint")
	}
	if err := e.reg.changeIf(e.client, "alice", &fp, func(c *storedClient, _ time.Time) error { c.Status = clientDisabled; return nil }); err != nil {
		t.Fatalf("the confirmed row: %v", err)
	}
	// The same fingerprint again: the row has been written since.
	if err := e.reg.changeIf(e.client, "alice", &fp, func(c *storedClient, _ time.Time) error { c.Status = clientActive; return nil }); err != errClientChanged {
		t.Errorf("a row written since: %v", err)
	}
	if err := e.reg.remove(e.client, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.reg.fingerprint(e.client); ok {
		t.Error("a tombstone has a fingerprint")
	}
}

// The listing carries the load warnings and the degraded state (design 4.2 and
// 5.2), escaped and bounded.
func TestThePortalShowsLoadWarningsAndTheDegradedRegistry(t *testing.T) {
	e := newGateEnv(t)
	sn := *e.reg.snap.Load()
	sn.warnings = []string{"client bc-x: a redirect URI no longer passes: <b>bold</b>"}
	for i := 0; i < 100; i++ {
		sn.warnings = append(sn.warnings, "client bc-y: warn")
	}
	sn.rolledBack, sn.why = true, "the counter went back"
	e.reg.snap.Store(&sn)
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK {
		t.Fatal(st)
	}
	if !strings.Contains(body, `id="clients-warnings"`) || !strings.Contains(body, "no longer passes") {
		t.Errorf("the warnings are not shown:\n%s", body)
	}
	if strings.Contains(body, "<b>bold</b>") || !strings.Contains(body, "&lt;b&gt;bold") {
		t.Errorf("a warning is not escaped:\n%s", body)
	}
	if n := strings.Count(body, "warn</li>"); n > maxQuarantineReported {
		t.Errorf("%d warnings shown, bound %d", n, maxQuarantineReported)
	}
	if !strings.Contains(body, `id="clients-degraded"`) || !strings.Contains(body, "the counter went back") {
		t.Errorf("the degraded state is not shown:\n%s", body)
	}
	sn.warnings, sn.rolledBack, sn.why = nil, false, ""
	e.reg.snap.Store(&sn)
	if _, body := e.get("/account/clients", e.sess); strings.Contains(body, `id="clients-warnings"`) || strings.Contains(body, `id="clients-degraded"`) {
		t.Error("a clean registry shows a warning")
	}
}
