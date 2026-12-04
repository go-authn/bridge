// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// The bounds of checkActionParams one by one, with an action that takes every
// name, so that no other refusal answers for them.
func TestTheParameterBoundsEachRefuseOnTheirOwn(t *testing.T) {
	names := map[string]int{"Upper": 8}
	seventeen, sixteen := map[string]string{}, map[string]string{}
	for i := 0; i < 17; i++ {
		n := "p" + string(rune('a'+i))
		names[n] = 4
		seventeen[n] = "x"
		if i < 16 {
			sixteen[n] = "x"
		}
	}
	spec := &clientActionSpec{Params: names}
	if why := checkActionParams(spec, seventeen); why != "too many parameters" {
		t.Errorf("17 parameters: %q", why)
	}
	if why := checkActionParams(spec, sixteen); why != "" {
		t.Errorf("16 parameters: %q", why)
	}
	if why := checkActionParams(spec, map[string]string{"Upper": "x"}); why != "a parameter this action does not take" {
		t.Errorf("a name outside the grammar: %q", why)
	}
	if why := checkActionParams(&clientActionSpec{Params: map[string]int{"note": 8}}, map[string]string{"note": "a\xffb"}); !strings.Contains(why, "UTF-8") {
		t.Errorf("bad UTF-8: %q", why)
	}
	// 16 parameters of 3000 bytes each are within every other bound.
	wide := &clientActionSpec{Params: map[string]int{}}
	large := map[string]string{}
	for i := 0; i < 16; i++ {
		n := "w" + string(rune('a'+i))
		wide.Params[n] = 4096
		large[n] = strings.Repeat("v", 3000)
	}
	if why := checkActionParams(wide, large); why != "the parameters are too large" {
		t.Errorf("the whole too large: %q", why)
	}
}

func TestTheGateRefusesWhatOnlyFinishCanSee(t *testing.T) {
	e := newGateEnv(t)
	begin := func() (string, []byte) {
		st, h, ch := e.begin(e.sess, e.probeReq("go"))
		if st != http.StatusOK {
			t.Fatalf("begin: %d %s", st, h)
		}
		return h, ch
	}
	// The action is withdrawn between begin and finish.
	h, ch := begin()
	saved := e.s.clientActs
	e.s.clientActs = map[string]*clientActionSpec{}
	st, _ := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.clientActs = saved
	if st != http.StatusUnauthorized || e.ranCount() != 0 {
		t.Errorf("a withdrawn action: %d, ran %d", st, e.ranCount())
	}
	// A field that is not base64.
	h, ch = begin()
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, map[string]any{"signature": "!!not base64!!"})
	if st != http.StatusUnauthorized || e.ranCount() != 0 {
		t.Errorf("a bad encoding: %d", st)
	}
	// The administrator's own key, with another account's user handle.
	h, ch = begin()
	st, _ = e.finish(e.sess, e.alice, "bob", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusUnauthorized || e.ranCount() != 0 {
		t.Errorf("the own key with another user handle: %d", st)
	}
	// An action that fails answers with its own status, after the assertion.
	e.s.clientActs["fail"] = &clientActionSpec{Run: func(s *server, in *gatedAction) (any, *actionError) {
		return nil, &actionError{http.StatusConflict, "no, because"}
	}}
	st, h2, ch2 := e.begin(e.sess, map[string]any{"action": "fail"})
	if st != http.StatusOK {
		t.Fatalf("begin: %d", st)
	}
	st, body := e.finish(e.sess, e.alice, "alice", h2, ch2, webauthntest.Options{}, nil)
	if st != http.StatusConflict || !strings.Contains(body, "no, because") {
		t.Errorf("an action error: %d %s", st, body)
	}
}

func TestThePortalIsThrottledAndOrdered(t *testing.T) {
	e := newGateEnv(t)
	// Twelve names, created in reverse: the chance that random IDs alone put
	// them in name order is one in 479 million.
	for i := 11; i >= 0; i-- {
		if _, _, err := e.reg.create(newClientIn{Name: "Name-" + string(rune('A'+i)), Auth: "none", RedirectURIs: []string{"https://app.example.org/cb"},
			Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob"}); err != nil {
			t.Fatal(err)
		}
	}
	_, body := e.get("/account/clients", e.sess)
	last := -1
	for i := 0; i < 12; i++ {
		at := strings.Index(body, "Name-"+string(rune('A'+i)))
		if at < 0 || at < last {
			t.Fatalf("the list is not in name order at Name-%c (at %d, after %d)", 'A'+i, at, last)
		}
		last = at
	}
	if portalTime(0) != "" || portalTime(-5) != "" || portalTime(86400) == "" {
		t.Error("portalTime")
	}
	e.resetThrottle()
	for i := 0; i < 1000 && !e.s.localLimit.blocked("127.0.0.1", ""); i++ {
		e.s.localLimit.failed("127.0.0.1", "")
	}
	res := e.accountReq("GET", "/account/clients", e.sess.cookie, nil)
	readBody(res)
	if res.StatusCode != http.StatusTooManyRequests {
		t.Errorf("a throttled host: %d", res.StatusCode)
	}
}

func TestTheClientIDBoundAnswersForItself(t *testing.T) {
	e := newGateEnv(t)
	long := strings.Repeat("a", clientIDMax+1)
	for _, act := range []string{"probe", "plain"} {
		_, aerr := e.s.checkClientAction(&clientActionRequest{Action: act, Client: long})
		if aerr == nil || !strings.Contains(aerr.msg, "too long") {
			t.Errorf("%s with a long client ID: %+v", act, aerr)
		}
	}
}

func TestThePortalAnswersAPathBeforeAnySession(t *testing.T) {
	e := newGateEnv(t)
	for name, p := range map[string]string{
		"empty":  "/account/clients/",
		"long":   "/account/clients/" + strings.Repeat("a", 300),
		"nested": "/account/clients/" + e.client + "/x",
	} {
		if st, _ := e.get(p, nil); st != http.StatusNotFound {
			t.Errorf("%s ID without a session: %d", name, st)
		}
	}
}

// The failures a store or the system can cause, forced at the point they
// belong to, each refuse and run nothing.
func TestTheGateFailsClosedWhenSomethingBreaks(t *testing.T) {
	for _, c := range []struct {
		point string
		want  int
	}{
		{"keys", http.StatusForbidden},
		{"nonce", http.StatusInternalServerError},
		{"ceremony", http.StatusServiceUnavailable},
	} {
		e := newGateEnv(t)
		e.s.gateFault = func(p string) error {
			if p == c.point {
				return errors.New("forced")
			}
			return nil
		}
		if st, _, _ := e.begin(e.sess, e.probeReq("a")); st != c.want {
			t.Errorf("%s at begin: %d, want %d", c.point, st, c.want)
		}
	}
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("a"))
	if st != http.StatusOK {
		t.Fatal(st)
	}
	e.s.gateFault = func(p string) error {
		if p == "passkey" {
			return errors.New("forced")
		}
		return nil
	}
	if st, _ := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusInternalServerError || e.ranCount() != 0 {
		t.Errorf("a passkey that cannot be read: %d, ran %d", st, e.ranCount())
	}
	// The administrator is judged again after the touch: a step-up that went
	// stale while the key was answering.
	e = newGateEnv(t)
	st, h, ch = e.begin(e.sess, e.probeReq("a"))
	if st != http.StatusOK {
		t.Fatal(st)
	}
	e.s.gateFault = func(p string) error {
		if p == "asserted" {
			e.advance(adminStepUpMax + time.Second)
		}
		return nil
	}
	if st, _ := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusForbidden || e.ranCount() != 0 {
		t.Errorf("a step-up gone stale during the assertion: %d, ran %d", st, e.ranCount())
	}
}

// A second key of the administrator, of another model, asserts: the model of
// THAT key is judged, not the session's.
func TestTheGateJudgesTheModelOfTheKeyThatAsserts(t *testing.T) {
	setup := func() (*gateEnv, *webauthntest.Authenticator, string, []byte) {
		e := newGateEnv(t)
		second := e.keyOf("alice", someOtherAA)
		e.s.cfg.Local.aaguidSet[someOtherAA] = true
		e.mds.set(e.mds.entry(yubikeyBio, "FIDO_CERTIFIED_L1", e.attCA.cert), e.mds.entry(someOtherAA, "FIDO_CERTIFIED_L1", e.attCA.cert))
		e.mds.load(e.s.attest)
		st, h, ch := e.begin(e.sess, e.probeReq("a"))
		if st != http.StatusOK {
			t.Fatalf("begin: %d", st)
		}
		return e, second, h, ch
	}
	e, second, h, ch := setup()
	if st, body := e.finish(e.sess, second, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Fatalf("the second key, allowed: %d %s", st, body)
	}
	e, second, h, ch = setup()
	delete(e.s.cfg.Local.aaguidSet, someOtherAA)
	if st, _ := e.finish(e.sess, second, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusUnauthorized || e.ranCount() != 0 {
		t.Errorf("a model no longer allowed: %d, ran %d", st, e.ranCount())
	}
	e, second, h, ch = setup()
	e.mds.set(e.mds.entry(yubikeyBio, "FIDO_CERTIFIED_L1", e.attCA.cert), e.mds.entry(someOtherAA, "REVOKED", e.attCA.cert))
	e.mds.load(e.s.attest)
	if st, _ := e.finish(e.sess, second, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusUnauthorized || e.ranCount() != 0 {
		t.Errorf("a model revoked: %d, ran %d", st, e.ranCount())
	}
}

func TestTheGateNamesABadEncoding(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("a"))
	if st != http.StatusOK {
		t.Fatal(st)
	}
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, map[string]any{"signature": "!!not base64!!"})
	if st != http.StatusUnauthorized || !strings.Contains(e.log(), "bad encoding") {
		t.Errorf("a bad encoding: %d\n%s", st, e.log())
	}
}
