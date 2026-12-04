// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"strings"
	"testing"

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
	if _, _, err := e.reg.create(newClientIn{Name: "Alpha", Auth: "none", RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob"}); err != nil {
		t.Fatal(err)
	}
	_, body := e.get("/account/clients", e.sess)
	a, l := strings.Index(body, "Alpha"), strings.Index(body, "Lab notebook")
	if a < 0 || l < 0 || a > l {
		t.Errorf("the list is not in name order (Alpha at %d, Lab notebook at %d)", a, l)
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
