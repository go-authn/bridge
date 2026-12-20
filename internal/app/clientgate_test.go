// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-authn/webauthn"
	"github.com/go-authn/webauthn/webauthntest"
)

// The per-action gate (clientgate.go) and the read-only portal
// (clientportal.go): who may, and every way each says no.

const gateBegin = "/account/clients/action/begin"
const gateFinish = "/account/clients/action/finish"

// gateEnv is the administrators' provider with a client registry this test
// holds the lease of, and a probe action that records what it was asked to do.
type gateEnv struct {
	*adminEnv
	reg    *clientRegistry
	lease  *lease
	client string // a stored client's ID
	// genBase is the registry's generation when the audit's life begins.
	genBase uint64
	mu      sync.Mutex
	ran     []gatedAction
}

func newGateEnv(t *testing.T) *gateEnv {
	t.Helper()
	e := &gateEnv{adminEnv: newAdminEnv(t)}
	blk := &clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}, NotifyTo: []string{"bob@mesocentre.example"}}
	if err := blk.check(e.s.cfg); err != nil {
		t.Fatal(err)
	}
	e.s.cfg.ClientRegistration = blk
	reg, err := openRegistry(e.s.cfg, e.s.state, func() time.Time { return e.s.now() }, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	l, err := acquireLease(e.s.state, func() time.Time { return e.s.now() })
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.begin(l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.release)
	e.s.clients, e.reg, e.lease = reg, reg, l
	c, _, err := reg.create(newClientIn{Name: "Lab notebook", Auth: "none", RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	e.client = c.ID
	// The fixture's own client is made before the audit's life: the audit counts
	// the generations from here, as a registry that starts with its chain does.
	_, _, e.genBase = reg.describe("")
	reg.audit.gen = func() uint64 { return reg.snap.Load().gen - e.genBase }
	e.s.clientActs = map[string]*clientActionSpec{
		"probe": {Client: true, Params: map[string]int{"note": 16, "why": 8}, Run: func(s *server, in *gatedAction) (any, *actionError) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.ran = append(e.ran, *in)
			return map[string]string{"did": in.Action}, nil
		}},
		"plain": {Run: func(s *server, in *gatedAction) (any, *actionError) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.ran = append(e.ran, *in)
			return nil, nil
		}},
	}
	return e
}

func (e *gateEnv) ranCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.ran)
}

// begin posts a begin and returns the status, the handle and the challenge.
func (e *gateEnv) begin(s *accountSess, req map[string]any, hdr ...string) (int, string, []byte) {
	e.t.Helper()
	if _, ok := req["csrf"]; !ok {
		req["csrf"] = s.csrf
	}
	e.resetThrottle()
	res := e.accountReq("POST", gateBegin, s.cookie, req, hdr...)
	body := readBody(res)
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, body, nil
	}
	var o struct {
		Handle    string         `json:"handle"`
		PublicKey map[string]any `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(body), &o); err != nil {
		e.t.Fatalf("%v: %s", err, body)
	}
	if o.PublicKey["userVerification"] != "required" {
		e.t.Errorf("the gate does not require user verification: %v", o.PublicKey)
	}
	return res.StatusCode, o.Handle, decB64(e.t, o.PublicKey["challenge"].(string))
}

func (e *gateEnv) probeReq(note string) map[string]any {
	return map[string]any{"action": "probe", "client": e.client, "params": map[string]string{"note": note}}
}

// finish posts an assertion over challenge by a for the administrator login.
func (e *gateEnv) finish(s *accountSess, a *webauthntest.Authenticator, login, handle string, challenge []byte, o webauthntest.Options, extra map[string]any) (int, string) {
	e.t.Helper()
	body := map[string]any{"csrf": s.csrf}
	for k, v := range e.assertionBody(a, login, handle, challenge, o) {
		body[k] = v
	}
	for k, v := range extra {
		body[k] = v
	}
	e.resetThrottle()
	res := e.accountReq("POST", gateFinish, s.cookie, body)
	return res.StatusCode, readBody(res)
}

func TestAClientActionRunsOnceWithExactlyWhatBeginKept(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("hello"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	if e.ranCount() != 0 {
		t.Fatal("the action ran at begin")
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusOK {
		t.Fatalf("finish: %d %s", st, body)
	}
	if e.ranCount() != 1 {
		t.Fatalf("ran %d times", e.ranCount())
	}
	got := e.ran[0]
	if got.Admin != "alice" || got.Action != "probe" || got.Client != e.client || len(got.Params) != 1 || got.Params["note"] != "hello" {
		t.Errorf("the action got %+v", got)
	}
	if got.Credential == "" || got.AAGUID != yubikeyBio {
		t.Errorf("the key that asserted is not recorded: %+v", got)
	}
	if !strings.Contains(body, `"ok":true`) || !strings.Contains(body, `"did":"probe"`) {
		t.Errorf("the answer: %s", body)
	}
	if !strings.Contains(e.log(), "account: audit: client: alice probe") {
		t.Errorf("no audit line:\n%s", e.log())
	}
	// A handle answers once.
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusUnauthorized || e.ranCount() != 1 {
		t.Errorf("a reused handle: %d, ran %d", st, e.ranCount())
	}
}

func TestAClientActionWithNoClientRuns(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, map[string]any{"action": "plain"})
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Fatalf("finish: %d %s", st, body)
	}
	if e.ranCount() != 1 {
		t.Fatalf("ran %d", e.ranCount())
	}
}

func TestTheGateRefusesBegin(t *testing.T) {
	e := newGateEnv(t)
	dave := e.keyOf("dave", yubikeyBio)
	daveSess := e.signedIn(dave, "dave")
	long := strings.Repeat("x", 17)
	cases := []struct {
		name string
		req  map[string]any
		sess *accountSess
		hdr  []string
		want int
	}{
		{"no session", e.probeReq("a"), &accountSess{csrf: e.sess.csrf}, nil, http.StatusUnauthorized},
		{"wrong CSRF", func() map[string]any { r := e.probeReq("a"); r["csrf"] = "nope"; return r }(), e.sess, nil, http.StatusForbidden},
		{"another origin", e.probeReq("a"), e.sess, []string{"Origin", "https://evil.example"}, http.StatusForbidden},
		{"cross-site", e.probeReq("a"), e.sess, []string{"Sec-Fetch-Site", "cross-site"}, http.StatusForbidden},
		{"a form content type", e.probeReq("a"), e.sess, []string{"Content-Type", "application/x-www-form-urlencoded"}, http.StatusUnsupportedMediaType},
		{"not an administrator", e.probeReq("a"), daveSess, nil, http.StatusForbidden},
		{"an unknown action", map[string]any{"action": "launch"}, e.sess, nil, http.StatusBadRequest},
		{"a client for an action that names none", map[string]any{"action": "plain", "client": e.client}, e.sess, nil, http.StatusBadRequest},
		{"no client for one that needs it", map[string]any{"action": "probe"}, e.sess, nil, http.StatusBadRequest},
		{"a malformed client ID", map[string]any{"action": "probe", "client": "bc-../x"}, e.sess, nil, http.StatusBadRequest},
		{"an ID that is too long", map[string]any{"action": "probe", "client": strings.Repeat("a", 300)}, e.sess, nil, http.StatusBadRequest},
		{"a client that does not exist", map[string]any{"action": "probe", "client": "bc-aaaaaaaaaaaaaaaaaaaaaaaaaa"}, e.sess, nil, http.StatusNotFound},
		{"a parameter the action does not take", map[string]any{"action": "probe", "client": e.client, "params": map[string]string{"admin": "bob"}}, e.sess, nil, http.StatusBadRequest},
		{"a parameter that is too long", e.probeReq(long), e.sess, nil, http.StatusBadRequest},
		{"a parameter with a NUL", e.probeReq("a\x00b"), e.sess, nil, http.StatusBadRequest},
	}
	for _, c := range cases {
		st, _, _ := e.begin(c.sess, c.req, c.hdr...)
		if st != c.want {
			t.Errorf("%s: status %d, want %d", c.name, st, c.want)
		}
	}
	// A client of the configuration file is never changed from the web.
	e.s.cfg.Clients = append(e.s.cfg.Clients, clientBlock{ID: "fileshare", Name: "Fileshare"})
	if st, _, _ := e.begin(e.sess, map[string]any{"action": "probe", "client": "fileshare"}); st != http.StatusConflict {
		t.Errorf("a configured client: %d", st)
	}
	// Too many parameters, and the whole too large.
	many := map[string]string{}
	for i := 0; i < 17; i++ {
		many[string(rune('a'+i))] = "x"
	}
	if st, _, _ := e.begin(e.sess, map[string]any{"action": "probe", "client": e.client, "params": many}); st != http.StatusBadRequest {
		t.Errorf("17 parameters: %d", st)
	}
	// Wrong method; the portal off.
	if res := e.accountReq("GET", gateBegin, e.sess.cookie, nil); res.StatusCode < 400 {
		t.Errorf("GET: %d", res.StatusCode)
	}
	// A stale step-up.
	e.advance(adminStepUpMax + time.Second)
	if st, _, _ := e.begin(e.sess, e.probeReq("a")); st != http.StatusForbidden {
		t.Errorf("a stale step-up: %d", st)
	}
	if e.ranCount() != 0 {
		t.Errorf("something ran")
	}
}

func TestTheGateIsOffWithoutThePortal(t *testing.T) {
	for _, off := range []func(e *gateEnv){
		func(e *gateEnv) { e.s.clients = nil },
		func(e *gateEnv) { e.s.cfg.ClientRegistration = nil },
		func(e *gateEnv) { e.s.cfg.Local.adminSet = map[string]bool{} },
	} {
		e := newGateEnv(t)
		off(e)
		for _, p := range []string{gateBegin, gateFinish, "/account/clients", "/account/clients/" + e.client} {
			method := "POST"
			if !strings.HasPrefix(p, "/account/clients/action") {
				method = "GET"
			}
			res := e.accountReq(method, p, e.sess.cookie, map[string]string{"csrf": e.sess.csrf})
			readBody(res)
			if res.StatusCode != http.StatusNotFound {
				t.Errorf("%s with the portal off: %d", p, res.StatusCode)
			}
		}
	}
}

func TestTheGateRefusesFinish(t *testing.T) {
	e := newGateEnv(t)
	bobKey := e.keyOf("bob", yubikeyBio)
	bobSess := e.signedIn(bobKey, "bob")
	plainKey := e.keyOf("alice", "") // enrolled, never attested

	begin := func(s *accountSess) (string, []byte) {
		st, h, ch := e.begin(s, e.probeReq("go"))
		if st != http.StatusOK {
			t.Fatalf("begin: %d %s", st, h)
		}
		return h, ch
	}
	refused := func(name string, st int, want int) {
		t.Helper()
		if st != want {
			t.Errorf("%s: status %d, want %d", name, st, want)
		}
		if e.ranCount() != 0 {
			t.Fatalf("%s: the action ran", name)
		}
	}

	// An unknown handle.
	h, ch := begin(e.sess)
	st, _ := e.finish(e.sess, e.alice, "alice", "no-such-handle", ch, webauthntest.Options{}, nil)
	refused("unknown handle", st, http.StatusUnauthorized)

	// A handle of the step-up ceremony, and the reverse.
	sh, sch := e.stepUpBegin()
	st, _ = e.finish(e.sess, e.alice, "alice", sh, sch, webauthntest.Options{}, nil)
	refused("a step-up handle on the gate", st, http.StatusUnauthorized)
	res := e.accountReq("POST", "/account/stepup/finish", "", e.assertionBody(e.alice, "alice", h, ch, webauthntest.Options{}))
	readBody(res)
	if res.StatusCode == http.StatusOK {
		t.Errorf("a gate handle on the step-up finish: %d", res.StatusCode)
	}
	if e.ranCount() != 0 {
		t.Fatal("ran")
	}

	// Another session's handle.
	h, ch = begin(bobSess)
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	refused("another session's handle", st, http.StatusUnauthorized)

	// The right challenge for another action: the step-up's challenge answers
	// nothing here, and the digest of another parameter is another challenge.
	h, ch = begin(e.sess)
	st, _ = e.finish(e.sess, e.alice, "alice", h, sch, webauthntest.Options{}, nil)
	refused("the wrong challenge", st, http.StatusUnauthorized)
	h, _ = begin(e.sess)
	other := actionChallenge([]byte("0123456789abcdef0123456789abcdef"), actionDigest("alice", "probe", e.client, map[string]string{"note": "evil"}))
	st, _ = e.finish(e.sess, e.alice, "alice", h, other, webauthntest.Options{}, nil)
	refused("a challenge of other parameters", st, http.StatusUnauthorized)

	// No user verification, and nothing else wrong: UP, BE and BS are set (the
	// flags of a synced passkey, so that the stored backup state agrees and no
	// other check can answer), UV is not. Flags 0x01 alone would also clear BE
	// and be refused for that, whatever the policy says.
	h, ch = begin(e.sess)
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{NoDefaultFlags: true, Flags: byte(webauthn.FlagUP | webauthn.FlagBE | webauthn.FlagBS)}, nil)
	refused("no user verification", st, http.StatusUnauthorized)
	if !strings.Contains(e.log(), "user verification") {
		t.Errorf("the refusal is not about user verification:\n%s", e.log())
	}

	// Another account's key, with its own user handle.
	h, ch = begin(e.sess)
	st, _ = e.finish(e.sess, bobKey, "bob", h, ch, webauthntest.Options{}, nil)
	refused("another account's key", st, http.StatusUnauthorized)

	// Another account's key with the administrator's user handle.
	h, ch = begin(e.sess)
	st, _ = e.finish(e.sess, bobKey, "alice", h, ch, webauthntest.Options{}, nil)
	refused("another account's key, the administrator's handle", st, http.StatusUnauthorized)

	// The administrator's own key, never attested.
	h, ch = begin(e.sess)
	st, _ = e.finish(e.sess, plainKey, "alice", h, ch, webauthntest.Options{}, nil)
	refused("an unattested key", st, http.StatusUnauthorized)

	// A params field smuggled into finish.
	h, ch = begin(e.sess)
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, map[string]any{"params": map[string]string{"note": "evil"}})
	refused("a smuggled params field", st, http.StatusBadRequest)
	// ... and the ceremony is not spent by a request the decoder refused, but is
	// by one that reached it: the honest finish on the same handle still works
	// at most once.
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusOK && st != http.StatusUnauthorized {
		t.Errorf("the honest finish after a refused body: %d", st)
	}
	e.mu.Lock()
	e.ran = nil
	e.mu.Unlock()

	// The metadata of the model is revoked between begin and finish.
	h, ch = begin(e.sess)
	e.mds.set(e.mds.entry(yubikeyBio, "REVOKED", e.attCA.cert))
	e.mds.load(e.s.attest)
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st < 400 || e.ranCount() != 0 {
		t.Errorf("a revoked model: %d, ran %d", st, e.ranCount())
	}
}

func TestTheGateRefusesAStaleStepUpAtFinish(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatal(st)
	}
	e.advance(adminStepUpMax + time.Second)
	st, _ = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusForbidden || e.ranCount() != 0 {
		t.Errorf("a stale step-up at finish: %d, ran %d", st, e.ranCount())
	}
}

func TestTheGateRefusesAWrongCSRFAndANonAdminAtFinish(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatal(st)
	}
	bad := &accountSess{cookie: e.sess.cookie, csrf: "wrong"}
	st, _ = e.finish(bad, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusForbidden || e.ranCount() != 0 {
		t.Errorf("a wrong CSRF at finish: %d", st)
	}
	dave := e.keyOf("dave", yubikeyBio)
	ds := e.signedIn(dave, "dave")
	st, _ = e.finish(ds, dave, "dave", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusForbidden || e.ranCount() != 0 {
		t.Errorf("a non-administrator at finish: %d", st)
	}
	// No session; a GET.
	st, _ = e.finish(&accountSess{csrf: e.sess.csrf}, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusUnauthorized {
		t.Errorf("no session at finish: %d", st)
	}
	if res := e.accountReq("GET", gateFinish, e.sess.cookie, nil); res.StatusCode < 400 {
		t.Errorf("GET finish: %d", res.StatusCode)
	}
}

// The digest is the action: any change to it is another digest, and the
// challenge is another with the nonce.
func TestTheActionDigestBindsEverything(t *testing.T) {
	base := actionDigest("alice", "probe", "bc-a", map[string]string{"x": "1", "y": "2"})
	for name, d := range map[string][]byte{
		"admin":   actionDigest("bob", "probe", "bc-a", map[string]string{"x": "1", "y": "2"}),
		"action":  actionDigest("alice", "probe2", "bc-a", map[string]string{"x": "1", "y": "2"}),
		"client":  actionDigest("alice", "probe", "bc-b", map[string]string{"x": "1", "y": "2"}),
		"value":   actionDigest("alice", "probe", "bc-a", map[string]string{"x": "1", "y": "3"}),
		"name":    actionDigest("alice", "probe", "bc-a", map[string]string{"x": "1", "z": "2"}),
		"fewer":   actionDigest("alice", "probe", "bc-a", map[string]string{"x": "1"}),
		"moved":   actionDigest("alice", "probe", "bc-a", map[string]string{"x": "12", "y": ""}),
		"swapped": actionDigest("alice", "probe", "bc-a", map[string]string{"x": "2", "y": "1"}),
		"quoted":  actionDigest("alice", "probe", `bc-a","admin":"x`, map[string]string{"x": "1", "y": "2"}),
	} {
		if bytes.Equal(d, base) {
			t.Errorf("a change of the %s keeps the digest", name)
		}
	}
	if !bytes.Equal(base, actionDigest("alice", "probe", "bc-a", map[string]string{"y": "2", "x": "1"})) {
		t.Error("the digest depends on the order of the parameters")
	}
	if !bytes.Equal(actionDigest("a", "b", "", nil), actionDigest("a", "b", "", map[string]string{})) {
		t.Error("a nil map and an empty one differ")
	}
	n1, n2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if bytes.Equal(actionChallenge(n1, base), actionChallenge(n2, base)) {
		t.Error("the challenge does not depend on the nonce")
	}
	if bytes.Equal(actionChallenge(n1, base), actionChallenge(n1, actionDigest("bob", "probe", "bc-a", nil))) {
		t.Error("the challenge does not depend on the digest")
	}
}

// ---- the portal ----

func (e *gateEnv) get(path string, s *accountSess) (int, string) {
	e.t.Helper()
	e.resetThrottle()
	cookie := ""
	if s != nil {
		cookie = s.cookie
	}
	res := e.accountReq("GET", path, cookie, nil)
	return res.StatusCode, readBody(res)
}

func TestThePortalListsTheClientsReadOnly(t *testing.T) {
	e := newGateEnv(t)
	e.s.cfg.Clients = append(e.s.cfg.Clients, clientBlock{ID: "fileshare", Name: "<b>x</b>"})
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK {
		t.Fatalf("%d %s", st, body)
	}
	for _, want := range []string{"Lab notebook", e.client, "fileshare", "&lt;b&gt;x&lt;/b&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("the list does not show %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "<b>x</b>") {
		t.Error("a name is not escaped")
	}
	if strings.Contains(body, `<form method="post"`) || strings.Contains(body, `name="csrf"`) || strings.Contains(body, "<button type=") {
		t.Error("the read-only list can post something")
	}
	st, body = e.get("/account/clients/"+e.client, e.sess)
	if st != http.StatusOK || !strings.Contains(body, "https://app.example.org/cb") || !strings.Contains(body, "openid") {
		t.Errorf("the detail: %d\n%s", st, body)
	}
	st, body = e.get("/account/clients/fileshare", e.sess)
	if st != http.StatusOK || !strings.Contains(body, "&lt;b&gt;x&lt;/b&gt;") {
		t.Errorf("a configured client's detail: %d", st)
	}
	// A deleted client is not shown, and its page does not exist.
	if err := e.reg.remove(e.client, "alice"); err != nil {
		t.Fatal(err)
	}
	if st, body = e.get("/account/clients", e.sess); strings.Contains(body, e.client) || st != http.StatusOK {
		t.Errorf("a tombstone is listed: %d", st)
	}
	if st, _ = e.get("/account/clients/"+e.client, e.sess); st != http.StatusNotFound {
		t.Errorf("a tombstone's page: %d", st)
	}
}

func TestThePortalRefuses(t *testing.T) {
	e := newGateEnv(t)
	dave := e.keyOf("dave", yubikeyBio)
	ds := e.signedIn(dave, "dave")
	for _, c := range []struct {
		name, path string
		s          *accountSess
		want       int
	}{
		{"no session", "/account/clients", nil, http.StatusFound},
		{"no session, a detail", "/account/clients/" + e.client, nil, http.StatusFound},
		{"not an administrator", "/account/clients", ds, http.StatusForbidden},
		{"not an administrator, a detail", "/account/clients/" + e.client, ds, http.StatusForbidden},
		{"an unknown client", "/account/clients/bc-aaaaaaaaaaaaaaaaaaaaaaaaaa", e.sess, http.StatusNotFound},
		{"a path inside an ID", "/account/clients/" + e.client + "/x", e.sess, http.StatusNotFound},
		{"an ID that is too long", "/account/clients/" + strings.Repeat("a", 200), e.sess, http.StatusNotFound},
		{"an empty ID", "/account/clients/", e.sess, http.StatusNotFound},
	} {
		if st, _ := e.get(c.path, c.s); st != c.want {
			t.Errorf("%s: %d, want %d", c.name, st, c.want)
		}
	}
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		res := e.accountReq(m, "/account/clients", e.sess.cookie, map[string]string{"csrf": e.sess.csrf})
		readBody(res)
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("%s on the list: %d", m, res.StatusCode)
		}
	}
	// A stale step-up.
	e.advance(adminStepUpMax + time.Second)
	if st, _ := e.get("/account/clients", e.sess); st != http.StatusForbidden {
		t.Errorf("a stale step-up: %d", st)
	}
	if st, _ := e.get("/account/clients/"+e.client, e.sess); st != http.StatusForbidden {
		t.Errorf("a stale step-up, a detail: %d", st)
	}
}

func TestThePortalBoundsWhatItShows(t *testing.T) {
	long := strings.Repeat("é", 500)
	if got := portalText(long, 200); len([]rune(got)) != 201 || !strings.HasSuffix(got, "…") {
		t.Errorf("a long text: %d runes", len([]rune(got)))
	}
	if got := portalText("a\x00b\u202ec\nd\xff", 50); strings.ContainsAny(got, "\x00\u202e\n") || strings.Contains(got, "\xff") {
		t.Errorf("a control, a bidi override or bad UTF-8 survived: %q", got)
	}
	if got := portalText("plain text", 50); got != "plain text" {
		t.Errorf("%q", got)
	}
	many := make([]string, 200)
	for i := range many {
		many[i] = "x"
	}
	if got := portalTexts(many, 10); len(got) != portalListMax+1 {
		t.Errorf("a list of 200 shows %d", len(got))
	}
	e := newGateEnv(t)
	e.s.cfg.Clients = append(e.s.cfg.Clients, clientBlock{ID: "fileshare", Name: long})
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK || strings.Contains(body, long) {
		t.Errorf("a long name is not bounded (%d)", st)
	}
}

func TestThePortalNamesAQuarantinedRowQuoted(t *testing.T) {
	e := newGateEnv(t)
	sn := *e.reg.snap.Load()
	sn.quarantined = map[string]string{shown("<script>alert(1)</script>" + strings.Repeat("k", 100)): "the MAC <i>fails</i>"}
	e.reg.snap.Store(&sn)
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK {
		t.Fatal(st)
	}
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "<i>fails") {
		t.Errorf("a quarantined key or reason is not escaped:\n%s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, "1 row(s) quarantined") {
		t.Errorf("the quarantine is not shown:\n%s", body)
	}
}

func TestTheAccountPageLinksToThePortalForAdministratorsOnly(t *testing.T) {
	e := newGateEnv(t)
	if _, body := e.accountPage(e.sess.cookie); !strings.Contains(body, `id="clients-link"`) {
		t.Error("an administrator's account page has no link")
	}
	dave := e.keyOf("dave", yubikeyBio)
	ds := e.signedIn(dave, "dave")
	if _, body := e.accountPage(ds.cookie); strings.Contains(body, `id="clients-link"`) {
		t.Error("a non-administrator is offered the link")
	}
	e.s.clients = nil
	if _, body := e.accountPage(e.sess.cookie); strings.Contains(body, `id="clients-link"`) {
		t.Error("the link is offered with the portal off")
	}
}

// FuzzClientActionRequest: whatever a begin request holds, the checks give an
// answer, never exceed their bounds when they accept, and the digest does not
// depend on the order of the parameters.
func FuzzClientActionRequest(f *testing.F) {
	f.Add([]byte(`{"csrf":"c","action":"probe","client":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","params":{"note":"hello"}}`))
	f.Add([]byte(`{"action":"probe","params":{"note":"a\u0000b"}}`))
	f.Add([]byte(`{"action":"probe","params":{"Note":"x","1":"y"}}`))
	// The spec takes 20 names of up to 4096 bytes: 17 parameters and a total
	// above 32 KiB are each within every other bound, so that the count bound and
	// the total bound are the only things that can refuse them, and the seeds
	// below sit at and just past each.
	spec := &clientActionSpec{Client: true, Params: map[string]int{"note": 16, "why": 8}}
	for i := 0; i < 20; i++ {
		spec.Params[fmt.Sprintf("p%02d", i)] = 4096
	}
	seed := func(n, size int) []byte {
		params := map[string]string{}
		for i := 0; i < n; i++ {
			params[fmt.Sprintf("p%02d", i)] = strings.Repeat("v", size)
		}
		raw, err := json.Marshal(clientActionRequest{Action: "probe", Params: params})
		if err != nil {
			f.Fatal(err)
		}
		return raw
	}
	f.Add(seed(clientActionMaxParams, 1))
	f.Add(seed(clientActionMaxParams+1, 1))
	// 16 names of 3 bytes: the total is exactly the bound at 2045, past it at 2046.
	f.Add(seed(clientActionMaxParams, clientActionTotalMax/clientActionMaxParams-3))
	f.Add(seed(clientActionMaxParams, clientActionTotalMax/clientActionMaxParams-2))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var req clientActionRequest
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil {
			return
		}
		if checkActionParams(spec, req.Params) != "" {
			return
		}
		total := 0
		if len(req.Params) > clientActionMaxParams {
			t.Fatalf("%d parameters accepted", len(req.Params))
		}
		for k, v := range req.Params {
			max, ok := spec.Params[k]
			if !ok || len(v) > max || strings.IndexByte(v, 0) >= 0 {
				t.Fatalf("accepted %q=%q", k, v)
			}
			total += len(k) + len(v)
		}
		if total > clientActionTotalMax {
			t.Fatal("accepted too much")
		}
		d1 := actionDigest("alice", req.Action, req.Client, req.Params)
		rev := map[string]string{}
		for k, v := range req.Params {
			rev[k] = v
		}
		if !bytes.Equal(d1, actionDigest("alice", req.Action, req.Client, rev)) {
			t.Fatal("the digest is not deterministic")
		}
	})
}
