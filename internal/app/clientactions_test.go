// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// The five actions of the portal (create, rotate, disable, enable, delete)
// through the per-action gate: what each does, and that each refusal leaves the
// registry, the audit and the mailbox as they were.

func newActionsEnv(t *testing.T) *gateEnv {
	t.Helper()
	e := newGateEnv(t)
	e.s.clientActs = defaultClientActions()
	e.onlyAliceAndBob()
	return e
}

// act runs one action by alice through begin and finish. A refusal at begin
// comes back as its status with begun false.
func (e *gateEnv) act(action, client string, params map[string]string) (status int, body string, begun bool) {
	e.t.Helper()
	req := map[string]any{"action": action, "params": params}
	if client != "" {
		req["client"] = client
	}
	st, h, ch := e.begin(e.sess, req)
	if st != http.StatusOK {
		return st, h, false
	}
	st, body = e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	return st, body, true
}

func (e *gateEnv) must(action, client string, params map[string]string) map[string]any {
	e.t.Helper()
	st, body, _ := e.act(action, client, params)
	if st != http.StatusOK {
		e.t.Fatalf("%s: %d %s", action, st, body)
	}
	var r struct {
		OK     bool           `json:"ok"`
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &r); err != nil || !r.OK {
		e.t.Fatalf("%s: %v %s", action, err, body)
	}
	return r.Result
}

// state is what a refused action must not move.
type actionState struct {
	clients int
	fp      string
	audit   int
	mails   int
}

func (e *gateEnv) state() actionState {
	e.t.Helper()
	rows, err := e.reg.audit.entries()
	if err != nil {
		e.t.Fatal(err)
	}
	fp, _ := e.reg.fingerprint(e.client)
	return actionState{len(e.reg.list()), fmt.Sprintf("%x", fp), len(rows), len(e.sent())}
}

func goodCreate() map[string]string {
	return map[string]string{
		"name": "Notebook two", "auth": "client_secret_basic", "redirect_uris": "https://app.example.org/cb",
		"scopes": "openid", "accounts": "local",
	}
}

func with(p map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range p {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "-" {
			delete(out, kv[i])
		} else {
			out[kv[i]] = kv[i+1]
		}
	}
	return out
}

func TestCreateMakesAStoredClientAndShowsItsSecretOnce(t *testing.T) {
	e := newActionsEnv(t)
	res := e.must("create", "", goodCreate())
	id, _ := res["id"].(string)
	secret, _ := res["secret"].(string)
	if !strings.HasPrefix(id, "bc-") || secret == "" || res["name"] != "Notebook two" {
		t.Fatalf("the result: %v", res)
	}
	// By default the new client waits for a second administrator.
	if _, err := e.reg.lookup(id); err == nil || !strings.Contains(err.Error(), "waiting for approval") {
		t.Fatalf("the client is not stored as pending: %v", err)
	}
	// The secret is in the answer and nowhere else.
	rows, _ := e.reg.audit.entries()
	raw, _ := json.Marshal(rows)
	if len(rows) == 0 || rows[len(rows)-1].Action != "create" || rows[len(rows)-1].Client != id {
		t.Errorf("the audit: %s", raw)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(e.log(), secret) {
		t.Error("the secret is in the audit or the log")
	}
	for _, m := range e.sent() {
		if strings.Contains(m.body, secret) {
			t.Errorf("the secret is in a mail:\n%s", m.body)
		}
	}
	if m := e.sent(); len(m) != 1 || !strings.Contains(m[0].body, "create") {
		t.Errorf("the notice: %+v", m)
	}
	if st, body := e.actBy(e.bob(), "approve", id); st != http.StatusOK {
		t.Fatalf("bob: %d %s", st, body)
	}
	if b, err := e.reg.lookup(id); err != nil || b.Name != "Notebook two" {
		t.Fatalf("the approved client is not stored: %v %v", b, err)
	}
	// A client of kind none has no secret to show.
	res = e.must("create", "", with(goodCreate(), "name", "Public app", "auth", "none"))
	if _, ok := res["secret"]; ok {
		t.Errorf("a public client got a secret: %v", res)
	}
}

func TestARefusedActionChangesNothing(t *testing.T) {
	e := newActionsEnv(t)
	e.s.cfg.Clients = append(e.s.cfg.Clients, clientBlock{ID: "fileshare", Name: "Fileshare"})
	long := strings.Repeat("a", maxClientNameBytes+1)
	cases := []struct {
		name   string
		action string
		client string
		params map[string]string
		want   int
	}{
		{"a plain http redirect", "create", "", with(goodCreate(), "redirect_uris", "http://app.example.org/cb"), http.StatusUnprocessableEntity},
		{"a fragment in a redirect", "create", "", with(goodCreate(), "redirect_uris", "https://app.example.org/cb#x"), http.StatusUnprocessableEntity},
		{"a reserved name", "create", "", with(goodCreate(), "name", "Fileshare"), http.StatusUnprocessableEntity},
		{"the name of an existing client", "create", "", with(goodCreate(), "name", "Lab notebook"), http.StatusUnprocessableEntity},
		{"no accounts", "create", "", with(goodCreate(), "accounts", "-"), http.StatusBadRequest},
		{"no name", "create", "", with(goodCreate(), "name", "-"), http.StatusBadRequest},
		{"no auth", "create", "", with(goodCreate(), "auth", "-"), http.StatusBadRequest},
		{"an unknown auth", "create", "", with(goodCreate(), "auth", "tls_client_auth"), http.StatusBadRequest},
		{"keys for a secret client", "create", "", with(goodCreate(), "jwks", `{"keys":[]}`), http.StatusBadRequest},
		{"no keys for private_key_jwt", "create", "", with(goodCreate(), "auth", "private_key_jwt"), http.StatusBadRequest},
		{"an unknown parameter", "create", "", with(goodCreate(), "status", "active"), http.StatusBadRequest},
		{"a too long name", "create", "", with(goodCreate(), "name", long), http.StatusBadRequest},
		{"a rotation of a client with no secret", "rotate", e.client, nil, http.StatusUnprocessableEntity},
		{"an unknown overlap", "rotate", e.client, map[string]string{"overlap": "2d"}, http.StatusBadRequest},
		{"an enable of an active client", "enable", e.client, nil, http.StatusUnprocessableEntity},
		{"an unknown client", "delete", "bc-aaaaaaaaaaaaaaaaaaaaaaaaaa", nil, http.StatusNotFound},
		{"a configured client", "disable", "fileshare", nil, http.StatusConflict},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := e.state()
			st, body, _ := e.act(c.action, c.client, c.params)
			if st == http.StatusOK {
				t.Fatalf("accepted: %s", body)
			}
			if st != c.want {
				t.Errorf("status %d %s, want %d", st, body, c.want)
			}
			if after := e.state(); after != before {
				t.Errorf("the refusal changed the state: %+v -> %+v", before, after)
			}
		})
	}
}

// With a single administrator nobody can approve a request outside the
// ceiling (design 6.1): it is refused, as before, and nothing is stored.
func TestACreateOutsideTheCeilingByASingleAdminIsRefused(t *testing.T) {
	e := newActionsEnv(t)
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	for _, p := range []map[string]string{
		with(goodCreate(), "redirect_uris", "https://evil.example.net/cb"),
		with(goodCreate(), "scopes", "openid groups"),
	} {
		before := e.state()
		st, body, begun := e.act("create", "", p)
		if st != http.StatusForbidden || !begun || !strings.Contains(body, "second administrator") {
			t.Fatalf("%d %s", st, body)
		}
		if after := e.state(); after != before {
			t.Errorf("%+v -> %+v", before, after)
		}
	}
}

func TestAnAssertionThatDoesNotVerifyChangesNothing(t *testing.T) {
	e := newActionsEnv(t)
	st, h, ch := e.begin(e.sess, map[string]any{"action": "create", "params": goodCreate()})
	if st != http.StatusOK {
		t.Fatal(st, h)
	}
	before := e.state()
	bad := append([]byte(nil), ch...)
	bad[0] ^= 1
	if st, body := e.finish(e.sess, e.alice, "alice", h, bad, webauthntest.Options{}, nil); st == http.StatusOK {
		t.Fatalf("a wrong challenge was accepted: %s", body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
	// Nor does a begin with no CSRF token.
	res := e.accountReq("POST", gateBegin, e.sess.cookie, map[string]any{"csrf": "no", "action": "create", "params": goodCreate()})
	if res.StatusCode == http.StatusOK {
		t.Error("a begin with a wrong CSRF token")
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

func TestTheLimitStopsTheActionsOfThePortal(t *testing.T) {
	e := newActionsEnv(t)
	old := clientMutationsPerHour
	clientMutationsPerHour = 1
	t.Cleanup(func() { clientMutationsPerHour = old })
	e.must("create", "", goodCreate())
	before := e.state()
	st, body, begun := e.act("create", "", with(goodCreate(), "name", "Another"))
	if st != http.StatusTooManyRequests || begun {
		t.Fatalf("%d %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

func TestAClientThatChangedSinceBeginIsNotRotated(t *testing.T) {
	e := newActionsEnv(t)
	id, _ := e.makeActive(goodCreate())["id"].(string)
	st, h, ch := e.begin(e.sess, map[string]any{"action": "rotate", "client": id, "params": map[string]string{}})
	if st != http.StatusOK {
		t.Fatal(st, h)
	}
	if err := e.reg.change(id, "bob", func(c *storedClient, _ time.Time) error { c.Name = "Renamed"; return nil }); err != nil {
		t.Fatal(err)
	}
	before := e.state()
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusConflict {
		t.Fatalf("%d %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

func TestRotateGivesANewSecretAndTheOldOneEndsWithNoOverlap(t *testing.T) {
	e := newActionsEnv(t)
	created := e.makeActive(goodCreate())
	id, old := created["id"].(string), created["secret"].(string)
	fp0, _ := e.reg.fingerprint(id)
	res := e.must("rotate", id, map[string]string{"overlap": "24h"})
	fresh, _ := res["secret"].(string)
	if fresh == "" || fresh == old || res["overlap"] != "24h" {
		t.Fatalf("%v", res)
	}
	if fp1, _ := e.reg.fingerprint(id); fp1 == fp0 {
		t.Error("the stored secret did not change")
	}
	res = e.must("rotate", id, map[string]string{"revoke": "1", "overlap": "7d"})
	if res["overlap"] != "0" || res["revoked"] == nil {
		t.Errorf("a revoking rotation keeps an overlap: %v", res)
	}
	for _, m := range e.sent() {
		if strings.Contains(m.body, fresh) || strings.Contains(m.body, old) {
			t.Errorf("a secret is in a notice:\n%s", m.body)
		}
	}
	if strings.Contains(e.log(), fresh) || strings.Contains(e.log(), old) {
		t.Error("a secret is in the log")
	}
}

func TestDisableAndDeleteEndWhatTheClientHolds(t *testing.T) {
	for _, action := range []string{"disable", "delete"} {
		t.Run(action, func(t *testing.T) {
			e := newActionsEnv(t)
			b, err := e.reg.lookup(e.client)
			if err != nil {
				t.Fatal(err)
			}
			until := e.s.now().Add(time.Hour)
			rt, family := token(), token()
			e.s.refresh.put(hashToken(rt), &refreshGrant{client: b, who: survivorPerson(), scopes: []string{"openid"}, family: family, until: until, created: e.s.now()}, until)
			e.s.families.put(family, []string{"j"}, until.Add(time.Hour))
			res := e.must(action, e.client, nil)
			if rv, _ := res["revoked"].(map[string]any); rv == nil || rv["families"] != float64(1) {
				t.Errorf("%v", res)
			}
			held := 0
			e.s.refresh.each(func(string, *refreshGrant) { held++ })
			if held != 0 {
				t.Errorf("%d refresh grants left", held)
			}
			if action == "delete" {
				if e.reg.exists(e.client) {
					t.Error("the client is still there")
				}
				return
			}
			// A disabled client can be enabled again.
			res = e.must("enable", e.client, nil)
			if res["status"] != clientActive {
				t.Errorf("%v", res)
			}
		})
	}
}

// A pending client leaves pending by approval, rejection or expiry only
// (review of #160, findings 1): not by a disable followed by an enable.
func TestAPendingClientCannotBeMadeActiveByDisableThenEnable(t *testing.T) {
	e := newActionsEnv(t)
	if err := e.reg.requarantine(e.client, "bob"); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"disable", "enable"} {
		before := e.state()
		if st, body, _ := e.act(action, e.client, nil); st == http.StatusOK {
			t.Fatalf("%s of a pending client accepted: %s", action, body)
		}
		if after := e.state(); after != before {
			t.Errorf("%s changed the state: %+v -> %+v", action, before, after)
		}
	}
	if _, err := e.reg.lookup(e.client); !errors.Is(err, errClientPending) {
		t.Errorf("the client is %v, want it still pending", err)
	}
}

// The secret a client had when it was disabled does not answer again by way of a
// rotation with an overlap (review of #160, finding 2).
func TestADisabledClientsOldSecretDoesNotAnswerAgain(t *testing.T) {
	e := newActionsEnv(t)
	created := e.makeActive(goodCreate())
	id, old := created["id"].(string), created["secret"].(string)
	e.must("disable", id, nil)
	res := e.must("rotate", id, map[string]string{"overlap": "7d"})
	fresh, _ := res["secret"].(string)
	if res["overlap"] != "0" {
		t.Errorf("a disabled client's rotation reports overlap %v", res["overlap"])
	}
	e.must("enable", id, nil)
	b, err := e.reg.lookup(id)
	if err != nil {
		t.Fatal(err)
	}
	now := e.s.now()
	if b.matchesSecret(e.reg.sk, old, now) {
		t.Error("the secret of before the disable answers again")
	}
	if !b.matchesSecret(e.reg.sk, fresh, now) {
		t.Error("the new secret does not answer")
	}
	// An enable clears a previous secret whatever put it there.
	if err := e.reg.change(id, "bob", func(c *storedClient, _ time.Time) error {
		c.Status, c.SecretHashPrev, c.SecretPrevUntil = clientDisabled, c.SecretHash, now.Add(time.Hour).Unix()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	e.must("enable", id, nil)
	if b, _ = e.reg.lookup(id); b.secretHashPrev != "" {
		t.Error("an enable kept a previous secret")
	}
}

// A rotation that revokes ends an exchange that authenticated with the old
// secret before it (review of #160, finding 3); one that keeps an overlap does
// not.
func TestARevokingRotationEndsAnExchangeThatAuthenticatedBefore(t *testing.T) {
	e := newActionsEnv(t)
	id, _ := e.makeActive(goodCreate())["id"].(string)
	held, err := e.reg.lookup(id)
	if err != nil {
		t.Fatal(err)
	}
	e.must("rotate", id, map[string]string{"overlap": "1h"})
	if err := e.s.stillAnswers(held); err != nil {
		t.Errorf("an overlap rotation ended the exchange: %v", err)
	}
	e.must("rotate", id, map[string]string{"revoke": "1"})
	if err := e.s.stillThere(held); err != nil {
		t.Fatalf("stillThere: %v", err) // the gap: the client is active
	}
	if err := e.s.stillAnswers(held); !errors.Is(err, errClientGone) {
		t.Errorf("stillAnswers: %v, want errClientGone", err)
	}
}

// The refresh exchange is where the finding bites: it authenticated with the old
// secret, the secret was replaced before its put, and no refresh token comes out.
func TestARefreshThatAuthenticatedWithAReplacedSecretGetsNoToken(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Rotated app", "client_secret_basic")
	held, err := r.reg.lookup(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	until := r.clock().Add(time.Hour)
	rt, family := token(), token()
	r.s.refresh.put(hashToken(rt), &refreshGrant{client: held, who: &person{subject: "s", idp: "i", username: "u"}, scopes: []string{"openid"}, family: family, until: until, created: r.clock()}, until)
	r.s.families.put(family, []string{"j"}, until.Add(time.Hour))
	// The rotation that revokes lands after the exchange authenticated and
	// after revokeClient took its snapshot: modelled by the write alone.
	fresh, _ := newClientSecret()
	if err := r.reg.change(c.ID, "bob", func(row *storedClient, _ time.Time) error {
		row.SecretHash, row.SecretHashPrev, row.SecretPrevUntil = hashClientSecret(r.reg.sk, c.ID, fresh), "", 0
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r.s.rotate(w, req, held)
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "refresh_token\":") {
		t.Fatalf("%d %s, want 401 and no refresh token", w.Code, w.Body.String())
	}
	left := 0
	r.s.refresh.each(func(string, *refreshGrant) { left++ })
	if left != 0 {
		t.Errorf("%d refresh grants left", left)
	}
}

func TestEnableOfAClientOutsideTheCeilingByASingleAdminIsRefused(t *testing.T) {
	e := newActionsEnv(t)
	id, _ := e.makeActive(goodCreate())["id"].(string)
	e.must("disable", id, nil)
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	// The ceiling is tightened while it is disabled.
	e.reg.ceiling.Accounts = []string{accountsFederated}
	before := e.state()
	if st, body, _ := e.act("enable", id, nil); st != http.StatusForbidden && st != http.StatusUnprocessableEntity {
		t.Fatalf("status %d, want a refusal for the ceiling: %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

func TestTheParametersAreBoundedBeforeAnAssertionIsAsked(t *testing.T) {
	e := newActionsEnv(t)
	big := with(goodCreate(), "scopes", strings.Repeat("x", 513))
	before := e.state()
	if st, body, begun := e.act("create", "", big); st != http.StatusBadRequest || begun {
		t.Fatalf("%d %s", st, body)
	}
	if st, body, begun := e.act("rotate", e.client, map[string]string{"overlap": "1h", "extra": "1"}); st != http.StatusBadRequest || begun {
		t.Fatalf("%d %s", st, body)
	}
	if after := e.state(); after != before {
		t.Errorf("%+v -> %+v", before, after)
	}
}

var langs = func() []string {
	var out []string
	for _, l := range languages {
		out = append(out, l.Code)
	}
	return out
}()

// templateKeys are the words a template asks for.
func templateKeys(t *testing.T, name string) []string {
	t.Helper()
	raw, err := templateFS.ReadFile("web/templates/" + name + ".html")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, m := range regexp.MustCompile(`\{\{t "([^"]+)"\}\}`).FindAllStringSubmatch(string(raw), -1) {
		keys = append(keys, m[1])
	}
	return keys
}

func TestThePagesOfTheActionsAreInSevenLanguages(t *testing.T) {
	if len(langs) != 7 {
		t.Fatalf("%d languages", len(langs))
	}
	for _, page := range []string{"clientnew", "clientdetail", "clients"} {
		for _, k := range templateKeys(t, page) {
			for _, l := range langs {
				if v, ok := lookup(l, k); !ok || v == "" {
					t.Errorf("%s: no %q in %s", page, k, l)
				}
			}
		}
	}
	e := newActionsEnv(t)
	seen := map[string]string{}
	for _, l := range langs {
		for _, path := range []string{"/account/clients/new", "/account/clients/" + e.client} {
			res := e.accountReq("GET", path, e.sess.cookie, nil, "Accept-Language", l)
			body := readBody(res)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s %s: %d", l, path, res.StatusCode)
			}
			csp := res.Header.Get("Content-Security-Policy")
			for _, want := range []string{"script-src 'self'", "connect-src 'self'", "default-src 'none'", "frame-ancestors 'none'"} {
				if !strings.Contains(csp, want) {
					t.Errorf("%s %s: the policy lacks %q: %s", l, path, want, csp)
				}
			}
			if strings.Contains(csp, "unsafe") {
				t.Errorf("the policy is loosened: %s", csp)
			}
			if !strings.Contains(body, `data-csrf="`+e.sess.csrf+`"`) {
				t.Errorf("%s %s: no CSRF token in the page", l, path)
			}
			if !strings.Contains(body, `lang="`+langTag(l)+`"`) {
				t.Errorf("%s %s: wrong page language", l, path)
			}
			if strings.Contains(body, "<script>") || strings.Contains(body, " onclick=") {
				t.Errorf("%s %s: an inline script", l, path)
			}
			seen[l+path] = body
		}
	}
	if seen["fr/account/clients/new"] == seen["en/account/clients/new"] || seen["ja/account/clients/new"] == seen["zh/account/clients/new"] {
		t.Error("the languages draw the same page")
	}
}

func TestTheGateScriptIsServedAndTheFormsAreMarked(t *testing.T) {
	e := newActionsEnv(t)
	res := e.accountReq("GET", "/account/clients/gate.js", e.sess.cookie, nil)
	body := readBody(res)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "javascript") {
		t.Fatalf("%d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if strings.Contains(body, "innerHTML") || strings.Contains(body, "eval(") {
		t.Error("the script writes markup")
	}
	_, page := e.get("/account/clients/"+e.client, e.sess)
	for _, want := range []string{`data-action="disable"`, `data-action="delete"`, `data-client="` + e.client + `"`, `src="gate.js"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the client page lacks %s", want)
		}
	}
	// No link and no form for a configured client.
	e.s.cfg.Clients = append(e.s.cfg.Clients, clientBlock{ID: "fileshare", Name: "Fileshare"})
	if _, page := e.get("/account/clients/fileshare", e.sess); strings.Contains(page, "data-gate") {
		t.Error("a configured client has action forms")
	}
	// The portal off: the script is not there.
	e.s.clients = nil
	e.s.clientActs = nil
	if st, _ := e.get("/account/clients/gate.js", e.sess); st != http.StatusNotFound {
		t.Errorf("the script with the portal off: %d", st)
	}
}

func TestParseCreateParamsRefusesWhatItCannotRead(t *testing.T) {
	good, err := parseCreateParams(goodCreate())
	if err != nil || good.Name != "Notebook two" || len(good.Scopes) != 1 || good.JWKS != nil {
		t.Fatalf("%+v %v", good, err)
	}
	for name, p := range map[string]map[string]string{
		"a NUL":              with(goodCreate(), "name", "a\x00b"),
		"invalid UTF-8":      with(goodCreate(), "name", "a\xffb"),
		"a negative refresh": with(goodCreate(), "refresh_lifetime", "-1h"),
		"a huge refresh":     with(goodCreate(), "refresh_lifetime", "9999h"),
		"a text refresh":     with(goodCreate(), "refresh_lifetime", "soon"),
		"no redirect URI":    with(goodCreate(), "redirect_uris", ""),
		"blank redirects":    with(goodCreate(), "redirect_uris", " \n\t\n"),
		"too many redirects": with(goodCreate(), "redirect_uris", strings.Repeat("https://app.example.org/cb\n", maxRedirectURIs+1)),
	} {
		if _, err := parseCreateParams(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// FuzzParseCreateParams: whatever the parameters hold, the parser answers, and an
// answer it accepts is within every bound it states.
func FuzzParseCreateParams(f *testing.F) {
	f.Add("Notebook", "client_secret_basic", "https://app.example.org/cb", "openid", "local", "", "")
	f.Add("a\x00b", "none", "https://a/b\n\n  https://c/d", "openid,profile", "local federated", "", "1h")
	f.Add("", "private_key_jwt", "", "", "", `{"keys":[]}`, "-1s")
	f.Add("x", "none", strings.Repeat("https://a/b\n", maxRedirectURIs+2), "openid", "local", "", "720h")
	f.Add("\xff", "tls", "http://a", "groups", "both", "{", "0")
	f.Fuzz(func(t *testing.T, name, auth, redirects, scopes, accounts, jwks, refresh string) {
		in, err := parseCreateParams(map[string]string{"name": name, "auth": auth, "redirect_uris": redirects,
			"scopes": scopes, "accounts": accounts, "jwks": jwks, "refresh_lifetime": refresh})
		if err != nil {
			return
		}
		if in.Name == "" || len(in.Name) > maxClientNameBytes || len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > maxRedirectURIs ||
			len(in.Accounts) == 0 || len(in.Scopes) == 0 {
			t.Fatalf("out of bounds: %+v", in)
		}
		if (in.Auth == "private_key_jwt") != (len(in.JWKS) > 0) || len(in.JWKS) > maxClientJWKSLen {
			t.Fatalf("keys and auth disagree: %+v", in)
		}
		if in.RefreshLifetime != "" {
			if d, err := time.ParseDuration(in.RefreshLifetime); err != nil || d <= 0 || d > maxStoredRefresh {
				t.Fatalf("refresh %q", in.RefreshLifetime)
			}
		}
	})
}
