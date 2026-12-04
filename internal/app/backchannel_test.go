// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// bcReceiver is a client's back-channel logout endpoint: it records what it was
// sent and answers with whatever status the test says (one per request, the
// last repeating).
type bcReceiver struct {
	*httptest.Server
	mu       sync.Mutex
	statuses []int
	got      []bcRequest
}

type bcRequest struct {
	method, path, query, ctype, cache string
	token                             string
}

func newBCReceiver(t *testing.T, statuses ...int) *bcReceiver {
	t.Helper()
	r := &bcReceiver{statuses: statuses}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.ParseForm()
		r.mu.Lock()
		r.got = append(r.got, bcRequest{req.Method, req.URL.Path, req.URL.RawQuery, req.Header.Get("Content-Type"),
			req.Header.Get("Cache-Control"), req.PostForm.Get("logout_token")})
		st := http.StatusOK
		if len(r.statuses) > 0 {
			i := min(len(r.got)-1, len(r.statuses)-1)
			st = r.statuses[i]
		}
		r.mu.Unlock()
		if st == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(st)
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *bcReceiver) requests() []bcRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]bcRequest(nil), r.got...)
}

// bcFix is the logout fixture with the "ood" client's back-channel logout URI
// pointing at a receiver, and no wait between attempts.
func newBCFix(t *testing.T, statuses ...int) (*logoutFix, *bcReceiver) {
	t.Helper()
	lf := newLogoutFix(t)
	rcv := newBCReceiver(t, statuses...)
	cl, _ := lf.s.cfg.client("ood")
	cl.BackchannelLogoutURI = rcv.URL + "/oidc?logout=backchannel"
	lf.s.bcClient = rcv.Client()
	lf.s.bcBackoff = []time.Duration{0, 0, 0}
	return lf, rcv
}

func (lf *logoutFix) hintLogout() {
	lf.t.Helper()
	res, _ := lf.logoutGet(noFollow(), url.Values{"id_token_hint": {lf.idt}})
	if res.StatusCode >= 400 {
		lf.t.Fatalf("logout: status %d", res.StatusCode)
	}
	lf.s.notifyWG.Wait()
}

func TestBackchannelLogoutTokenOnLogout(t *testing.T) {
	lf, rcv := newBCFix(t)
	lf.hintLogout()
	reqs := rcv.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d deliveries, want 1", len(reqs))
	}
	q := reqs[0]
	if q.method != "POST" || q.path != "/oidc" || q.query != "logout=backchannel" ||
		q.ctype != "application/x-www-form-urlencoded" || q.cache != "no-store" {
		t.Errorf("request: %+v", q)
	}
	claims, err := lf.s.cfg.signingKey.verify("logout+jwt", q.token)
	if err != nil {
		t.Fatalf("the logout token does not verify as one: %v", err)
	}
	idc := logoutClaims(t, lf.idt)
	if claims["iss"] != lf.s.cfg.Issuer || claims["aud"] != "ood" || claims["sub"] != idc["sub"] || claims["sid"] != lf.sid || lf.sid == "" {
		t.Errorf("claims: %v (ID token %v)", claims, idc)
	}
	if _, has := claims["nonce"]; has {
		t.Error("a logout token carries a nonce (Back-Channel Logout 1.0 section 2.4)")
	}
	ev, _ := claims["events"].(map[string]any)
	if _, ok := ev["http://schemas.openid.net/event/backchannel-logout"]; !ok || len(ev) != 1 {
		t.Errorf("events: %v", claims["events"])
	}
	if j, _ := claims["jti"].(string); len(j) < 16 {
		t.Errorf("jti %q", j)
	}
	if iat, exp := claims["iat"].(float64), claims["exp"].(float64); exp <= iat || exp-iat > 120 {
		t.Errorf("iat %v exp %v: more than two minutes, or none", iat, exp)
	}
	// It is not an ID token: it cannot end a session as a hint, nor sign anybody in.
	if _, err := lf.s.checkHint(q.token); err == nil {
		t.Error("a logout token was accepted as an id_token_hint")
	}
	if _, err := lf.s.cfg.signingKey.verify("JWT", q.token); err == nil {
		t.Error("a logout token verifies as an ID token")
	}
	if lf.refreshWorksAs("ood", lf.tok) {
		t.Error("the session was not ended here")
	}
}

func TestBackchannelClientWithoutURIIsNotCalled(t *testing.T) {
	lf, rcv := newBCFix(t)
	cl, _ := lf.s.cfg.client("ood")
	cl.BackchannelLogoutURI = ""
	lf.hintLogout()
	if n := len(rcv.requests()); n != 0 {
		t.Errorf("%d deliveries to a client that registered none", n)
	}
}

func TestBackchannelRetries(t *testing.T) {
	for name, tc := range map[string]struct {
		statuses []int
		want     int
	}{
		"ok":                {[]int{200}, 1},
		"no content":        {[]int{204}, 1},
		"5xx then ok":       {[]int{503, 502, 200}, 3},
		"429 then ok":       {[]int{429, 204}, 2},
		"always 5xx":        {[]int{500}, 3},
		"400 is final":      {[]int{400, 200}, 1},
		"404 is final":      {[]int{404, 200}, 1},
		"redirect not kept": {[]int{302, 200}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			lf, rcv := newBCFix(t, tc.statuses...)
			lf.hintLogout()
			reqs := rcv.requests()
			if len(reqs) != tc.want {
				t.Fatalf("%d attempts, want %d", len(reqs), tc.want)
			}
			// A new token each time: a receiver that kept the jti of a failed one
			// would refuse the next.
			seen := map[string]bool{}
			for _, q := range reqs {
				c, err := lf.s.cfg.signingKey.verify("logout+jwt", q.token)
				if err != nil {
					t.Fatal(err)
				}
				j, _ := c["jti"].(string)
				if seen[j] {
					t.Errorf("jti %q sent twice", j)
				}
				seen[j] = true
			}
		})
	}
}

func TestBackchannelDoesNotFollowRedirects(t *testing.T) {
	other := newBCReceiver(t)
	lf := newLogoutFix(t)
	moved := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/stolen", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(moved.Close)
	cl, _ := lf.s.cfg.client("ood")
	cl.BackchannelLogoutURI = moved.URL + "/oidc"
	// A client that would follow (the test servers share a certificate): the
	// delivery's own policy is what is under test.
	lf.s.bcClient = moved.Client()
	lf.s.bcBackoff = []time.Duration{0}
	retry, err := lf.s.postLogout(cl, "sub", "sid")
	if err == nil || retry {
		t.Errorf("a redirect answer: retry %v, err %v; want a final refusal", retry, err)
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("%d requests followed a redirect", n)
	}
}

func TestBackchannelSlotsAreBounded(t *testing.T) {
	lf, rcv := newBCFix(t)
	for i := 0; i < cap(lf.s.bcSlots); i++ {
		lf.s.bcSlots <- struct{}{}
	}
	lf.hintLogout()
	if n := len(rcv.requests()); n != 0 {
		t.Errorf("%d deliveries with every slot taken", n)
	}
	if lf.refreshWorksAs("ood", lf.tok) {
		t.Error("a dropped delivery left the session alive here")
	}
}

func TestBackchannelOnRevokePerson(t *testing.T) {
	lf, rcv := newBCFix(t)
	if _, err := lf.s.revokePerson("alice@" + idpScope); err != nil {
		t.Fatal(err)
	}
	lf.s.notifyWG.Wait()
	if n := len(rcv.requests()); n != 1 {
		t.Fatalf("%d deliveries after an administrator's revocation, want 1", n)
	}
	if _, ok := lf.s.sessions.get(lf.sid); ok {
		t.Error("the session was kept")
	}
}

func TestBackchannelOnRevokePersonSparesOthers(t *testing.T) {
	lf, rcv := newBCFix(t)
	if _, err := lf.s.revokePerson("bob@" + idpScope); err != nil {
		t.Fatal(err)
	}
	lf.s.notifyWG.Wait()
	if n := len(rcv.requests()); n != 0 {
		t.Errorf("%d deliveries for somebody else's revocation", n)
	}
	if _, ok := lf.s.sessions.get(lf.sid); !ok {
		t.Error("another person's revocation ended this session")
	}
}

func TestBackchannelOnRevokeIdP(t *testing.T) {
	lf, rcv := newBCFix(t)
	rec, _ := lf.s.sessions.get(lf.sid)
	if _, err := lf.s.revokeIdP("https://nobody.example/idp"); err != nil {
		t.Fatal(err)
	}
	lf.s.notifyWG.Wait()
	if n := len(rcv.requests()); n != 0 {
		t.Errorf("%d deliveries for another IdP", n)
	}
	if _, err := lf.s.revokeIdP(rec.IdP); err != nil {
		t.Fatal(err)
	}
	lf.s.notifyWG.Wait()
	if n := len(rcv.requests()); n != 1 {
		t.Errorf("%d deliveries for the IdP's revocation, want 1", n)
	}
}

func TestBackchannelOnClientSessionRemoved(t *testing.T) {
	lf, rcv := newBCFix(t)
	other := newBCReceiver(t)
	cl, _ := lf.s.cfg.client("other")
	cl.BackchannelLogoutURI = other.URL + "/bc"
	lf.s.noteSession(cl, &person{username: "alice", sid: lf.sid}, "other-sub")
	lf.s.endClientSession(lf.sid, "ood")
	lf.s.notifyWG.Wait()
	if n := len(rcv.requests()); n != 1 {
		t.Errorf("ood: %d deliveries, want 1", n)
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("the session's other client was told: %d", n)
	}
	rec, ok := lf.s.sessions.get(lf.sid)
	if _, in := rec.Subs["ood"]; !ok || in || rec.Subs["other"] != "other-sub" {
		t.Errorf("session after: %+v (%v)", rec, ok)
	}
	// Taking the last client off ends the record; an unknown one or sid is nothing.
	lf.s.endClientSession(lf.sid, "other")
	lf.s.endClientSession(lf.sid, "other")
	lf.s.endClientSession("no-such-sid", "ood")
	lf.s.endClientSession("", "ood")
	lf.s.notifyWG.Wait()
	if _, ok := lf.s.sessions.get(lf.sid); ok {
		t.Error("an empty session was kept")
	}
	if n := len(other.requests()); n != 1 {
		t.Errorf("other: %d deliveries, want 1", n)
	}
}

func TestBackchannelOnPasskeyRemoved(t *testing.T) {
	lf, rcv := newBCFix(t)
	rec := &passkeyRecord{ID: []byte("credential-id-0123456789"), Login: "alice"}
	// The session began with this key; another began with another.
	cl, _ := lf.s.cfg.client("ood")
	lf.s.noteSession(cl, &person{username: "alice", sid: "sid-key", credential: rec.key()}, "s1")
	lf.s.noteSession(cl, &person{username: "alice", sid: "sid-other", credential: "another"}, "s2")
	lf.s.removalDone(rec)
	lf.s.notifyWG.Wait()
	reqs := rcv.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d deliveries, want 1", len(reqs))
	}
	c, err := lf.s.cfg.signingKey.verify("logout+jwt", reqs[0].token)
	if err != nil || c["sid"] != "sid-key" || c["sub"] != "s1" {
		t.Errorf("%v, %v", c, err)
	}
	if _, ok := lf.s.sessions.get("sid-other"); !ok {
		t.Error("a session of another key was ended")
	}
}

func TestBackchannelUnknownClientLeavesTheSessionAlone(t *testing.T) {
	lf, rcv := newBCFix(t)
	lf.s.endClientSession(lf.sid, "ghost")
	lf.s.notifyWG.Wait()
	if n := len(rcv.requests()); n != 0 {
		t.Errorf("%d deliveries for a client not in the session", n)
	}
	if rec, ok := lf.s.sessions.get(lf.sid); !ok || len(rec.Subs) != 1 {
		t.Errorf("session after: %+v (%v)", rec, ok)
	}
}

func TestBackchannelBackoffDefault(t *testing.T) {
	s := &server{}
	if got := s.backoff(); len(got) != 3 || got[0] != 0 || got[1] <= 0 || got[2] <= got[1] {
		t.Errorf("default backoff %v: three attempts, the first at once, then waiting longer", got)
	}
	s.bcBackoff = []time.Duration{0}
	if got := s.backoff(); len(got) != 1 {
		t.Errorf("an override is ignored: %v", got)
	}
}

func TestBackchannelAttemptFailures(t *testing.T) {
	lf := newLogoutFix(t)
	// Nobody to name: no token, and asking again changes nothing.
	if retry, err := lf.s.postLogout(&clientBlock{ID: "ood", BackchannelLogoutURI: "https://a.example/"}, "", ""); err == nil || retry {
		t.Errorf("no sub and no sid: retry %v, err %v", retry, err)
	}
	// A URI that is no request: nothing to retry either.
	if retry, err := lf.s.postLogout(&clientBlock{ID: "ood", BackchannelLogoutURI: "https://a.example/\x7f"}, "s", "x"); err == nil || retry {
		t.Errorf("a malformed URI: retry %v, err %v", retry, err)
	}
	// A client that is down: retry, and the error does not repeat the URI.
	rcv := newBCReceiver(t)
	uri := rcv.URL + "/secret-path?k=v"
	rcv.Close()
	lf.s.bcClient = rcv.Client()
	retry, err := lf.s.postLogout(&clientBlock{ID: "ood", BackchannelLogoutURI: uri}, "s", "x")
	if err == nil || !retry {
		t.Fatalf("unreachable: retry %v, err %v", retry, err)
	}
	if strings.Contains(err.Error(), "secret-path") {
		t.Errorf("the error carries the URI: %v", err)
	}
}

func TestBackchannelURIConfig(t *testing.T) {
	ok := []string{"", "https://ood.example.org/oidc", "https://ood.example.org/oidc?logout=backchannel"}
	bad := []string{"http://ood.example.org/oidc", "http://127.0.0.1/oidc", "/oidc", "ftp://x.example/", "https:///x",
		"https://ood.example.org/oidc#f", "https://u:p@ood.example.org/oidc", "https://a b/", strings.Repeat("https://a.example/", 200)}
	for _, u := range ok {
		if err := (&clientBlock{ID: "x", BackchannelLogoutURI: u}).checkBackchannel(); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range bad {
		if err := (&clientBlock{ID: "x", BackchannelLogoutURI: u}).checkBackchannel(); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if err := (&clientBlock{ID: "x", BackchannelLogoutSessionRequired: true}).checkBackchannel(); err == nil {
		t.Error("session_required without a URI was accepted")
	}
	if err := (&clientBlock{ID: "x", BackchannelLogoutURI: "https://a.example/", BackchannelLogoutSessionRequired: true}).checkBackchannel(); err != nil {
		t.Error(err)
	}
}

func TestBackchannelConfigRefusesHTTP(t *testing.T) {
	c := newConf(t)
	block := func(uri string) string {
		return `
client "ood" {
  secret_file   = "` + c.secret + `"
  redirect_uris = ["https://ood.example.org/oidc"]
  backchannel_logout_uri = "` + uri + `"
  backchannel_logout_session_required = true
}
`
	}
	cfg, err := c.load(t, c.hcl(nil)+block("https://ood.example.org/oidc?logout=backchannel"))
	if err != nil {
		t.Fatalf("a good URI refused: %v", err)
	}
	if ood, _ := cfg.client("ood"); ood.BackchannelLogoutURI != "https://ood.example.org/oidc?logout=backchannel" || !ood.BackchannelLogoutSessionRequired {
		t.Errorf("not read: %+v", ood)
	}
	_, err = c.load(t, c.hcl(nil)+block("http://ood.example.org/oidc"))
	if err == nil || !strings.Contains(err.Error(), `client "ood"`) {
		t.Errorf("a cleartext URI was accepted, or the client unnamed: %v", err)
	}
}

func TestBackchannelDiscovery(t *testing.T) {
	lf := newLogoutFix(t)
	res, err := http.Get(lf.s.cfg.Issuer + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var d map[string]any
	if err := json.NewDecoder(res.Body).Decode(&d); err != nil {
		t.Fatal(err)
	}
	if d["backchannel_logout_supported"] != true || d["backchannel_logout_session_supported"] != true {
		t.Errorf("discovery: %v %v", d["backchannel_logout_supported"], d["backchannel_logout_session_supported"])
	}
}

func TestLogoutTokenNeedsASubOrASid(t *testing.T) {
	lf := newLogoutFix(t)
	if _, err := lf.s.logoutToken("ood", "", ""); err == nil {
		t.Error("a logout token naming nobody was made")
	}
	for _, tc := range [][2]string{{"sub", ""}, {"", "sid"}, {"sub", "sid"}} {
		raw, err := lf.s.logoutToken("ood", tc[0], tc[1])
		if err != nil {
			t.Fatal(err)
		}
		c, err := lf.s.cfg.signingKey.verify("logout+jwt", raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := [2]string{str(c["sub"]), str(c["sid"])}; got != tc {
			t.Errorf("claims sub/sid %v, want %v", got, tc)
		}
	}
}

func str(v any) string { s, _ := v.(string); return s }
