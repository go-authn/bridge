// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// regFixture is a provider with a state database and a client registry that
// this test owns the lease of. The clock is the test's.
type regFixture struct {
	*fixture
	reg   *clientRegistry
	lease *lease
	off   atomic.Int64 // seconds added to the real clock
}

func (r *regFixture) clock() time.Time {
	return time.Now().Add(time.Duration(r.off.Load()) * time.Second)
}

func newRegFixture(t *testing.T) *regFixture {
	t.Helper()
	f, _ := stateFixture(t)
	cfg := regConfig(true, "alice", "bob")
	blk := &clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}}
	lenient(blk)
	if err := blk.check(cfg); err != nil {
		t.Fatal(err)
	}
	f.s.cfg.ClientRegistration = blk
	rf := &regFixture{fixture: f}
	f.s.now = rf.clock
	reg, err := openRegistry(f.s.cfg, f.s.state, rf.clock, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	l, err := acquireLease(f.s.state, rf.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.begin(l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.release)
	f.s.clients, rf.reg, rf.lease = reg, reg, l
	return rf
}

func (r *regFixture) newClient(t *testing.T, name, auth string) (*storedClient, string) {
	t.Helper()
	c, secret, err := r.reg.create(newClientIn{
		Name: name, Auth: auth, RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal, accountsFederated},
		CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, secret
}

func pkce() (verifier, challenge string) {
	verifier = strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

// exchange puts a code for client c in the provider and posts it to /token
// with the given credential placement ("basic" or "post").
func (r *regFixture) exchange(t *testing.T, c *clientBlock, secret, place string) (int, map[string]any) {
	t.Helper()
	v, ch := pkce()
	code := token()
	r.s.codes.put(code, &grant{
		client: c, redirectURI: "https://app.example.org/cb", challenge: ch,
		scopes: []string{"openid"}, who: &person{subject: "s", idp: "https://idp.example", username: "u"},
	}, r.clock().Add(time.Minute))
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {v}, "redirect_uri": {"https://app.example.org/cb"}}
	return r.post(t, form, c.ID, secret, place)
}

func (r *regFixture) post(t *testing.T, form url.Values, id, secret, place string) (int, map[string]any) {
	t.Helper()
	if place == "post" {
		form.Set("client_id", id)
		form.Set("client_secret", secret)
	}
	req, _ := http.NewRequest("POST", r.s.cfg.Issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if place == "basic" {
		req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	json.NewDecoder(res.Body).Decode(&body)
	return res.StatusCode, body
}

// The secret is kept as a keyed hash of 43 base64url characters, never as
// itself; a well-formed secret matches, another does not.
func TestAStoredSecretIsAKeyedHash(t *testing.T) {
	r := newRegFixture(t)
	c, secret := r.newClient(t, "Hash app", "client_secret_basic")
	if c.SecretAlg != secretAlgV1 || len(c.SecretHash) != 43 || c.SecretHash == secret {
		t.Fatalf("alg %q, hash %q", c.SecretAlg, c.SecretHash)
	}
	b, err := r.reg.lookup(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := r.clock()
	if !b.matchesSecret(r.reg.sk, secret, now) {
		t.Error("the right secret was refused")
	}
	other, _ := newClientSecret()
	if b.matchesSecret(r.reg.sk, other, now) {
		t.Error("another secret matched")
	}
	if b.matchesSecret(r.reg.sk, secret[:42], now) || b.matchesSecret(r.reg.sk, secret+"A", now) {
		t.Error("a secret of the wrong length matched")
	}
	if wellFormedSecret(strings.Repeat("a", 42)) || wellFormedSecret(strings.Repeat("a", 44)) || wellFormedSecret(strings.Repeat("+", 43)) {
		t.Error("a malformed secret is well formed")
	}
	// The previous hash is accepted until its window closes, and not after.
	b2 := *b
	b2.secretHashPrev, b2.secretHash = b.secretHash, hashClientSecret(r.reg.sk, c.ID, other)
	b2.secretPrevUntil = now.Add(time.Minute)
	if !b2.matchesSecret(r.reg.sk, secret, now) {
		t.Error("the previous secret is refused inside its window")
	}
	if b2.matchesSecret(r.reg.sk, secret, now.Add(2*time.Minute)) {
		t.Error("the previous secret is accepted after its window")
	}
}

// A stored client reaches the token endpoint, its token carries its ID, and
// the allow-list of grants and the authentication method are enforced.
func TestAStoredClientAtTheTokenEndpoint(t *testing.T) {
	r := newRegFixture(t)
	c, secret := r.newClient(t, "Token app", "client_secret_basic")
	b, _ := r.reg.lookup(c.ID)

	code, body := r.exchange(t, b, secret, "basic")
	at, _ := body["access_token"].(string)
	if code != http.StatusOK || at == "" {
		t.Fatalf("basic: %d %v", code, body)
	}
	parts := strings.Split(at, ".")
	if len(parts) != 3 {
		t.Fatalf("access token %q is not a JWT", at)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		JTI string `json:"jti"`
	}
	json.Unmarshal(raw, &claims)
	it, ok := r.s.issued.get(claims.JTI)
	if !ok || it.client != c.ID {
		t.Errorf("the issued token carries client %q (found %v), want %q", it.client, ok, c.ID)
	}
	if code, _ := r.exchange(t, b, secret, "post"); code != http.StatusUnauthorized {
		t.Errorf("a secret posted in the form for a client_secret_basic client: %d, want 401", code)
	}
	if code, _ := r.exchange(t, b, secret+"x", "basic"); code != http.StatusUnauthorized {
		t.Errorf("a wrong secret: %d, want 401", code)
	}
	// Not on the allow-list: client_credentials, device_code.
	for _, gt := range []string{"client_credentials", "urn:ietf:params:oauth:grant-type:device_code"} {
		code, body := r.post(t, url.Values{"grant_type": {gt}}, c.ID, secret, "basic")
		if code != http.StatusBadRequest || body["error"] != "unauthorized_client" {
			t.Errorf("%s: %d %v, want 400 unauthorized_client", gt, code, body)
		}
	}
}

// A client_secret_post client is refused when it sends Basic.
func TestAStoredClientMustUseItsAuthMethod(t *testing.T) {
	r := newRegFixture(t)
	c, secret := r.newClient(t, "Post app", "client_secret_post")
	b, _ := r.reg.lookup(c.ID)
	if code, body := r.exchange(t, b, secret, "post"); code != http.StatusOK {
		t.Fatalf("post: %d %v", code, body)
	}
	if code, _ := r.exchange(t, b, secret, "basic"); code != http.StatusUnauthorized {
		t.Errorf("basic for a client_secret_post client: %d, want 401", code)
	}
}

// A client disabled or deleted after a code was issued gets no tokens for it.
func TestAGoneClientGetsNoTokens(t *testing.T) {
	for _, how := range []string{"disable", "delete", "requarantine"} {
		t.Run(how, func(t *testing.T) {
			r := newRegFixture(t)
			c, secret := r.newClient(t, "Gone "+how, "client_secret_basic")
			b, _ := r.reg.lookup(c.ID)
			v, ch := pkce()
			code := token()
			r.s.codes.put(code, &grant{
				client: b, redirectURI: "https://app.example.org/cb", challenge: ch,
				scopes: []string{"openid"}, who: &person{subject: "s", idp: "i", username: "u"},
			}, r.clock().Add(time.Minute))
			var err error
			switch how {
			case "disable":
				err = r.reg.setStatus(c.ID, "cli:test", clientDisabled)
			case "delete":
				err = r.reg.remove(c.ID, "cli:test")
			default:
				err = r.reg.requarantine(c.ID, "cli:test")
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := r.s.stillThere(b); !errors.Is(err, errClientGone) {
				t.Errorf("stillThere: %v, want errClientGone", err)
			}
			form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {v}, "redirect_uri": {"https://app.example.org/cb"}}
			if st, body := r.post(t, form, c.ID, secret, "basic"); st != http.StatusUnauthorized {
				t.Errorf("exchange after %s: %d %v, want 401", how, st, body)
			}
		})
	}
}

// A login for a stored client whose client is gone never opens as the account
// page's login (a nil client): it is an error that is errClientGone.
func TestALoginForAGoneClientIsNotTheAccountPage(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Login app", "client_secret_basic")
	b, _ := r.reg.lookup(c.ID)
	l := &login{kind: "authorize", client: b, redirectURI: "https://app.example.org/cb"}
	sealed, err := r.s.sealLogin("h", l, r.clock().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, got, _, err := r.s.openLogin(sealed); err != nil || got == nil || got.client == nil || got.client.ID != c.ID {
		t.Fatalf("a live client: %v %+v", err, got)
	}
	if err := r.reg.remove(c.ID, "cli:test"); err != nil {
		t.Fatal(err)
	}
	_, got, _, err := r.s.openLogin(sealed)
	if err == nil || got != nil {
		t.Fatalf("a deleted client opened a login: %v %+v", err, got)
	}
	if !errors.Is(err, errClientGone) || !errors.Is(err, errLoginExpired) {
		t.Errorf("error %v is not errClientGone and errLoginExpired", err)
	}
}

// A client past its review date is pending: refused until an administrator
// confirms it.
func TestAClientPastItsReviewDateIsPending(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Review app", "client_secret_basic")
	if _, err := r.reg.lookup(c.ID); err != nil {
		t.Fatal(err)
	}
	r.off.Store(int64((defaultReviewAfter + time.Hour) / time.Second))
	if _, err := r.reg.lookup(c.ID); !errors.Is(err, errClientPending) {
		t.Errorf("past reviewAt: %v, want errClientPending", err)
	}
}

// Two creates of one name -- however spelled -- leave exactly one client.
func TestConcurrentCreatesOfOneNameLeaveOne(t *testing.T) {
	r := newRegFixture(t)
	names := []string{"Lab", "lab", "ＬＡＢ", " LAB ", "Ｌab", "laB"}
	var wg sync.WaitGroup
	var ok atomic.Int32
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := r.reg.create(newClientIn{
				Name: names[i%len(names)], Auth: "client_secret_basic", RedirectURIs: []string{"https://app.example.org/cb"},
				Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob",
			})
			if err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := ok.Load(); n != 1 {
		t.Fatalf("%d creates of one name succeeded, want 1", n)
	}
	if n := len(r.reg.list()); n != 1 {
		t.Errorf("%d clients, want 1", n)
	}
	// A deleted client frees its name.
	only := r.reg.list()[0].row.ID
	if err := r.reg.remove(only, "cli:test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.reg.create(newClientIn{
		Name: "lab", Auth: "none", RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob",
	}); err != nil {
		t.Errorf("the name of a deleted client is not free: %v", err)
	}
}

// The lease: one holder, a takeover once it has lapsed, a release that frees it.
func TestTheStartUpLease(t *testing.T) {
	r := newRegFixture(t)
	if _, err := acquireLease(r.s.state, r.clock); !errors.Is(err, errLeaseHeld) {
		t.Fatalf("a second holder: %v, want errLeaseHeld", err)
	}
	r.lease.release()
	l2, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	// Lapsed: nobody renewed it for longer than its TTL.
	r.off.Store(int64(2 * leaseTTL / time.Second))
	l3, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatalf("takeover of a lapsed lease: %v", err)
	}
	if err := l2.renew(); err == nil || l2.held() {
		t.Errorf("the displaced holder still holds it (%v)", err)
	}
	l3.release()
}

// A registry that lost its file is a rollback: nothing is written until an
// administrator accepts it, and then every client is pending.
func TestAcceptRollbackMakesClientsPending(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Rolled app", "client_secret_basic")
	if err := os.Remove(r.s.cfg.registryFilePath()); err != nil {
		t.Fatal(err)
	}
	reg, err := openRegistry(r.s.cfg, r.s.state, r.clock, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	r.lease.release()
	l, err := acquireLease(r.s.state, r.clock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.release()
	if err := reg.begin(l); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.lookup(c.ID); err == nil {
		t.Fatal("a client of a rolled-back registry is usable")
	}
	if err := reg.setStatus(c.ID, "cli:test", clientDisabled); !errors.Is(err, errRegistryRolled) {
		t.Errorf("a mutation while rolled back: %v, want errRegistryRolled", err)
	}
	if err := reg.acceptRollback("cli:test"); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.lookup(c.ID); !errors.Is(err, errClientPending) {
		t.Errorf("after accepting: %v, want errClientPending", err)
	}
}

// The offline command lists, disables, re-quarantines and deletes, and says who.
func TestTheClientsCommand(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Cmd app", "client_secret_basic")
	run := func(args ...string) (string, string, error) {
		var out, errb bytes.Buffer
		cmd := newClientsCmd(func() []string { return []string{r.cfgFile} })
		cmd.SetOut(&out)
		cmd.SetErr(&errb)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return out.String(), errb.String(), err
	}
	old := clientsConfig
	t.Cleanup(func() { clientsConfig = old })
	clientsConfig = func([]string, bool) (*config, error) {
		cp := *r.s.cfg
		st := *r.s.cfg.State
		if err := st.check(); err != nil {
			return nil, err
		}
		cp.State = &st
		return &cp, nil
	}

	// While the provider holds the lease, a change is refused.
	if _, _, err := run("disable", c.ID); !errors.Is(err, errLeaseHeld) {
		t.Fatalf("disable under a held lease: %v, want errLeaseHeld", err)
	}
	r.lease.release()
	// The fixture's client was made before any audit: the chain starts by hand.
	if _, _, err := run("disable", c.ID); err == nil || !strings.Contains(err.Error(), "audit-start") {
		t.Fatalf("disable over a registry that has no chain: %v", err)
	}
	if _, msg, err := run("audit-start"); err != nil || !strings.Contains(msg, "audit-start: by cli:") {
		t.Fatalf("audit-start: %q %v", msg, err)
	}
	if _, _, err := run("audit-start"); err == nil {
		t.Fatal("audit-start twice")
	}
	if out, _, err := run("list"); err != nil || !strings.Contains(out, c.ID) || !strings.Contains(out, "active") {
		t.Fatalf("list: %q %v", out, err)
	}
	for _, step := range []struct{ verb, want string }{
		{"disable", clientDisabled}, {"requarantine", clientPending},
	} {
		_, msg, err := run(step.verb, c.ID)
		if err != nil || !strings.Contains(msg, "by cli:") {
			t.Fatalf("%s: %q %v", step.verb, msg, err)
		}
		out, _, _ := run("list")
		if !strings.Contains(out, step.want) {
			t.Errorf("after %s the list says %q", step.verb, out)
		}
	}
	if _, _, err := run("delete", c.ID); err != nil {
		t.Fatal(err)
	}
	if out, _, _ := run("list"); strings.Contains(out, c.ID) {
		t.Errorf("a deleted client is listed: %q", out)
	}
	if _, _, err := run("disable", "bc-nonexistent"); err == nil {
		t.Error("disabling an unknown client succeeded")
	}
}
