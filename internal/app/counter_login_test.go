// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/go-authn/webauthn"
	"github.com/go-authn/webauthn/webauthntest"
)

// The CHANGELOG says a stale assertion never lowers the stored signature
// counter. The two login paths (the OIDC login and the account step-up) read
// the row, verify, then store: when another assertion of the key moved the
// counter in between, they must refuse and leave the row as it is.

const counterAhead = 1048576

func movedCounter(t *testing.T, f *fixture, key string) func(string) error {
	return func(p string) error {
		if p != "verified" {
			return nil
		}
		cur, ok, err := f.s.passkeys.passkey(key)
		if err != nil || !ok {
			t.Errorf("reading: %v %v", ok, err)
			return nil
		}
		cur.SignCount = counterAhead
		if err := f.s.passkeys.savePasskey(cur); err != nil {
			t.Errorf("moving the counter: %v", err)
		}
		return nil
	}
}

// capturedLog redirects the server's log to a buffer and returns a reader of it.
func capturedLog(f *fixture) func() string {
	var buf bytes.Buffer
	f.s.logMu.Lock()
	f.s.log = &buf
	f.s.logMu.Unlock()
	return func() string {
		f.s.logMu.Lock()
		defer f.s.logMu.Unlock()
		return buf.String()
	}
}

// removedKey removes the row of the key at the same point.
func removedKey(t *testing.T, f *fixture, key string) func(string) error {
	return func(p string) error {
		if p == "verified" {
			if _, err := f.s.passkeys.del(kindPasskey, key); err != nil {
				t.Errorf("removing: %v", err)
			}
		}
		return nil
	}
}

func TestALoginRefusesAKeyRemovedWhileItWasVerified(t *testing.T) {
	f := localFixture(t, "")
	alice := f.enrolled("alice", webauthn.AlgES256)
	r := newRP(t, f, "web", "a-secret-long-enough-to-pass", f.redirect)
	b := newBrowser(t)
	csrf := f.openLocal(b, r.authURL())
	f.s.gateFault = removedKey(t, f, passkeyKey(alice.ID))
	logged := capturedLog(f)
	res := f.passkeyLogin(b, alice, "alice", csrf, webauthntest.Options{})
	f.s.gateFault = nil
	readBody(res)
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a login on a key removed meanwhile: status %d, want 401", res.StatusCode)
	}
	if !strings.Contains(logged(), "the key was removed while it was being verified") {
		t.Errorf("the login was not refused for the removed key; log: %q", logged())
	}
}

func TestAStepUpRefusesAKeyRemovedWhileItWasVerified(t *testing.T) {
	f := localFixture(t, "")
	alice := f.enrolled("alice", webauthn.AlgES256)
	h, ch := f.stepUpBegin()
	f.s.gateFault = removedKey(t, f, passkeyKey(alice.ID))
	logged := capturedLog(f)
	res := f.accountReq("POST", "/account/stepup/finish", "", f.assertionBody(alice, "alice", h, ch, webauthntest.Options{}))
	f.s.gateFault = nil
	readBody(res)
	if res.StatusCode != http.StatusUnauthorized || accountCookieOf(res) != "" {
		t.Errorf("a step-up on a key removed meanwhile: status %d, want 401 and no session", res.StatusCode)
	}
	// The later "account removed" check refuses a removed credential too, so the
	// status cannot tell which refusal held: the reason does.
	if !strings.Contains(logged(), "the key was removed while it was being verified") {
		t.Errorf("the step-up was not refused for the removed key; log: %q", logged())
	}
}

func TestALoginDoesNotLowerTheSignatureCounter(t *testing.T) {
	f := localFixture(t, "")
	alice := f.enrolled("alice", webauthn.AlgES256)
	r := newRP(t, f, "web", "a-secret-long-enough-to-pass", f.redirect)
	b := newBrowser(t)
	csrf := f.openLocal(b, r.authURL())
	key := passkeyKey(alice.ID)
	f.s.gateFault = movedCounter(t, f, key)
	res := f.passkeyLogin(b, alice, "alice", csrf, webauthntest.Options{})
	f.s.gateFault = nil
	readBody(res)
	got, ok, err := f.s.passkeys.passkey(key)
	if err != nil || !ok {
		t.Fatalf("reading after login: %v %v", ok, err)
	}
	if got.SignCount != counterAhead {
		t.Errorf("the counter is %d after a stale login, want it left at %d", got.SignCount, counterAhead)
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("a stale login: status %d, want 401", res.StatusCode)
	}
}

func TestAStepUpDoesNotLowerTheSignatureCounter(t *testing.T) {
	f := localFixture(t, "")
	alice := f.enrolled("alice", webauthn.AlgES256)
	key := passkeyKey(alice.ID)
	h, ch := f.stepUpBegin()
	f.s.gateFault = movedCounter(t, f, key)
	res := f.accountReq("POST", "/account/stepup/finish", "", f.assertionBody(alice, "alice", h, ch, webauthntest.Options{}))
	f.s.gateFault = nil
	readBody(res)
	got, ok, err := f.s.passkeys.passkey(key)
	if err != nil || !ok {
		t.Fatalf("reading after step-up: %v %v", ok, err)
	}
	if got.SignCount != counterAhead {
		t.Errorf("the counter is %d after a stale step-up, want it left at %d", got.SignCount, counterAhead)
	}
	if res.StatusCode != http.StatusUnauthorized || accountCookieOf(res) != "" {
		t.Errorf("a stale step-up: status %d, want 401 and no session", res.StatusCode)
	}
}
