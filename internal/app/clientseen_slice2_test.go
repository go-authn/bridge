// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Slice 5 finding: a Cancel is answered to a redirect URI the client no longer
// registers. The client is looked up before either answer.
func TestCancelDoesNotRedirectToARemovedURI(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), consentPerson())
	c.RedirectURIs = []string{"https://other.example.org/cb"}
	w := answer(f, page, url.Values{"consent": {"no"}})
	if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
		t.Fatalf("a cancel went to a removed URI: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// Slice 5 finding: a client past its review date is pending; Continue does not
// store an expired approval and show the page again.
func TestContinueForAClientPastItsReviewDateIsRefused(t *testing.T) {
	f := newFixture(t, "")
	now := time.Now()
	f.s.now = func() time.Time { return now }
	c := portalClientBlock()
	c.reviewAt = now.Add(time.Minute)
	page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), consentPerson())
	// Inside the ten minutes a pending answer is held, so the page is still open.
	now = now.Add(2 * time.Minute)
	w := answer(f, page, url.Values{"consent": {"yes"}})
	if w.Code != http.StatusBadRequest || strings.Contains(w.Header().Get("Location"), "code=") {
		t.Fatalf("a client past its review date was approved: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// Slice 5 finding: an approval stored with an empty host must not match a
// redirect whose host cannot be read.
func TestAnEmptyHostApprovalDoesNotMatchAnUnreadableRedirect(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	who := consentPerson()
	l := portalLoginFor(c, "http://[::1")
	k, err := f.s.seenKey(who, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec := seenRecord{FP: clientFingerprint(c), Pairs: []seenPair{{Host: "", Scopes: []string{"email", "openid"}}}}
	if err := f.s.consents().seen.put(k, rec, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !f.s.consentRequired(l, who) {
		t.Fatal("an empty-host approval matched an unreadable redirect")
	}
}

// consentClient is the registry: a stored client that is disabled after the page
// was shown is refused at the answer, and an active one is found.
func TestTheConsentAnswerAsksTheRegistry(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Consent app", "client_secret_basic")
	if _, ok := consentClient(r.s, c.ID); !ok {
		t.Fatal("an active stored client is not found by the consent answer")
	}
	if err := r.reg.setStatus(c.ID, "alice", clientDisabled); err != nil {
		t.Fatal(err)
	}
	if _, ok := consentClient(r.s, c.ID); ok {
		t.Fatal("a disabled stored client is found by the consent answer")
	}
}
