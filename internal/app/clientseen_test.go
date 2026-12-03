// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Stored clients are not wired to the server yet (slice 1 keeps rows only), so
// these tests build the portal client by hand and drive finishLogin and the
// /consent route directly: the code under test is what the hook and the form do.

const portalID = "bc-abcdefghijklmnopqrstuvwxyz"

func portalClientBlock() *clientBlock {
	return &clientBlock{
		ID: portalID, Name: "Lab notebook",
		Scopes:       []string{"openid", "email"},
		RedirectURIs: []string{"https://notebook.example.org/cb", "https://other.example.org/cb"},
	}
}

func portalLoginFor(c *clientBlock, redirect string) *login {
	return &login{
		kind: "authorize", client: c, redirectURI: redirect, state: "st1",
		nonce: "n", challenge: "ch", scopes: []string{"openid", "email"}, maxAge: -1,
	}
}

func consentPerson() *person {
	return &person{idp: idpEntity, subject: "alice@" + idpScope, username: "alice"}
}

func finish(f *fixture, l *login, who *person) *httptest.ResponseRecorder {
	// Stored clients are not looked up by the server yet: the answer finds the
	// client the test handed to the login, by ID, as the registry will.
	old, c := consentClient, l.client
	consentClient = func(_ *server, id string) (*clientBlock, bool) { return c, c != nil && id == c.ID }
	f.t.Cleanup(func() { consentClient = old })
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", f.s.cfg.Issuer+"/saml/acs", nil)
	f.s.finishLogin(w, r, l, who)
	return w
}

var consentCSRF = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// answer posts the consent form the way the page does, from the cookie and the
// token of the page it was given.
func answer(f *fixture, page *httptest.ResponseRecorder, v url.Values, hdr ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	form := url.Values{}
	if m := consentCSRF.FindStringSubmatch(page.Body.String()); m != nil {
		form.Set("csrf", m[1])
	}
	for k, vs := range v {
		form[k] = vs
	}
	r := httptest.NewRequest("POST", f.s.cfg.Issuer+"/consent", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range page.Result().Cookies() {
		r.AddCookie(c)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	f.s.handler().ServeHTTP(w, r)
	return w
}

func locationOf(t *testing.T, w *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	if w.Code != http.StatusFound {
		t.Fatalf("status %d, want a redirect: %s", w.Code, w.Body.String())
	}
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestConfiguredClientsAreNotAsked(t *testing.T) {
	f := newFixture(t, "")
	c, ok := f.s.cfg.client("web")
	if !ok {
		t.Fatal("no client web")
	}
	l := portalLoginFor(c, f.redirect)
	l.client = c
	w := finish(f, l, consentPerson())
	if u := locationOf(t, w); u.Query().Get("code") == "" {
		t.Fatalf("no code: %v", u)
	}
	if portalClient(c) {
		t.Fatal("a configured client was taken for a portal client")
	}
}

func TestPortalClientIsAskedOnceThenNot(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	who := consentPerson()
	page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), who)
	if page.Code != http.StatusOK {
		t.Fatalf("first use: status %d, want the page", page.Code)
	}
	body := page.Body.String()
	for _, want := range []string{"Lab notebook", "notebook.example.org", portalID, "openid", "email"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not show %q", want)
		}
	}
	if strings.Contains(page.Header().Get("Location"), "code=") {
		t.Fatal("a code was issued before the answer")
	}
	if fa := page.Header().Get("Content-Security-Policy"); !strings.Contains(fa, "notebook.example.org") {
		t.Errorf("form-action does not allow the redirect's origin: %q", fa)
	}
	ok := answer(f, page, url.Values{"consent": {"yes"}})
	u := locationOf(t, ok)
	if u.Host != "notebook.example.org" || u.Query().Get("code") == "" || u.Query().Get("state") != "st1" {
		t.Fatalf("accepting ended at %v", u)
	}
	// The second time nothing is asked.
	again := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), who)
	if u := locationOf(t, again); u.Query().Get("code") == "" {
		t.Fatalf("second use: %v", u)
	}
	// Somebody else is still asked.
	bob := &person{idp: idpEntity, subject: "bob@" + idpScope, username: "bob"}
	if p := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), bob); p.Code != http.StatusOK {
		t.Fatalf("another person was not asked: %d", p.Code)
	}
}

func TestPromptNoneNeverShowsThePage(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	who := consentPerson()
	l := portalLoginFor(c, "https://notebook.example.org/cb")
	l.options.IsPassive = true
	w := finish(f, l, who)
	u := locationOf(t, w)
	if u.Query().Get("error") != "consent_required" || u.Query().Get("code") != "" || u.Host != "notebook.example.org" {
		t.Fatalf("prompt=none unseen: %v", u)
	}
	if strings.Contains(w.Body.String(), "csrf") {
		t.Fatal("prompt=none showed the form")
	}
	// Approved once, prompt=none succeeds silently.
	page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), who)
	answer(f, page, url.Values{"consent": {"yes"}})
	l2 := portalLoginFor(c, "https://notebook.example.org/cb")
	l2.options.IsPassive = true
	if u := locationOf(t, finish(f, l2, who)); u.Query().Get("code") == "" {
		t.Fatalf("prompt=none after approval: %v", u)
	}
}

func TestPromptConsentAsksAgain(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	who := consentPerson()
	answer(f, finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), who), url.Values{"consent": {"yes"}})
	l := portalLoginFor(c, "https://notebook.example.org/cb")
	l.forceConsent = true
	if w := finish(f, l, who); w.Code != http.StatusOK {
		t.Fatalf("prompt=consent: status %d, want the page", w.Code)
	}
	// And a forced consent that is passive is still no page.
	l.options.IsPassive = true
	if u := locationOf(t, finish(f, l, who)); u.Query().Get("error") != "consent_required" {
		t.Fatalf("passive and forced: %v", u)
	}
}

func TestCancelGoesToTheValidatedRedirectOnly(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), consentPerson())
	w := answer(f, page, url.Values{
		"consent": {"no"}, "redirect_uri": {"https://evil.example/steal"}, "state": {"forged"},
	})
	u := locationOf(t, w)
	if u.Host != "notebook.example.org" || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "st1" {
		t.Fatalf("cancel: %v", u)
	}
	// Nothing was remembered: the next sign-in asks again.
	if p := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), consentPerson()); p.Code != http.StatusOK {
		t.Fatalf("a cancel was remembered: %d", p.Code)
	}
}

func TestAcceptTakesNoDestinationFromTheForm(t *testing.T) {
	f := newFixture(t, "")
	page := finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), consentPerson())
	u := locationOf(t, answer(f, page, url.Values{
		"consent": {"yes"}, "redirect_uri": {"https://evil.example/steal"}, "scope": {"groups"},
	}))
	if u.Host != "notebook.example.org" {
		t.Fatalf("code went to %v", u)
	}
}

func TestConsentRefusals(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	for name, tc := range map[string]struct {
		mutate func(*httptest.ResponseRecorder) *httptest.ResponseRecorder
		hdr    []string
		v      url.Values
		status int
	}{
		"no token":     {v: url.Values{"consent": {"yes"}, "csrf": {""}}, status: 400},
		"wrong token":  {v: url.Values{"consent": {"yes"}, "csrf": {"AAAA"}}, status: 400},
		"cross-origin": {hdr: []string{"Origin", "https://evil.example"}, v: url.Values{"consent": {"yes"}}, status: 403},
		"cross-site":   {hdr: []string{"Sec-Fetch-Site", "cross-site"}, v: url.Values{"consent": {"yes"}}, status: 403},
	} {
		t.Run(name, func(t *testing.T) {
			// One person per case: an approval is remembered.
			who := &person{idp: idpEntity, subject: name + "@" + idpScope, username: name}
			page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), who)
			if page.Code != http.StatusOK {
				t.Fatalf("no page: %d", page.Code)
			}
			var w *httptest.ResponseRecorder
			if tc.v.Has("csrf") {
				// answer() fills csrf from the page unless the form already has one.
				form := tc.v
				r := httptest.NewRequest("POST", f.s.cfg.Issuer+"/consent", strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				for _, ck := range page.Result().Cookies() {
					r.AddCookie(ck)
				}
				w = httptest.NewRecorder()
				f.s.handler().ServeHTTP(w, r)
			} else {
				w = answer(f, page, tc.v, tc.hdr...)
			}
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d", w.Code, tc.status)
			}
			if strings.Contains(w.Header().Get("Location"), "code=") {
				t.Fatal("a refusal issued a code")
			}
			// A forged post must not have spent the real approval.
			if ok := answer(f, page, url.Values{"consent": {"yes"}}); ok.Code != http.StatusFound {
				t.Fatalf("the real answer after a forged one: %d %s", ok.Code, ok.Body.String())
			}
		})
	}
	t.Run("no cookie", func(t *testing.T) {
		page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), consentPerson())
		page.Result().Cookies() // the cookie is simply not sent
		stripped := httptest.NewRecorder()
		stripped.Body.WriteString(page.Body.String())
		if w := answer(f, stripped, url.Values{"consent": {"yes"}}); w.Code != http.StatusBadRequest {
			t.Fatalf("status %d", w.Code)
		}
	})
	t.Run("GET", func(t *testing.T) {
		w := httptest.NewRecorder()
		f.s.handler().ServeHTTP(w, httptest.NewRequest("GET", "/consent", nil))
		if w.Code == http.StatusOK || w.Code == http.StatusFound {
			t.Fatalf("GET /consent answered %d", w.Code)
		}
	})
}

func TestAnApprovalIsSingleUse(t *testing.T) {
	f := newFixture(t, "")
	page := finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), consentPerson())
	if w := answer(f, page, url.Values{"consent": {"yes"}}); w.Code != http.StatusFound {
		t.Fatalf("first answer %d", w.Code)
	}
	if w := answer(f, page, url.Values{"consent": {"yes"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("replayed answer %d", w.Code)
	}
}

func TestAnApprovalExpires(t *testing.T) {
	f := newFixture(t, "")
	now := time.Now()
	f.s.now = func() time.Time { return now }
	page := finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), consentPerson())
	now = now.Add(consentLifetime + time.Second)
	if w := answer(f, page, url.Values{"consent": {"yes"}}); w.Code != http.StatusBadRequest {
		t.Fatalf("an expired approval answered %d", w.Code)
	}
}

func TestAChangedClientIsAskedAgain(t *testing.T) {
	f := newFixture(t, "")
	who := consentPerson()
	redirect := "https://notebook.example.org/cb"
	answer(f, finish(f, portalLoginFor(portalClientBlock(), redirect), who), url.Values{"consent": {"yes"}})
	for name, change := range map[string]func(*clientBlock){
		"a scope":         func(c *clientBlock) { c.Scopes = append(c.Scopes, "groups") },
		"a redirect host": func(c *clientBlock) { c.RedirectURIs = append(c.RedirectURIs, "https://new.example.net/cb") },
	} {
		t.Run(name, func(t *testing.T) {
			c := portalClientBlock()
			change(c)
			if w := finish(f, portalLoginFor(c, redirect), who); w.Code != http.StatusOK {
				t.Fatalf("a client that changed was not asked about: %d", w.Code)
			}
		})
	}
}

func TestAnotherRedirectHostOrScopeIsAsked(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	who := consentPerson()
	answer(f, finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), who), url.Values{"consent": {"yes"}})
	if w := finish(f, portalLoginFor(c, "https://other.example.org/cb"), who); w.Code != http.StatusOK {
		t.Fatalf("another registered host was not asked about: %d", w.Code)
	}
	l := portalLoginFor(c, "https://notebook.example.org/cb")
	l.scopes = []string{"openid", "email", "groups"}
	if w := finish(f, l, who); w.Code != http.StatusOK {
		t.Fatalf("a wider scope request was not asked about: %d", w.Code)
	}
}

func TestAPersonWithoutASubjectIsAlwaysAskedAndNeverRecorded(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	anon := &person{idp: idpEntity, username: "nobody"}
	// Refused cleanly: no page to loop on, no cookie, no code.
	w := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), anon)
	if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 || strings.Contains(w.Header().Get("Location"), "code=") {
		t.Fatalf("a person with no subject got %d, cookies %v", w.Code, w.Result().Cookies())
	}
	if n := f.s.consents().pending.count(); n != 0 {
		t.Fatalf("%d approvals held for a person who cannot answer", n)
	}
}

// F1: an approval is a (host, scopes) pair the person was shown, not a union.
func TestAnApprovalIsForTheHostAndScopesItShowed(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	c.Scopes = []string{"openid", "email", "groups"}
	who := consentPerson()
	all := []string{"openid", "email", "groups"}
	l1 := portalLoginFor(c, "https://notebook.example.org/cb")
	l1.scopes = all
	answer(f, finish(f, l1, who), url.Values{"consent": {"yes"}})
	l2 := portalLoginFor(c, "https://other.example.org/cb")
	l2.scopes = []string{"openid"}
	answer(f, finish(f, l2, who), url.Values{"consent": {"yes"}})

	l3 := portalLoginFor(c, "https://other.example.org/cb")
	l3.scopes = all
	l3.options.IsPassive = true
	u := locationOf(t, finish(f, l3, who))
	if u.Query().Get("code") != "" || u.Query().Get("error") != "consent_required" {
		t.Fatalf("a host and scopes never shown together got %v", u)
	}
	l4 := portalLoginFor(c, "https://other.example.org/cb")
	l4.scopes = all
	if w := finish(f, l4, who); w.Code != http.StatusOK {
		t.Fatalf("the pair was not asked about: %d", w.Code)
	}
	// What was shown stays covered, and a narrower request is covered by a wider page.
	l5 := portalLoginFor(c, "https://notebook.example.org/cb")
	l5.scopes = []string{"openid", "email"}
	if w := finish(f, l5, who); w.Code != http.StatusFound {
		t.Fatalf("a narrower request at an approved host was asked again: %d", w.Code)
	}
}

// F2: the answer looks the client up again.
func TestTheClientIsLookedUpAgainAtTheAnswer(t *testing.T) {
	redirect := "https://notebook.example.org/cb"
	for name, change := range map[string]func(c *clientBlock) bool{
		"redirect removed": func(c *clientBlock) bool { c.RedirectURIs = []string{"https://other.example.org/cb"}; return true },
		"client gone":      func(c *clientBlock) bool { return false },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, "")
			c := portalClientBlock()
			page := finish(f, portalLoginFor(c, redirect), consentPerson())
			found := change(c)
			consentClient = func(*server, string) (*clientBlock, bool) { return c, found }
			w := answer(f, page, url.Values{"consent": {"yes"}})
			if w.Code != http.StatusBadRequest || strings.Contains(w.Header().Get("Location"), "code=") {
				t.Fatalf("answered %d %q", w.Code, w.Header().Get("Location"))
			}
		})
	}
	t.Run("scope removed", func(t *testing.T) {
		f := newFixture(t, "")
		c := portalClientBlock()
		page := finish(f, portalLoginFor(c, redirect), consentPerson())
		c.Scopes = []string{"openid"}
		u := locationOf(t, answer(f, page, url.Values{"consent": {"yes"}}))
		if u.Query().Get("code") != "" || u.Query().Get("error") != "invalid_scope" {
			t.Fatalf("a scope the client lost was granted: %v", u)
		}
	})
}

// F3: an approval ends at the client's review date.
func TestAnApprovalEndsAtTheClientsReviewDate(t *testing.T) {
	f := newFixture(t, "")
	now := time.Now()
	f.s.now = func() time.Time { return now }
	who := consentPerson()
	redirect := "https://notebook.example.org/cb"
	c := portalClientBlock()
	c.reviewAt = now.Add(3 * time.Hour)
	answer(f, finish(f, portalLoginFor(c, redirect), who), url.Values{"consent": {"yes"}})
	now = now.Add(2 * time.Hour)
	if w := finish(f, portalLoginFor(c, redirect), who); w.Code != http.StatusFound {
		t.Fatalf("before the review date: %d", w.Code)
	}
	now = now.Add(2 * time.Hour)
	if w := finish(f, portalLoginFor(c, redirect), who); w.Code != http.StatusOK {
		t.Fatalf("after the review date: %d", w.Code)
	}
	// A client past its review date is not remembered at all.
	late := portalClientBlock()
	late.reviewAt = now.Add(-time.Hour)
	f.s.rememberSeen(portalLoginFor(late, redirect), who)
	if w := finish(f, portalLoginFor(late, redirect), who); w.Code != http.StatusOK {
		t.Fatalf("a client past its review date was remembered: %d", w.Code)
	}
}

func TestARedirectWithNoReadableHostIsNeverRemembered(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	who := consentPerson()
	l := portalLoginFor(c, "http://[::1")
	f.s.rememberSeen(l, who)
	if !f.s.consentRequired(l, who) {
		t.Fatal("a redirect with no readable host was taken for an approval")
	}
}

// F4 and F7: who registered the client, and no language switch on the page.
func TestThePageNamesTheRegistrarWhenKnown(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), consentPerson())
	if strings.Contains(page.Body.String(), "carol") {
		t.Fatal("a registrar nobody knows is shown")
	}
	if strings.Contains(page.Body.String(), `action="/lang"`) {
		t.Fatal("the language switch is on a page it would lose")
	}
	c.registeredBy = "carol"
	c.registeredAt = time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	page = finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), consentPerson())
	if !strings.Contains(page.Body.String(), "carol") || !strings.Contains(page.Body.String(), "2026-11-03") {
		t.Fatalf("the registrar is not shown: %s", page.Body.String())
	}
}

// F5: rows loaded at a restart are evictable.
func TestRowsLoadedAtARestartAreEvicted(t *testing.T) {
	f := newFixture(t, stateExtra(t))
	now := func() time.Time { return f.s.now() }
	exp := f.s.now().Add(time.Hour)
	a := newTTL[seenRecord](now).capped(2).evicting()
	if err := a.persist(f.s.state, "evict-test", jsonEnc[seenRecord], jsonDec[seenRecord]); err != nil {
		t.Fatal(err)
	}
	a.put("old1", seenRecord{FP: "x"}, exp)
	a.put("old2", seenRecord{FP: "x"}, exp.Add(time.Minute))
	b := newTTL[seenRecord](now).capped(2).evicting()
	if err := b.persist(f.s.state, "evict-test", jsonEnc[seenRecord], jsonDec[seenRecord]); err != nil {
		t.Fatal(err)
	}
	b.put("new1", seenRecord{FP: "x"}, exp)
	b.put("new2", seenRecord{FP: "x"}, exp)
	_, o1 := b.get("old1")
	_, o2 := b.get("old2")
	_, n1 := b.get("new1")
	_, n2 := b.get("new2")
	if b.count() != 2 || o1 || o2 || !n1 || !n2 {
		t.Fatalf("count %d old1=%v old2=%v new1=%v new2=%v: the loaded rows were not the ones pushed out", b.count(), o1, o2, n1, n2)
	}
}

func TestADisabledPersonIsRefusedAfterTheAnswer(t *testing.T) {
	f := newFixture(t, "disabled_file = "+strconv.Quote(filepath.ToSlash(filepath.Join(t.TempDir(), "disabled.json")))+"\n")
	who := consentPerson()
	page := finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), who)
	if _, _, err := f.s.disablePerson(who.username, "test", "test", time.Time{}); err != nil {
		t.Fatal(err)
	}
	u := locationOf(t, answer(f, page, url.Values{"consent": {"yes"}}))
	if u.Query().Get("code") != "" || u.Query().Get("error") != "access_denied" {
		t.Fatalf("a person disabled meanwhile got %v", u)
	}
}

func TestAHostileClientNameIsEscaped(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	c.Name = `<script>alert(1)</script>"><img src=x onerror=y>`
	page := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), consentPerson())
	body := page.Body.String()
	if strings.Contains(body, "<script>alert") || strings.Contains(body, "<img src=x") {
		t.Fatalf("the name was not escaped: %s", body)
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("the name is not shown")
	}
}

func TestApprovalsAreKeptInTheStateWithoutNamingThePerson(t *testing.T) {
	f := newFixture(t, stateExtra(t))
	who := consentPerson()
	answer(f, finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), who), url.Values{"consent": {"yes"}})
	rows, _, err := f.s.state.load(clientSeenKind, f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("%d rows kept, want 1", len(rows))
	}
	for k, v := range rows {
		for _, secret := range []string{who.subject, who.username, portalID} {
			if strings.Contains(k, secret) || strings.Contains(string(v), secret) {
				t.Errorf("the row names %q", secret)
			}
		}
	}
}

func TestApprovalLastsUntilTheReviewDate(t *testing.T) {
	f := newFixture(t, "")
	now := time.Now()
	f.s.now = func() time.Time { return now }
	who := consentPerson()
	answer(f, finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), who), url.Values{"consent": {"yes"}})
	now = now.Add(defaultReviewAfter - time.Hour)
	if w := finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), who); w.Code != http.StatusFound {
		t.Fatalf("before the review date: %d", w.Code)
	}
	now = now.Add(2 * time.Hour)
	if w := finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), who); w.Code != http.StatusOK {
		t.Fatalf("after the review date: %d", w.Code)
	}
}

func TestDeviceLoginsAreNotAsked(t *testing.T) {
	f := newFixture(t, "")
	l := portalLoginFor(portalClientBlock(), "")
	l.kind = "device"
	if f.s.firstUse(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil), l, consentPerson()) {
		t.Fatal("a device login was held for the interstitial")
	}
}

func TestForceConsentSurvivesTheLoginCookie(t *testing.T) {
	f := newFixture(t, "")
	c, _ := f.s.cfg.client("web")
	l := portalLoginFor(c, f.redirect)
	l.forceConsent = true
	v, err := f.s.sealLogin("id1", l, f.s.now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	_, got, _, err := f.s.openLogin(v)
	if err != nil {
		t.Fatal(err)
	}
	if !got.forceConsent {
		t.Fatal("prompt=consent was lost in the sealed login")
	}
}

func TestTheCeilingsReviewDateBoundsAnApproval(t *testing.T) {
	f := newFixture(t, "")
	f.s.cfg.ClientRegistration = &clientRegistrationBlock{reviewAfter: 2 * time.Hour}
	now := time.Now()
	f.s.now = func() time.Time { return now }
	who := consentPerson()
	answer(f, finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), who), url.Values{"consent": {"yes"}})
	now = now.Add(time.Hour)
	if w := finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), who); w.Code != http.StatusFound {
		t.Fatalf("inside the review date: %d", w.Code)
	}
	now = now.Add(2 * time.Hour)
	if w := finish(f, portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), who); w.Code != http.StatusOK {
		t.Fatalf("past the review date: %d", w.Code)
	}
}

func TestNothingIsRememberedWithoutASubject(t *testing.T) {
	f := newFixture(t, stateExtra(t))
	f.s.rememberSeen(portalLoginFor(portalClientBlock(), "https://notebook.example.org/cb"), &person{idp: idpEntity, username: "nobody"})
	rows, _, err := f.s.state.load(clientSeenKind, f.s.now())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("%d rows for a person with no subject", len(rows))
	}
}

func TestConsentAnswersSayWhatWentWrong(t *testing.T) {
	f := newFixture(t, "")
	post := func(body string, ck *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", f.s.cfg.Issuer+"/consent", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if ck != nil {
			r.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		f.s.handler().ServeHTTP(w, r)
		return w
	}
	if w := post("consent=yes", &http.Cookie{Name: consentCookie, Value: ""}); w.Code != 400 || !strings.Contains(w.Body.String(), "No approval is in progress") {
		t.Errorf("an empty cookie: %d", w.Code)
	}
	if w := post("consent=yes", nil); w.Code != 400 || !strings.Contains(w.Body.String(), "No approval is in progress") {
		t.Errorf("no cookie: %d", w.Code)
	}
	if w := post("consent="+strings.Repeat("x", 8192), nil); w.Code != 400 || !strings.Contains(w.Body.String(), "could not be read") {
		t.Errorf("an oversized body: %d", w.Code)
	}
	// A valid token for an approval that is gone says so.
	handle := "gone"
	csrf, _ := f.s.csrfToken(consentCSRFLabel, handle)
	w := post("consent=yes&csrf="+url.QueryEscape(csrf), &http.Cookie{Name: consentCookie, Value: handle})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "expired or was already answered") {
		t.Errorf("a spent approval: %d", w.Code)
	}
}

func TestTheErrorPathsAskAgainOrRefuse(t *testing.T) {
	f := newFixture(t, "")
	c := portalClientBlock()
	who := consentPerson()
	if h := redirectHost(&login{redirectURI: "http://[::1"}); h != "" {
		t.Errorf("a redirect that does not parse has host %q", h)
	}
	// The key derivation failing: the person is asked, nothing is remembered,
	// and no page is built on a token that does not exist.
	old := consentMAC
	t.Cleanup(func() { consentMAC = old })
	consentMAC = func(*server, string, string) (string, error) { return "", http.ErrNotSupported }
	// A record under the empty key is what a failed derivation would find if the
	// error were ignored: it must not be taken for the person's approval.
	if err := f.s.consents().seen.put("", seenRecord{
		FP: clientFingerprint(c), Pairs: []seenPair{{Host: "notebook.example.org", Scopes: []string{"email", "openid"}}},
	}, f.s.now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !f.s.consentRequired(portalLoginFor(c, "https://notebook.example.org/cb"), who) {
		t.Error("a key that cannot be derived was taken for an approval")
	}
	w := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), who)
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), `name="csrf"`) {
		t.Errorf("no token: %d", w.Code)
	}
	consentMAC = old
	// A full table of approvals in progress: the person is told to retry.
	st := f.s.consents()
	st.pending = newTTL[*pendingConsent](func() time.Time { return f.s.now() }).capped(1)
	if err := st.pending.put("x", &pendingConsent{}, f.s.now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if w := finish(f, portalLoginFor(c, "https://notebook.example.org/cb"), who); w.Code != http.StatusServiceUnavailable {
		t.Errorf("a full table: %d", w.Code)
	}
}
