// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// The first-use interstitial (design go-authn/bridge#142, 5.8).
//
// A client registered from the web portal is not the operator's own service:
// an administrator typed its name and its redirect URIs. The first time a
// person signs in to one, after they have authenticated and before the code
// goes to its redirect URI, they are shown who is asking -- the name, the host
// the code is about to be sent to, and what it will receive -- and the answer
// is remembered (kind client_seen). OIDC Core 3.1.2.4 has the authorization
// server obtain the end user's consent; 3.1.2.1 says what prompt does to it:
// prompt=none must show no page, and so answers consent_required (3.1.2.6) when
// the person has not approved this client; prompt=consent asks again.
//
// Configured clients (the file's client blocks) do not show it: they are the
// operator's own services, and their IDs cannot start with bc- (checkReservedID).
// So the bc- shape of a client ID IS the marker of a portal client -- no field
// in the configuration can claim it.
const (
	consentCookie    = "bridge_consent"
	consentLifetime  = 10 * time.Minute
	consentCSRFLabel = "go-authn bridge consent csrf v1"
	clientSeenLabel  = "go-authn bridge client seen v1"
	clientSeenKind   = "client_seen"

	// maxSeen bounds the approvals held in memory. A put past it pushes out the
	// oldest one, and a person whose approval was pushed out is asked again.
	maxSeen = 100000
)

// portalClient says whether c was registered from the web portal.
func portalClient(c *clientBlock) bool {
	return c != nil && storedClientID.MatchString(c.ID)
}

// A seenRecord is what one person approved for one client: the fingerprint of
// the client's registered scopes and redirect hosts at that time (a change
// asks again), and the scopes and redirect hosts of the requests approved.
type seenRecord struct {
	FP    string     `json:"f"`
	Pairs []seenPair `json:"p"`
}

// A seenPair is one page the person approved: the host it named and the scopes
// it listed. A request is covered by ONE pair, never by a host from one page
// and scopes from another: the person was shown each pair together.
type seenPair struct {
	Host   string   `json:"h"`
	Scopes []string `json:"s"`
}

// maxPairs bounds the pairs kept for one person and one client.
const maxPairs = 32

// A pendingConsent is a login the person has authenticated for, held until
// they answer. The redirect URI it ends at is the one the login already
// carries, matched against the client's registered ones at /authorize: nothing
// of the answer's request names a destination. It keeps the client's ID, not
// the client: the answer looks the client up again (design 5.1), so a client
// changed or removed while the page was open is not obeyed.
type pendingConsent struct {
	clientID string
	l        *login
	who      *person
}

// consentClient finds a client by ID at the time of the answer: a configured one,
// or a stored one that is active now (a disabled, deleted, pending or past-review
// client does not resolve). Tests replace it.
var consentClient = func(s *server, id string) (*clientBlock, bool) { return s.clientByID(id) }

// consentState is what the interstitial remembers, built at first use so that
// a provider without a portal client costs nothing.
type consentState struct {
	once    sync.Once
	pending *ttl[*pendingConsent]
	seen    *ttl[seenRecord]
}

func (s *server) consents() *consentState {
	c := &s.consentSt
	c.once.Do(func() {
		now := func() time.Time { return s.now() }
		// What a person has authenticated for fills this, not anybody anonymous;
		// it is still bounded, and evicting, so that it cannot lock people out.
		c.pending = newTTL[*pendingConsent](now).capped(maxPending).evicting()
		c.seen = newTTL[seenRecord](now).capped(maxSeen).evicting()
		if s.state != nil {
			// A row that cannot be read means people are asked again: the safe side.
			if err := c.seen.persist(s.state, clientSeenKind, jsonEnc[seenRecord], jsonDec[seenRecord]); err != nil {
				s.logf("consent: %v: approvals are kept in memory only", err)
			}
		}
	})
	return c
}

// clientFingerprint changes when the client's registered scopes, the hosts of
// its web redirect URIs, or the schemes of its private-use ones do. A
// private-use URI ("com.example.app:/cb") has no host, so its scheme is what
// says which application receives the code (RFC 8252 7.1); it is kept as
// "scheme://host", which no web host can spell (a host holds no slash), so the
// fingerprint of a client with web redirects only is what it was.
func clientFingerprint(c *clientBlock) string {
	scopes := slices.Clone(c.Scopes)
	slices.Sort(scopes)
	var hosts []string
	for _, r := range c.RedirectURIs {
		if u, err := url.Parse(r); err == nil {
			if u.Scheme != "http" && u.Scheme != "https" {
				hosts = append(hosts, strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host))
				continue
			}
			hosts = append(hosts, strings.ToLower(u.Host))
		}
	}
	slices.Sort(hosts)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(scopes), " ") + "\x00" + strings.Join(slices.Compact(hosts), " ")))
	return hex.EncodeToString(sum[:])
}

// seenKey is where a person's approval of a client is kept: an HMAC under a key
// derived from the subject salt, so that the database holds no list of who uses
// what (design 5.8, "keyed by HMAC(salt, person || client ID)").
func (s *server) seenKey(who *person, clientID string) (string, error) {
	return consentMAC(s, clientSeenLabel, who.idp+"\x00"+who.subject+"\x00"+clientID)
}

// consentMAC is csrfToken, behind a variable so that a test can make the key
// derivation fail: its error paths all end in "ask again" or an error page, and
// nothing else can force them.
var consentMAC = func(s *server, label, id string) (string, error) { return s.csrfToken(label, id) }

// seenLifetime is how long an approval lasts: until the client's review date,
// which is what the ceiling says.
func (s *server) seenLifetime() time.Duration {
	if b := s.cfg.ClientRegistration; b != nil && b.reviewAfter > 0 {
		return b.reviewAfter
	}
	return defaultReviewAfter
}

// redirectHost is the host (and port) the login's code goes to.
func redirectHost(l *login) string {
	u, err := url.Parse(l.redirectURI)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// consentRequired says whether this person must be shown the page for this
// login. Anything it cannot decide is a yes.
func (s *server) consentRequired(l *login, who *person) bool {
	if l.forceConsent || who.subject == "" {
		return true
	}
	k, err := s.seenKey(who, l.client.ID)
	if err != nil {
		return true
	}
	rec, ok := s.consents().seen.get(k)
	if !ok || rec.FP != clientFingerprint(l.client) {
		return true
	}
	// A host that cannot be read is in no pair (rememberSeen keeps none): ask.
	host := redirectHost(l)
	if host == "" {
		return true
	}
	for _, p := range rec.Pairs {
		if p.Host == host && coversScopes(p.Scopes, l.scopes) {
			return false
		}
	}
	return true
}

// coversScopes says whether every scope asked is among those approved.
func coversScopes(approved, asked []string) bool {
	for _, sc := range asked {
		if !slices.Contains(approved, sc) {
			return false
		}
	}
	return true
}

// rememberSeen records that the person approved this login's client, scopes and
// redirect host, together with what they approved before when the client has not
// changed since.
func (s *server) rememberSeen(l *login, who *person) {
	k, err := s.seenKey(who, l.client.ID)
	if err != nil || who.subject == "" {
		return
	}
	st := s.consents()
	// An approval ends at the client's review date (design 5.8); a client that
	// does not carry one gets the ceiling's review period from now.
	expires := s.now().Add(s.seenLifetime())
	if !l.client.reviewAt.IsZero() {
		expires = l.client.reviewAt
	}
	// A review date already past stores a row that is already expired.
	host := redirectHost(l)
	if host == "" {
		return
	}
	rec := seenRecord{FP: clientFingerprint(l.client)}
	if old, ok := st.seen.get(k); ok && old.FP == rec.FP {
		rec = old
	}
	pair := seenPair{Host: host, Scopes: slices.Clone(l.scopes)}
	slices.Sort(pair.Scopes)
	if !slices.ContainsFunc(rec.Pairs, func(p seenPair) bool { return p.Host == host && slices.Equal(p.Scopes, pair.Scopes) }) {
		rec.Pairs = append(slices.Clone(rec.Pairs), pair)
		if len(rec.Pairs) > maxPairs {
			rec.Pairs = rec.Pairs[len(rec.Pairs)-maxPairs:]
		}
	}
	if err := st.seen.put(k, rec, expires); err != nil {
		s.logf("consent: not remembered: %v", err)
	}
}

// firstUse is the hook finishLogin calls once the person is authenticated and
// the client's own rules have been applied, before the code is made. It reports
// whether it has answered the request (a page, or an error to the client); false
// means the login goes on.
func (s *server) firstUse(w http.ResponseWriter, r *http.Request, l *login, who *person) bool {
	if l.kind != "authorize" || !portalClient(l.client) || !s.consentRequired(l, who) {
		return false
	}
	// prompt=none: the authorization server MUST NOT display any page (OIDC Core
	// 3.1.2.1), and a first use may not go through unasked: the error is
	// consent_required (3.1.2.6).
	if l.options.IsPassive {
		s.logf("consent: %s has not approved %s: prompt=none refused", orUnnamed(who.username), l.client.ID)
		s.counters.inc("bridge_logins_total", "consent_required")
		s.finishError(w, r, l, "consent_required", "the person has not approved this application yet")
		return true
	}
	// An approval is kept per person: without a stable subject there is nothing
	// to keep it under, and asking again every time would be a loop. Say so.
	if who.subject == "" {
		s.logf("consent: %s has no stable subject: %s cannot be approved", orUnnamed(who.username), l.client.ID)
		s.page(w, http.StatusForbidden, "This application cannot be approved from this sign-in.")
		return true
	}
	handle := token()
	st := s.consents()
	if err := st.pending.put(hashToken(handle), &pendingConsent{clientID: l.client.ID, l: l, who: who}, s.now().Add(consentLifetime)); err != nil {
		s.logf("consent: %v", err)
		s.page(w, http.StatusServiceUnavailable, "Too many approvals in progress; try again in a minute.")
		return true
	}
	csrf, err := consentMAC(s, consentCSRFLabel, handle)
	if err != nil {
		s.logf("consent: csrf: %v", err)
		s.page(w, http.StatusInternalServerError, "The approval could not be shown.")
		return true
	}
	http.SetCookie(w, s.consentCookie(handle, consentLifetime))
	name := l.client.Name
	if name == "" {
		name = l.client.ID
	}
	type scope struct {
		Name, Key string
		Known     bool
	}
	var scopes []scope
	for _, sc := range l.scopes {
		known := slices.Contains(registrableScopes, sc)
		scopes = append(scopes, scope{Name: sc, Key: "consent.scope." + sc, Known: known})
	}
	// The page is built with the redirect's origin allowed to its form-action:
	// the answer ends in a redirect to the client, which Chrome checks.
	pageHeaders(w, localFormAction(l))
	w.WriteHeader(http.StatusOK)
	data := map[string]any{
		"Client": name, "ClientID": l.client.ID, "Host": redirectHost(l),
		"Scopes": scopes, "CSRF": csrf, "Action": s.cfg.Issuer + "/consent",
	}
	// "Registered by ... on ..." is shown when the client knows it (design 5.8);
	// slice 2, which loads the stored rows, fills registeredBy and registeredAt.
	if l.client.registeredBy != "" && !l.client.registeredAt.IsZero() {
		data["By"] = l.client.registeredBy
		data["On"] = l.client.registeredAt.UTC().Format("2006-01-02")
	}
	s.show(w, "consent", data)
	return true
}

// consentCookie carries the handle of the approval in progress. Strict, and
// only to /consent: the answer is a post from this provider's own page.
func (s *server) consentCookie(value string, life time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name: consentCookie, Value: value, Path: "/consent", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(life.Seconds()),
		Secure: strings.HasPrefix(s.cfg.Issuer, "https://"),
	}
	if life < 0 {
		c.MaxAge = -1
	}
	return c
}

// consentAnswer is the page's form.
func (s *server) consentAnswer(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		s.page(w, http.StatusForbidden, "The answer did not come from this provider's page.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		s.page(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	c, err := r.Cookie(consentCookie)
	if err != nil || c.Value == "" {
		s.page(w, http.StatusBadRequest, "No approval is in progress in this browser; start again from the application.")
		return
	}
	// The token is bound to this approval's handle, which only this browser
	// holds: a page of another site cannot compute it. Checked BEFORE the
	// approval is taken, so a forged post does not spend the real one.
	want, err := consentMAC(s, consentCSRFLabel, c.Value)
	if err != nil || want == "" || subtle.ConstantTimeCompare([]byte(want), []byte(r.PostForm.Get("csrf"))) != 1 {
		s.page(w, http.StatusBadRequest, "The answer did not come from this provider's page.")
		return
	}
	p, ok := s.consents().pending.take(hashToken(c.Value))
	http.SetCookie(w, s.consentCookie("", -1))
	if !ok {
		s.page(w, http.StatusBadRequest, "This approval expired or was already answered; start again from the application.")
		return
	}
	// The client is looked up again (design 5.1), for Cancel as much as for
	// Continue: it may have been removed, or lost the redirect URI, while the page
	// was open, and an error must not be sent to a URI it no longer registers.
	// A client past its review date is pending, so it is as gone.
	cl, found := consentClient(s, p.clientID)
	if found && !cl.reviewAt.IsZero() && !cl.reviewAt.After(s.now()) {
		found = false
	}
	if !found || !redirectAllowed(cl, p.l.redirectURI) {
		s.logf("consent: %s is gone or no longer registers %q", p.clientID, p.l.redirectURI)
		s.page(w, http.StatusBadRequest, "This application changed while you were answering; start again from the application.")
		return
	}
	if r.PostForm.Get("consent") != "yes" {
		s.logf("consent: %s declined %s", orUnnamed(p.who.username), p.l.client.ID)
		s.counters.inc("bridge_logins_total", "consent_declined")
		s.finishError(w, r, p.l, "access_denied", "the person declined to sign in to this application")
		return
	}
	if cl.scopeRefused(p.l.scopes) != "" {
		s.finishError(w, r, p.l, "invalid_scope", "this client may no longer ask for one of the scopes it requested")
		return
	}
	done := *p.l
	done.client = cl
	s.rememberSeen(&done, p.who)
	s.logf("consent: %s approved %s for %s", orUnnamed(p.who.username), cl.ID, redirectHost(p.l))
	// The login ends as it would have: finishLogin asks its refusals again --
	// the person may have been disabled meanwhile -- and finds the approval.
	done.forceConsent = false
	s.finishLogin(w, r, &done, p.who)
}
