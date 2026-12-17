// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-authn/saml"
)

// loginCookie carries the handle of a login in progress. The IdP carries
// the same handle back in RelayState, and the two must agree: without the
// cookie, somebody could start a login, stop at the IdP's response, and
// deliver THAT response into somebody else's browser -- who would then be
// logged into the relying party as the attacker.
const loginCookie = "bridge_login"

// loginLifetime bounds how long somebody may spend at their IdP.
const loginLifetime = 15 * time.Minute

var codeChallenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// authorize is the authorization endpoint (OIDC Core 3.1.2).
//
// Until the client and its redirect URI are known good, an error is shown
// here and NOT sent to the redirect URI: sending it would make this provider
// an open redirector for any URI anybody typed (RFC 6749 4.1.2.1).
func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.page(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	q := r.Form
	for k, v := range q {
		// ⛔ resource is the one exception. RFC 8707 2: "Multiple resource
		// parameters MAY be used to indicate that the requested token is
		// intended to be used at multiple resources", and the loop below that
		// checks and de-duplicates them was written for exactly that. This
		// rule ran first, so it never saw two: a grant could not be bounded to
		// two servers out of three, which the README said it could.
		if len(v) > 1 && k != "resource" {
			// RFC 6749 3.1: parameters MUST NOT be included more than once.
			s.page(w, http.StatusBadRequest, "The parameter "+k+" appears more than once.")
			return
		}
	}
	client, ok := s.clientByID(q.Get("client_id"))
	if !ok {
		s.page(w, http.StatusBadRequest, "This application is not known here.")
		return
	}
	redirect := q.Get("redirect_uri")
	if !redirectAllowed(client, redirect) {
		s.logf("authorize: %s asked to redirect to %q, which it did not register", client.ID, redirect)
		s.page(w, http.StatusBadRequest, "This application asked to be sent somewhere it did not register.")
		return
	}

	// From here on, the client is told.
	fail := func(code, desc string) { s.redirectError(w, r, redirect, q.Get("state"), code, desc) }
	if q.Get("request") != "" || q.Get("request_uri") != "" {
		fail("request_not_supported", "request objects are not supported")
		return
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "only the authorization code flow is offered")
		return
	}
	scopes := strings.Fields(q.Get("scope"))
	if !slices.Contains(scopes, "openid") {
		fail("invalid_scope", "the openid scope is required")
		return
	}
	// The client's own scopes list, when it has one. The scope is not echoed.
	if client.scopeRefused(scopes) != "" {
		fail("invalid_scope", "this client may not ask for one of the scopes it requested")
		return
	}
	if slices.Contains(scopes, "ssh") && !client.SSHCertificates {
		fail("invalid_scope", "this client may not ask for SSH certificates")
		return
	}
	if slices.Contains(scopes, "nfs") && !client.X509Certificates {
		fail("invalid_scope", "this client may not ask for NFS certificates")
		return
	}
	if slices.Contains(scopes, "kerberos") && !client.KerberosTickets {
		fail("invalid_scope", "this client may not ask for Kerberos tickets")
		return
	}
	if slices.Contains(scopes, "ssf") {
		fail("invalid_scope", "the ssf scope is for client credentials, not for a login")
		return
	}
	if slices.Contains(scopes, "wireguard") && !client.WireGuardKeys {
		fail("invalid_scope", "this client may not register WireGuard keys")
		return
	}
	if slices.Contains(scopes, "wireguard_peers") {
		fail("invalid_scope", "the wireguard_peers scope is for a gateway's client credentials, not for a login")
		return
	}
	// Application passwords are gone (v0.30.0): a client still asking for the
	// scope learns it here, not by a token that opens nothing.
	if slices.Contains(scopes, "app_password") {
		fail("invalid_scope", appPasswordsGone)
		return
	}
	// ⛔ PKCE, S256, for every client. RFC 7636 4.3 makes "plain" the
	// DEFAULT when no method is given, so an absent method is refused
	// rather than read as S256: a provider that accepted it would be
	// comparing the verifier with itself.
	// A confidential client configured pkce = "or_nonce" may send an OpenID
	// nonce instead (RFC 9700 2.1.1); then it must, and the token endpoint
	// refuses a code_verifier for this code (the downgrade check there).
	noPKCE := !q.Has("code_challenge") && !q.Has("code_challenge_method")
	switch {
	case noPKCE && client.PKCE == "or_nonce":
		if !slices.Contains(scopes, "openid") || q.Get("nonce") == "" {
			fail("invalid_request", "without PKCE, this client must send an OpenID nonce")
			return
		}
	case q.Get("code_challenge_method") != "S256":
		fail("invalid_request", "PKCE with code_challenge_method=S256 is required")
		return
	case !codeChallenge.MatchString(q.Get("code_challenge")):
		fail("invalid_request", "code_challenge is not a base64url SHA-256")
		return
	}

	// RFC 8707 2: the resource servers the grant is for. Repeated, each an
	// absolute URI the client's audience names -- checked here, so that a
	// refresh token is bound to what was consented (RFC 9700 4.14.2).
	var resources []string
	for _, rs := range q["resource"] {
		if err := s.checkResource(client, scopes, rs); err != nil {
			fail("invalid_target", err.Error())
			return
		}
		if !slices.Contains(resources, rs) {
			resources = append(resources, rs)
		}
	}

	var opts saml.Options
	prompts := strings.Fields(q.Get("prompt"))
	if slices.Contains(prompts, "none") && len(prompts) > 1 {
		fail("invalid_request", "prompt=none cannot be combined")
		return
	}
	opts.IsPassive = slices.Contains(prompts, "none")
	opts.ForceAuthn = slices.Contains(prompts, "login")
	// max_age (OIDC Core 3.1.2.1): re-authenticate only "if the elapsed time
	// is greater than this value". The IdP cannot be asked how old its
	// session is, but its answer says -- AuthnInstant -- so the login goes
	// without ForceAuthn, and the ACS sends the person back with it when
	// the authentication is older (reauthenticate). 0 is prompt=login.
	maxAge := -1
	if v := q.Get("max_age"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			fail("invalid_request", "max_age is a number of seconds")
			return
		}
		maxAge = n
		if n == 0 {
			opts.ForceAuthn = true
		}
	}
	opts.AuthnContext = strings.Fields(q.Get("acr_values"))

	l := &login{
		kind:        "authorize",
		client:      client,
		redirectURI: redirect,
		state:       q.Get("state"),
		nonce:       q.Get("nonce"),
		challenge:   q.Get("code_challenge"),
		scopes:      scopes,
		resources:   resources,
		options:     opts,
		maxAge:      maxAge,

		forceConsent: slices.Contains(prompts, "consent"),
	}
	s.startLogin(w, r, l)
}

// redirectAllowed compares a redirect URI with the registered ones: exactly
// (RFC 9700 2.1), except that a loopback one may use any port, because a
// native application listens wherever the system lets it (RFC 8252 7.3).
func redirectAllowed(c *clientBlock, got string) bool {
	if got == "" {
		return false
	}
	if slices.Contains(c.RedirectURIs, got) {
		return true
	}
	g, err := url.Parse(got)
	// url.Parse lower-cases the scheme, and a registered URI is compared as
	// sent (RFC 8252 8.4: an exact match except for the port), so "HTTP://" is
	// another spelling that was never registered. The configuration file
	// refuses it, too (checkConfigRedirectScheme).
	if err != nil || !strings.HasPrefix(got, "http://") || g.Scheme != "http" || !loopbackHost(g.Hostname()) || !loopbackPortOK(g) {
		return false
	}
	// No fragment of any spelling (RFC 6749 3.1.2), and no bare "?": the
	// string is compared as sent, not as decoded.
	if strings.Contains(got, "#") || g.ForceQuery || g.Opaque != "" {
		return false
	}
	for _, r := range c.RedirectURIs {
		ru, err := url.Parse(r)
		if err != nil || ru.Scheme != "http" || !loopbackHost(ru.Hostname()) {
			continue
		}
		if ru.Hostname() == g.Hostname() && ru.EscapedPath() == g.EscapedPath() && ru.RawQuery == g.RawQuery && g.User == nil {
			return true
		}
	}
	return false
}

// loopbackPortOK says whether u's port, when it has one, is a plain decimal
// 1..65535 (no sign, no leading zero), which is all a listening socket has.
func loopbackPortOK(u *url.URL) bool {
	p := u.Port()
	if p == "" {
		return !strings.HasSuffix(u.Host, ":")
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p
}

// redirectError sends an error to a redirect URI already checked, with the
// issuer (RFC 9207), so that a client talking to several providers can tell
// which one answered.
func (s *server) redirectError(w http.ResponseWriter, r *http.Request, redirect, state, code, desc string) {
	u, _ := url.Parse(redirect)
	v := u.Query()
	v.Set("error", code)
	if desc != "" {
		v.Set("error_description", desc)
	}
	if state != "" {
		v.Set("state", state)
	}
	v.Set("iss", s.cfg.Issuer)
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// startLogin remembers the login and sends the person to choose their IdP,
// or straight to it when there is only one.
func (s *server) startLogin(w http.ResponseWriter, r *http.Request, l *login) {
	id := token()
	l.expires = s.now().Add(loginLifetime)
	s.logins.add(s.now(), 1, 0)
	// With local accounts, people choose between them and the federation. Not
	// for prompt=none: there is no session of a local account to find, and the
	// federation path is the one that can answer it.
	//
	// A client that takes one kind of account is offered that path only: the
	// local page straight away, or the federation as if there were no local
	// accounts. prompt=none for a local-only client has nothing to ask.
	local := l.client == nil || l.client.allowsLocal()
	federated := l.client == nil || l.client.allowsFederated()
	if s.cfg.Local != nil && !federated && l.options.IsPassive {
		s.finishError(w, r, l, "login_required", "no session: a local account needs a passkey")
		return
	}
	if s.cfg.Local != nil && local && !l.options.IsPassive {
		if !s.setLoginCookie(w, id, l) {
			return
		}
		to := s.cfg.Issuer + "/login"
		if !federated {
			to = s.cfg.Issuer + "/local/login"
		}
		http.Redirect(w, r, to, http.StatusFound)
		return
	}
	if len(s.cfg.SAML.IdPs) == 1 {
		s.toIdP(w, r, id, l, s.cfg.SAML.IdPs[0])
		return
	}
	if !s.setLoginCookie(w, id, l) {
		return
	}
	if s.cfg.SAML.Discovery != "" {
		u, err := saml.DiscoveryURL(s.cfg.SAML.Discovery, s.sp.EntityID, s.cfg.Issuer+"/saml/disco")
		if err != nil {
			s.page(w, http.StatusInternalServerError, "The discovery service is misconfigured.")
			return
		}
		http.Redirect(w, r, u, http.StatusFound)
		return
	}
	http.Redirect(w, r, s.cfg.Issuer+"/saml/choose", http.StatusFound)
}

// cookie is a login cookie. SameSite=None, because the IdP's response
// arrives as a cross-site POST, which a Lax cookie is not sent with; so it
// must also be Secure, which browsers require of SameSite=None. On a
// loopback http issuer -- a test -- it is Lax and not Secure.
func (s *server) cookie(name, value string, life time.Duration) *http.Cookie {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, MaxAge: int(life.Seconds())}
	if life < 0 {
		c.MaxAge = -1 // delete it now; 0 would make it a session cookie instead
	}
	if strings.HasPrefix(s.cfg.Issuer, "https://") {
		c.Secure = true
		c.SameSite = http.SameSiteNoneMode
	} else {
		c.SameSite = http.SameSiteLaxMode
	}
	return c
}

// current is the login this browser has in progress.
func (s *server) current(r *http.Request) (string, *login, error) {
	c, err := r.Cookie(loginCookie)
	if err != nil {
		return "", nil, errors.New("this browser has no login in progress (was the cookie blocked?)")
	}
	id, l, expires, err := s.openLogin(c.Value)
	if err != nil {
		return "", nil, err
	}
	if _, used := s.usedLogins.get(id); used {
		return "", nil, errLoginUsed
	}
	l.expires = expires
	return id, l, nil
}

// setLoginCookie seals l into the login cookie; false is a page already
// written.
func (s *server) setLoginCookie(w http.ResponseWriter, id string, l *login) bool {
	v, err := s.sealLogin(id, l, l.expires)
	if errors.Is(err, errLoginTooLarge) {
		s.page(w, http.StatusBadRequest, "This authorization request is too large to carry through the login: ask the application to send a shorter state or nonce.")
		return false
	}
	if err != nil {
		s.logf("sealing a login: %v", err)
		s.page(w, http.StatusInternalServerError, "The login could not be started.")
		return false
	}
	http.SetCookie(w, s.cookie(loginCookie, v, l.expires.Sub(s.now())))
	return true
}

// allowedIdP says whether people can log in through a SAML IdP: the
// configuration lets them, and it is not disabled. The local accounts' entity
// ID is never one: it is not a federation's IdP, and an IdP of the federation
// that wrote it as its own would otherwise be, with an empty `idps`, the local
// accounts' namesake.
func (s *server) allowedIdP(entityID string) bool {
	return entityID != s.cfg.localEntityID() && !s.disabled.idp(entityID, s.now()) &&
		configuredIdP(s.cfg, entityID) && !s.nestedInFederation(entityID)
}

// nestedInFederation says whether an IdP the configuration does not list is
// ambiguous with another entity ID: one is the other followed by "!", the way a
// subject is written (entity ID, "!", identifier), so the records kept under
// the two could not be told apart. A configuration that lists its IdPs is
// checked for this when it is loaded (nestedEntityIDs); with `idps` empty the
// federation's metadata is what is left, with the local accounts' entity ID.
func (s *server) nestedInFederation(entityID string) bool {
	if len(s.cfg.SAML.IdPs) != 0 {
		return false
	}
	if other := s.cfg.localEntityID(); other != entityID &&
		(strings.HasPrefix(other, entityID+"!") || strings.HasPrefix(entityID, other+"!")) {
		return true
	}
	ix := s.nestedIdx.Load()
	if md := s.fed.Metadata(); md != nil {
		if ix == nil || ix.md != md {
			ix = newNestedIndex(md)
			s.nestedIdx.Store(ix)
		}
	}
	// With no metadata in use (it passed its validUntil and no refresh
	// succeeded) the last index answers: grants already issued (refused) stay
	// held to the rule the document set while it was valid. With none ever built
	// there is nothing to answer from.
	if ix == nil {
		return false
	}
	if _, ok := ix.parents[entityID]; ok {
		return true
	}
	for i := 0; i < len(entityID); i++ {
		if entityID[i] == '!' {
			if _, ok := ix.md.IdPs[entityID[:i]]; ok {
				return true
			}
		}
	}
	return false
}

// nestedIndex is, for one federation metadata, every string that some IdP's
// entity ID continues with "!": so that asking whether an entity ID is nested
// costs the length of the ID, not the number of IdPs (the choose page asks once
// per IdP).
type nestedIndex struct {
	md      *saml.Metadata
	parents map[string]struct{}
}

func newNestedIndex(md *saml.Metadata) *nestedIndex {
	ix := &nestedIndex{md: md, parents: map[string]struct{}{}}
	for id := range md.IdPs {
		for i := 0; i < len(id); i++ {
			if id[i] == '!' {
				ix.parents[id[:i]] = struct{}{}
			}
		}
	}
	return ix
}

// configuredIdP says whether the configuration still has the identity source
// that vouched for somebody: the local accounts, when the entity ID is theirs
// (and only if the `local` block is there), or else a SAML IdP -- listed in
// saml { idps }, or any of the federation's when that lists none.
//
// ⛔ The local entity ID is answered BEFORE the SAML rule: with `idps` empty
// that rule is true of every string, and a grant bought through local
// accounts would survive the removal of the block.
func configuredIdP(cfg *config, entityID string) bool {
	if entityID == cfg.localEntityID() {
		return cfg.Local != nil
	}
	return len(cfg.SAML.IdPs) == 0 || slices.Contains(cfg.SAML.IdPs, entityID)
}

// toIdP sends the person to their IdP with an AuthnRequest.
func (s *server) toIdP(w http.ResponseWriter, r *http.Request, id string, l *login, entityID string) {
	// ⛔ Also here, not only where startLogin chose the path: /saml/disco is a
	// URL anybody can type, with the cookie of a login for any client.
	if l.client != nil && !l.client.allowsFederated() {
		s.logf("login: a federated sign-in was started for %s, which takes %s", l.client.ID, l.client.accountsLine())
		s.counters.inc("bridge_logins_total", "wrong_account_kind")
		s.finishError(w, r, l, "access_denied", "this application does not take institutional accounts")
		return
	}
	idp, ok := s.fed.IdP(entityID)
	if !ok || !s.allowedIdP(entityID) {
		s.page(w, http.StatusBadRequest, "That institution cannot be used to log in here.")
		return
	}
	// One login, one request: a second one would leave two responses
	// that could each answer it.
	if l.started {
		s.page(w, http.StatusBadRequest, "This login has already gone to an institution; start again from the application.")
		return
	}
	u, pending, err := s.sp.Request(idp, id, l.options)
	if err != nil {
		s.logf("saml request to %s: %v", entityID, err)
		s.page(w, http.StatusInternalServerError, "The request to your institution could not be made.")
		return
	}
	l.started, l.pending = true, pending
	if !s.setLoginCookie(w, id, l) {
		return
	}
	http.Redirect(w, r, u, http.StatusFound)
}

// disco is where a discovery service, or this provider's own list, sends
// the person back with the IdP they chose.
func (s *server) disco(w http.ResponseWriter, r *http.Request) {
	id, l, err := s.current(r)
	if err != nil {
		s.page(w, http.StatusBadRequest, err.Error())
		return
	}
	idp, err := saml.Chosen(r.URL.Query(), s.fed)
	if err != nil {
		s.page(w, http.StatusBadRequest, "No institution was chosen.")
		return
	}
	s.toIdP(w, r, id, l, idp.EntityID)
}
