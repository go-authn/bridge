// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// RP-Initiated Logout 1.0 (https://openid.net/specs/openid-connect-rpinitiated-1_0.html).
//
// The end_session_endpoint takes GET and POST (section 2). It accepts an ID token
// this provider issued as id_token_hint, expired or not (section 2: the OP
// SHOULD accept an expired one when it still knows the session), ends the
// session the token names, and sends the browser back to a
// post_logout_redirect_uri only when the client registered exactly that string
// (section 3). Without a valid hint anybody can make a browser GET this URL
// (an image tag is enough), so the person is asked (section 5) by a page that
// is protected like the consent page: a POST from this origin with a token only
// this browser holds. Nothing here is ever an open redirect.

const (
	logoutCookie = "bridge_logout"
	// logoutCSRFLabel is its own label: a token of another page is no token of this one.
	logoutCSRFLabel = "go-authn bridge logout csrf v1"
	logoutLifetime  = 10 * time.Minute

	// The bounds of the parameters (the hint is a JWT, the rest are short strings).
	maxLogoutHint = 8192
	maxLogoutURI  = 2048
	maxLogoutArg  = 512
	maxLogoutBody = 16 << 10
)

// logoutParams are the parameters of a logout request, checked.
type logoutParams struct {
	hint, loginHint, clientID, redirect, state, locales string
	// sid is not a parameter: it is the session a verified hint names, set by logout.
	sid string
}

var errLogoutParams = errors.New("the logout request is malformed")

// parseLogoutParams reads the parameters of section 2 from v. A parameter given
// twice, a control character or a value past its bound is an error: nothing is
// guessed from a request that says two things. It is the function the fuzz
// target drives.
func parseLogoutParams(v url.Values) (logoutParams, error) {
	var p logoutParams
	fields := []struct {
		name string
		to   *string
		max  int
	}{
		{"id_token_hint", &p.hint, maxLogoutHint},
		{"logout_hint", &p.loginHint, maxLogoutArg},
		{"client_id", &p.clientID, maxLogoutArg},
		{"post_logout_redirect_uri", &p.redirect, maxLogoutURI},
		{"state", &p.state, maxLogoutArg},
		{"ui_locales", &p.locales, maxLogoutArg},
	}
	for _, f := range fields {
		vals := v[f.name]
		if len(vals) == 0 {
			continue
		}
		if len(vals) > 1 || len(vals[0]) > f.max || strings.ContainsFunc(vals[0], func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return logoutParams{}, errLogoutParams
		}
		*f.to = vals[0]
	}
	return p, nil
}

// hintClaims are the claims of an id_token_hint this provider signed.
type hintClaims struct {
	aud, sub, sid string
	expired       bool
}

// checkHint verifies an id_token_hint: signed by one of the published keys (the
// retired ones included: a token outlives a rotation), an ID token (typ JWT,
// which an access token or a logout token is not), issued by this provider, for
// one client. Its expiry is NOT an error (see above) but is reported.
func (s *server) checkHint(raw string) (hintClaims, error) {
	var claims map[string]any
	verified := false
	for _, k := range s.cfg.publishedKeys() {
		if c, err := k.verify("JWT", raw); err == nil {
			claims, verified = c, true
			break
		}
	}
	if !verified {
		return hintClaims{}, errors.New("the hint is not an ID token of this provider")
	}
	if iss, _ := claims["iss"].(string); iss != s.cfg.Issuer {
		return hintClaims{}, errors.New("the hint was issued by another provider")
	}
	h := hintClaims{}
	h.aud, _ = claims["aud"].(string)
	h.sub, _ = claims["sub"].(string)
	h.sid, _ = claims["sid"].(string)
	exp, ok := claims["exp"].(float64)
	if h.aud == "" || h.sub == "" || !ok {
		return hintClaims{}, errors.New("the hint lacks aud, sub or exp")
	}
	h.expired = !time.Unix(int64(exp), 0).After(s.now())
	return h, nil
}

// pendingLogout is a logout waiting for the person's answer.
type pendingLogout struct {
	clientID, redirect, state string
	// sid is the session a verified hint named, if one did: what "yes" ends, its
	// record held or not.
	sid string
}

// logout is the end_session_endpoint.
func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	var v url.Values
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxLogoutBody)
		if err := r.ParseForm(); err != nil {
			s.page(w, http.StatusBadRequest, "The request could not be read.")
			return
		}
		v = r.PostForm
	} else {
		v = r.URL.Query()
	}
	p, err := parseLogoutParams(v)
	if err != nil {
		s.page(w, http.StatusBadRequest, "The logout request is not valid.")
		return
	}

	// The hint first: it says which client the request is about.
	var hint hintClaims
	hinted := false
	if p.hint != "" {
		h, err := s.checkHint(p.hint)
		if err != nil {
			s.logf("logout: %v", err)
			s.page(w, http.StatusBadRequest, "The logout request is not valid.")
			return
		}
		hint, hinted = h, true
		// client_id, when given, must be the hint's audience (section 2).
		if p.clientID != "" && p.clientID != hint.aud {
			s.logf("logout: client_id %q is not the hint's audience %q", p.clientID, hint.aud)
			s.page(w, http.StatusBadRequest, "The logout request is not valid.")
			return
		}
		p.clientID = hint.aud
	}

	var client *clientBlock
	if p.clientID != "" {
		c, err := s.resolveClient(p.clientID)
		if err != nil {
			s.logf("logout: client %q: %v", p.clientID, err)
			s.page(w, http.StatusBadRequest, "The logout request is not valid.")
			return
		}
		client = c
	}
	// Section 3: a redirect only to a URI the client registered, compared as a
	// string. Anything else ends the request: no redirect, and no logout either.
	if p.redirect != "" {
		switch {
		case client == nil:
			s.logf("logout: %q is a redirect for no client", p.redirect)
			s.page(w, http.StatusBadRequest, "The logout request is not valid.")
			return
		case len(client.PostLogoutRedirectURIs) == 0:
			// A client that registered none (a portal client) still gets sent
			// post_logout_redirect_uri by mod_auth_openidc, always. Refusing would
			// leave the session alive; so the URI is ignored: the session ends
			// (after the question), and the person gets a page, never a redirect.
			s.logf("logout: client %q has no post_logout_redirect_uri: %q ignored", client.ID, p.redirect)
			p.redirect, p.state = "", ""
		case !postLogoutAllowed(client, p.redirect):
			s.logf("logout: %q is not a registered post_logout_redirect_uri", p.redirect)
			s.page(w, http.StatusBadRequest, "The logout request is not valid.")
			return
		}
	}

	// A hint that checks out, names a session this provider holds, and comes from a
	// client that opted in (it registered a post_logout_redirect_uri) is that
	// client's own request: act now. Anything else asks (section 2): a hint whose
	// session is not held proves a login happened once, not that this browser's
	// person asked; and an ID token is a bearer that every server it was shown to
	// holds, so for a client that did not opt in it is no authority to end the
	// session unasked.
	if hinted && hint.sid != "" && client != nil && len(client.PostLogoutRedirectURIs) > 0 {
		if rec, ok := s.sessions.get(hint.sid); ok {
			if _, there := rec.Subs[hint.aud]; there {
				s.signOut(w, r, hint.sid, false)
				s.finishLogout(w, r, p.redirect, p.state)
				return
			}
		}
	}
	if hinted {
		p.sid = hint.sid
	}
	s.askLogout(w, r, client, p)
}

// signOut ends the session sid and, when this browser's account page is open for
// the same person, that too. confirmed is the person's own answer in this
// browser: then the account page goes whoever it is for. Without it only the
// page of the person the ended session belonged to is closed -- never another
// person's, which a hint from another browser must not reach.
func (s *server) signOut(w http.ResponseWriter, r *http.Request, sid string, confirmed bool) {
	rec, ok := s.endSession(sid)
	if ok {
		s.logf("logout: ended session of %s (%d clients)", orUnnamed(rec.Username), len(rec.Subs))
		s.counters.inc("bridge_logouts_total", "ended")
	}
	if k, sess, there := s.session(r); there && (confirmed || (ok && sess.who.idp == rec.IdP && sess.who.subject == rec.Subject && sess.who.username == rec.Username)) {
		s.accountSessions.take(k)
		http.SetCookie(w, s.accountCookie("", -1))
	}
}

// finishLogout ends the request: back to the registered URI, with the state, or
// a page.
func (s *server) finishLogout(w http.ResponseWriter, r *http.Request, redirect, state string) {
	if redirect == "" {
		s.page(w, http.StatusOK, "You are signed out.")
		return
	}
	u, err := url.Parse(redirect)
	if err != nil {
		s.page(w, http.StatusBadRequest, "The logout request is not valid.")
		return
	}
	if state != "" {
		q := u.Query()
		q.Set("state", state)
		u.RawQuery = q.Encode()
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// askLogout is the confirmation of section 5.
func (s *server) askLogout(w http.ResponseWriter, r *http.Request, client *clientBlock, p logoutParams) {
	handle := token()
	pl := &pendingLogout{redirect: p.redirect, state: p.state, sid: p.sid}
	name := ""
	if client != nil {
		pl.clientID = client.ID
		name = client.Name
		if name == "" {
			name = client.ID
		}
	}
	if err := s.logouts.put(hashToken(handle), pl, s.now().Add(logoutLifetime)); err != nil {
		s.page(w, http.StatusServiceUnavailable, "Too many requests in progress; try again in a minute.")
		return
	}
	csrf, err := s.csrfToken(logoutCSRFLabel, handle)
	if err != nil {
		s.page(w, http.StatusInternalServerError, "The page could not be shown.")
		return
	}
	http.SetCookie(w, s.logoutCookie(handle, logoutLifetime))
	if name == "" {
		name = s.cfg.brandView().Name
	}
	pageHeaders(w, logoutFormAction(p.redirect))
	w.WriteHeader(http.StatusOK)
	s.show(w, "logout", map[string]any{"Client": name, "CSRF": csrf, "Action": s.cfg.Issuer + "/logout/confirm"})
}

// logoutFormAction is form-action for the confirmation page: the answer ends in
// a redirect to the registered URI, which Chrome checks against it.
func logoutFormAction(redirect string) string {
	u, err := url.Parse(redirect)
	if err != nil || redirect == "" || u.Scheme == "" || u.Host == "" {
		return "'self'"
	}
	src := u.Scheme + "://" + u.Host
	if strings.ContainsAny(src, " ;,'\"\\") {
		return "'self'"
	}
	return "'self' " + src
}

func (s *server) logoutCookie(value string, life time.Duration) *http.Cookie {
	c := &http.Cookie{
		Name: logoutCookie, Value: value, Path: "/logout", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(life.Seconds()),
		Secure: strings.HasPrefix(s.cfg.Issuer, "https://"),
	}
	if life < 0 {
		c.MaxAge = -1
	}
	return c
}

// logoutAnswer is the confirmation page's form.
func (s *server) logoutAnswer(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		s.page(w, http.StatusForbidden, "The answer did not come from this provider's page.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		s.page(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	c, err := r.Cookie(logoutCookie)
	if err != nil || c.Value == "" {
		s.page(w, http.StatusBadRequest, "No logout is in progress in this browser.")
		return
	}
	want, err := s.csrfToken(logoutCSRFLabel, c.Value)
	if err != nil || subtle.ConstantTimeCompare([]byte(want), []byte(r.PostForm.Get("csrf"))) != 1 {
		s.page(w, http.StatusBadRequest, "The answer did not come from this provider's page.")
		return
	}
	pl, ok := s.logouts.take(hashToken(c.Value))
	http.SetCookie(w, s.logoutCookie("", -1))
	if !ok {
		s.page(w, http.StatusBadRequest, "This request expired or was already answered.")
		return
	}
	if r.PostForm.Get("logout") != "yes" {
		s.page(w, http.StatusOK, "You are still signed in.")
		return
	}
	// The registration is read again: it may have changed while the page was open.
	redirect := pl.redirect
	if redirect != "" {
		cl, err := s.resolveClient(pl.clientID)
		if err != nil || !postLogoutAllowed(cl, redirect) {
			redirect = ""
		}
	}
	// The hint's sid, record held or not: its tokens end with it. Without a hint
	// what ends here is this browser's own account page.
	s.signOut(w, r, pl.sid, true)
	s.finishLogout(w, r, redirect, pl.state)
}
