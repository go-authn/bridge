// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/go-authn/saml"
)

// acs is where the IdP POSTs its response.
func (s *server) acs(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.page(w, http.StatusBadRequest, "The response could not be read.")
		return
	}
	id, l, err := s.current(r)
	if err != nil {
		s.page(w, http.StatusBadRequest, err.Error())
		return
	}
	// ⛔ The response is for THIS browser's login: the handle the IdP
	// carried back must be the one in the cookie. See loginCookie.
	if r.PostForm.Get("RelayState") != id {
		s.logf("acs: a response for another login arrived in this browser")
		s.page(w, http.StatusBadRequest, "This response belongs to another login.")
		return
	}
	s.logins.add(s.now(), 0, 1)
	// The cookie goes whatever happens next. The login is spent once an IdP
	// has answered for it (below): only then, so that nobody anonymous can
	// fill usedLogins -- a sealed login is free to obtain, a signed response
	// is not.
	http.SetCookie(w, s.cookie(loginCookie, "", -1))
	if !l.started {
		s.page(w, http.StatusBadRequest, "This login never went to an institution.")
		return
	}

	// And the IdP is still one people may log in through: saml { idps } may
	// have changed since the login started, or the IdP been disabled.
	if !s.allowedIdP(l.pending.IdP) {
		s.page(w, http.StatusBadRequest, "That institution can no longer be used to log in here.")
		return
	}
	a, err := s.sp.Accept(r.PostForm.Get("SAMLResponse"), l.pending)
	if err != nil {
		var se *saml.StatusError
		if errors.As(err, &se) {
			s.logf("acs: %s said no: %v", l.pending.IdP, err)
			s.counters.inc("bridge_logins_total", "declined")
			code := "access_denied"
			if se.NoPassive() {
				// OIDC Core 3.1.2.6: prompt=none and a login was needed.
				code = "login_required"
			}
			s.finishError(w, r, l, code, "the institution did not authenticate you")
			return
		}
		s.logf("acs: a response from %s was refused: %v", l.pending.IdP, err)
		s.counters.inc("bridge_logins_total", "refused")
		s.page(w, http.StatusBadRequest, "Your institution's answer could not be accepted.")
		return
	}
	if err := s.usedLogins.putNew(id, true, l.expires); err != nil {
		s.logf("acs: a second response for a login already answered")
		s.page(w, http.StatusBadRequest, "This login has already been answered; start again from the application.")
		return
	}
	// A confirmation for the account page (account.go) ends there, not at a
	// client.
	if l.kind == "account" {
		s.accountFromACS(w, r, a)
		return
	}
	if l.maxAge > 0 && !l.options.ForceAuthn {
		age := s.now().Sub(a.AuthnInstant)
		// An instant later than now + skew has not happened: the elapsed
		// time is unknown, not negative, so it is not fresh.
		if age > time.Duration(l.maxAge)*time.Second || -age > s.clockSkew() {
			s.reauthenticate(w, r, l, a.IdP.EntityID, age)
			return
		}
	}
	who, err := newPerson(a, s.cfg.Claims)
	if err != nil {
		s.logf("acs: %s: %v", a.IdP.EntityID, err)
		s.counters.inc("bridge_logins_total", "no_identifier")
		s.finishError(w, r, l, "access_denied", "your institution did not say who you are")
		return
	}
	s.finishLogin(w, r, l, who)
}

// finishLogin ends a login that an identity source has vouched for -- an IdP
// at the ACS, a local account at its form: held to the same refusals, then a
// code for the client, or the device's answer.
func (s *server) finishLogin(w http.ResponseWriter, r *http.Request, l *login, who *person) {
	if l.client == nil {
		s.page(w, http.StatusBadRequest, "This login is not for an application.")
		return
	}
	if why := s.loginRefused(who); why != "" {
		if s.refusalLogDue("login", who, why) {
			s.logf("login: %s via %s refused: %s", orUnnamed(who.username), who.idp, why)
		}
		// A guard refusal is not a disabled person: its own label, so that the
		// operator tells a campus the guard turns away from the people disabled.
		label := "disabled"
		if why == refusalUnlinked || why == refusalUnrecorded {
			label = "guard_refused"
		}
		s.counters.inc("bridge_logins_total", label)
		s.finishError(w, r, l, "access_denied", "your access to this service has been disabled")
		return
	}
	// ⛔ Whatever source vouched, the client's own rule is asked here too.
	if why := s.accountsRefused(l.client, who); why != "" {
		s.logKindRefused("login", l.client, who, why)
		s.counters.inc("bridge_logins_total", "wrong_account_kind")
		s.finishError(w, r, l, "access_denied", why)
		return
	}
	// A portal client the person has not approved yet is asked about, or refused
	// for prompt=none, before anything is issued (clientseen.go).
	if s.firstUse(w, r, l, who) {
		return
	}
	// A local account's line names the passkey that signed in, the first eight
	// characters of its row key, as the enrolment line does. Nothing else of
	// the person is printed: no mail, no name, no group.
	by := ""
	if who.credential != "" {
		by = " with passkey " + who.credential[:min(8, len(who.credential))]
	}
	// The login begins a session (session.go): what logout ends.
	who.sid = token()
	s.logf("login: %s via %s%s for %s from %s", orUnnamed(who.username), who.idp, by, l.client.ID, s.clientAddr(r))
	s.counters.inc("bridge_logins_total", "ok")
	if l.kind == "device" {
		s.deviceDone(w, l, who, "")
		return
	}

	code := token()
	s.codes.put(code, &grant{
		client:      l.client,
		redirectURI: l.redirectURI,
		challenge:   l.challenge,
		nonce:       l.nonce,
		scopes:      l.scopes,
		resources:   l.resources,
		who:         who,
	}, s.now().Add(s.cfg.codeTTL))
	// A stored client disabled or deleted while the person logged in: no code
	// for it. Looked up again after the put, as a disable between a check and a
	// put would not find the code it should take back.
	if err := s.stillThere(l.client); err != nil {
		s.codes.take(code)
		s.logf("login: %v", err)
		// A page, never a redirect: the client is gone, and what it registered
		// is no address to send the person to (RFC 6749 4.1.2.1).
		s.page(w, http.StatusUnauthorized, "Refusé : cette application n'est plus disponible. / Refused: this application is no longer available.")
		return
	}
	u, _ := url.Parse(l.redirectURI)
	v := u.Query()
	v.Set("code", code)
	if l.state != "" {
		v.Set("state", l.state)
	}
	v.Set("iss", s.cfg.Issuer)
	u.RawQuery = v.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// finishError ends a login by telling the client why -- through its redirect
// URI, or, for a device, on the page the person is looking at (the device
// learns access_denied when it next polls).
func (s *server) finishError(w http.ResponseWriter, r *http.Request, l *login, code, desc string) {
	if l.kind == "account" {
		s.page(w, http.StatusUnauthorized, "Refusé : "+desc+". / Refused.")
		return
	}
	if l.kind == "device" {
		s.deviceDone(w, l, nil, "Refusé : "+desc+".")
		return
	}
	s.redirectError(w, r, l.redirectURI, l.state, code, desc)
}

func orUnnamed(s string) string {
	if s == "" {
		return "(no username)"
	}
	return s
}

// clockSkew is how far an IdP's clock may be ahead of this one: the SP's own
// allowance (go-authn/saml's default, three minutes, once it has run).
func (s *server) clockSkew() time.Duration {
	if s.sp.ClockSkew > 0 {
		return s.sp.ClockSkew
	}
	return 3 * time.Minute
}

// reauthenticate sends the person back to the IdP that just answered, with
// ForceAuthn, because its authentication is older than the client's
// max_age: OIDC Core 3.1.2.1 has the provider "actively re-authenticate"
// then, and only then. A new login, under a new handle: the one answered is
// spent.
func (s *server) reauthenticate(w http.ResponseWriter, r *http.Request, l *login, entityID string, age time.Duration) {
	s.logf("acs: %s authenticated the person %s ago (negative: in the future), past max_age=%ds or unknown: asking again, with ForceAuthn", entityID, age.Round(time.Second), l.maxAge)
	l.options.ForceAuthn = true
	l.started = false
	l.expires = s.now().Add(loginLifetime)
	s.logins.add(s.now(), 1, 0)
	s.toIdP(w, r, token(), l, entityID)
}
