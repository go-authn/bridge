// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OpenID Connect Back-Channel Logout 1.0 (errata 1, 2023-12-15). When an
// application session ends -- the person logged out (logout.go), took the
// session off their account page, an administrator revoked them, or the
// passkey the session began with was removed -- the provider tells each client
// of that session that registered a backchannel_logout_uri: a signed logout
// token, POSTed to it, which the client (Open OnDemand through
// mod_auth_openidc, OIDCBackChannelLogoutPath) answers by ending its own
// session.
//
// ⛔ What it cannot do: end an access token a resource server already holds
// (see revokePerson), and make a client that is down, or refuses the token,
// log the person out. A failed delivery is retried a few times, then logged;
// the session ends here in any case.

const (
	// backchannelEvent is the events member of a logout token (section 2.4).
	backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"
	// logoutTokenLife is how long a logout token is good for: section 2.4 says
	// to keep it short, a receiver may reject one older than a couple of minutes.
	logoutTokenLife = 2 * time.Minute
	// backchannelTimeout bounds one delivery attempt.
	backchannelTimeout = 5 * time.Second
	// maxBackchannelBody is how much of a client's answer is read: it is not used.
	maxBackchannelBody = 4 << 10
	// maxBackchannelSlots bounds the deliveries in flight, as notifySlots does.
	maxBackchannelSlots = 16
)

// backchannelBackoff is the wait before each attempt: three attempts.
var backchannelBackoff = []time.Duration{0, 2 * time.Second, 10 * time.Second}

// checkBackchannel refuses a backchannel_logout_uri a logout token should not be
// sent to: absolute, https (the token names the person and is a bearer of
// "end this session"), a host, no fragment, no credentials. A query is kept: Open
// OnDemand's is ?logout=backchannel.
func (c *clientBlock) checkBackchannel() error {
	if c.BackchannelLogoutURI == "" {
		if c.BackchannelLogoutSessionRequired {
			return errors.New("backchannel_logout_session_required needs a backchannel_logout_uri")
		}
		return nil
	}
	u, err := url.Parse(c.BackchannelLogoutURI)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" || u.User != nil || len(c.BackchannelLogoutURI) > maxLogoutURI {
		return fmt.Errorf("backchannel_logout_uri: %q is not an absolute URI with a host, without a fragment or credentials", c.BackchannelLogoutURI)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("backchannel_logout_uri: %q: https only", c.BackchannelLogoutURI)
	}
	return nil
}

// logoutToken is the token of section 2.4 for one client and session: no nonce
// (section 2.4 forbids it), the events member, and the sub and sid the client
// was given in that session's ID token. typ is logout+jwt (RFC 9068 style, so
// that it cannot be passed off as an ID token).
func (s *server) logoutToken(clientID, sub, sid string) (string, error) {
	if sid == "" && sub == "" {
		return "", errors.New("a logout token names a sub or a sid")
	}
	now := s.now()
	claims := map[string]any{
		"iss":    s.cfg.Issuer,
		"aud":    clientID,
		"iat":    now.Unix(),
		"exp":    now.Add(logoutTokenLife).Unix(),
		"jti":    token(),
		"events": map[string]any{backchannelEvent: map[string]any{}},
	}
	if sub != "" {
		claims["sub"] = sub
	}
	if sid != "" {
		claims["sid"] = sid
	}
	return s.cfg.signingKey.sign("logout+jwt", claims)
}

// logoutClients tells the clients of a session that ended, in the background.
// only, when not empty, limits it to that client.
func (s *server) logoutClients(sid string, rec sessionRec, only string) {
	for _, id := range rec.clients() {
		if only != "" && id != only {
			continue
		}
		cl, ok := s.cfg.client(id)
		if !ok || cl.BackchannelLogoutURI == "" {
			continue
		}
		sub := rec.Subs[id]
		select {
		case s.bcSlots <- struct{}{}:
		default:
			s.logf("backchannel: %s dropped: %d deliveries already in flight", id, cap(s.bcSlots))
			continue
		}
		s.notifyWG.Add(1)
		go func() {
			defer s.notifyWG.Done()
			defer func() { <-s.bcSlots }()
			if err := s.deliverLogout(cl, sub, sid); err != nil {
				s.logf("backchannel: %s: %v", cl.ID, err)
			}
		}()
	}
}

// deliverLogout posts the logout token to the client, up to len(backoff) times:
// again only for a network error, a 5xx or a 429 -- anything else is the
// client's answer, and asking again will not change it. A new token each
// time: a receiver that keeps the jti of a token it failed on would refuse it.
func (s *server) deliverLogout(cl *clientBlock, sub, sid string) error {
	var err error
	for i, wait := range s.backoff() {
		if i > 0 {
			time.Sleep(wait)
		}
		var retry bool
		if retry, err = s.postLogout(cl, sub, sid); err == nil || !retry {
			return err
		}
	}
	return fmt.Errorf("gave up: %w", err)
}

func (s *server) backoff() []time.Duration {
	if s.bcBackoff != nil {
		return s.bcBackoff
	}
	return backchannelBackoff
}

// postLogout is one attempt. retry says whether another could help.
func (s *server) postLogout(cl *clientBlock, sub, sid string) (retry bool, err error) {
	tok, err := s.logoutToken(cl.ID, sub, sid)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), backchannelTimeout)
	defer cancel()
	body := url.Values{"logout_token": {tok}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cl.BackchannelLogoutURI, strings.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("User-Agent", "authn-bridge")
	c := &http.Client{Timeout: backchannelTimeout}
	if s.bcClient != nil { // a test's, trusting its own certificates
		cc := *s.bcClient
		c = &cc
	}
	// No redirect, whichever client: one that answers with a redirect is
	// misconfigured, and following it would send the token somewhere it was
	// not registered.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		return true, errors.New("the client could not be reached") // the URI is not repeated: it may carry a token
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, maxBackchannelBody))
	switch {
	case res.StatusCode == http.StatusOK || res.StatusCode == http.StatusNoContent:
		return false, nil
	case res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests:
		return true, fmt.Errorf("the client answered %d", res.StatusCode)
	}
	return false, fmt.Errorf("the client answered %d", res.StatusCode)
}

// endSessionsWhere ends every session match says, with its back-channel
// logouts, and returns how many there were.
func (s *server) endSessionsWhere(match func(sessionRec) bool) int {
	var sids []string
	s.sessions.each(func(sid string, rec sessionRec) {
		if match(rec) {
			sids = append(sids, sid)
		}
	})
	n := 0
	for _, sid := range sids {
		if _, ok := s.endSession(sid); ok {
			n++
		}
	}
	return n
}

// endClientSession ends one client's part of a session -- the person took that
// application off their account page -- and tells that client only. The
// session's other clients stay in it.
func (s *server) endClientSession(sid, clientID string) {
	if sid == "" {
		return
	}
	s.sessMu.Lock()
	rec, ok := s.sessions.get(sid)
	if !ok {
		s.sessMu.Unlock()
		return
	}
	sub, there := rec.Subs[clientID]
	if !there {
		s.sessMu.Unlock()
		return
	}
	left := make(map[string]string, len(rec.Subs))
	for k, v := range rec.Subs {
		if k != clientID {
			left[k] = v
		}
	}
	rec.Subs = left
	exp, _ := s.sessionExpiry(sid)
	if len(left) == 0 {
		s.sessions.take(sid)
	} else {
		s.sessions.put(sid, rec, exp)
	}
	s.sessMu.Unlock()
	one := sessionRec{Subs: map[string]string{clientID: sub}}
	s.logoutClients(sid, one, clientID)
}
