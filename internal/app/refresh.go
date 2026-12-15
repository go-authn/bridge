// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// A refreshGrant is what a refresh token stands for.
//
// Refresh tokens ROTATE (RFC 9700 4.14.2): each use returns a new one and
// retires the old. A retired token presented again means two parties hold
// the same family -- the client and whoever copied it -- and there is no
// telling which is which, so the whole family is revoked, including the
// access tokens it bought.
type refreshGrant struct {
	client *clientBlock
	who    *person
	scopes []string
	// resources bound the grant (RFC 8707, from the authorization
	// request); none is the client's whole audience.
	resources []string
	family    string
	// until is the end of the family, fixed at the login: rotation does not
	// extend it. The federation is not asked again before it.
	until time.Time
	// created is when the family started and lastUsed when it last rotated, for
	// the account page. Zero in a state written before they were kept.
	created, lastUsed time.Time
}

// newRefresh starts a family, if the client has refresh tokens at all.
// It returns the refresh token and its family, or "" and "".
func (s *server) newRefresh(client *clientBlock, who *person, scopes, resources []string, jti string) (string, string) {
	if client.refreshTTL == 0 {
		return "", ""
	}
	until := s.now().Add(client.refreshTTL)
	// An IdP that said when its session ends is believed: the family ends
	// then too, if that is sooner.
	if !who.sessionEnd.IsZero() && who.sessionEnd.Before(until) {
		until = who.sessionEnd
	}
	family := token()
	rt := token()
	s.refresh.put(hashToken(rt), &refreshGrant{client: client, who: who, scopes: scopes, resources: resources, family: family, until: until, created: s.now()}, until)
	s.families.put(family, []string{jti}, until.Add(s.cfg.tokenTTL))
	// A stored client deleted or disabled while this was made: no refresh token
	// for a client that is gone (its access token is taken back by the caller's
	// own re-check or at /userinfo).
	if s.stillThere(client) != nil {
		s.refresh.take(hashToken(rt))
		s.revokeFamily(family)
		return "", ""
	}
	return rt, family
}

// rotate is the token request with grant_type refresh_token.
func (s *server) rotate(w http.ResponseWriter, r *http.Request, client *clientBlock) {
	rt := r.PostForm.Get("refresh_token")
	// RFC 6749 6: a refresh may ask for less than was granted -- a client
	// that logged in for "openid wireguard" asks for "openid" alone, and
	// gets a token for its own resource servers rather than for this
	// provider. Nothing that was not granted, and checked BEFORE the token
	// is spent, so that asking for too much does not cost the client its
	// refresh token. The refresh token itself keeps everything it had.
	asked := strings.Fields(r.PostForm.Get("scope"))
	//
	// The client's scopes list is read NOW, not when the grant was made: a
	// grant never widens (RFC 6749 6), and an operator who narrows the list
	// narrows every refresh under it.
	if peek, ok := s.refresh.get(hashToken(rt)); ok {
		allowed := client.clipScopes(peek.scopes)
		if len(allowed) == 0 {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "this client may no longer ask for the scopes of this grant")
			return
		}
		for _, sc := range asked {
			if !slices.Contains(allowed, sc) {
				tokenError(w, http.StatusBadRequest, "invalid_scope", "the refresh token was not granted "+sc)
				return
			}
		}
		// The same for a resource (RFC 8707 2.2): asking for one the grant
		// is not for must not cost the refresh token.
		if _, err := s.targetAudience(client, narrowed(allowed, asked), peek.resources, r.PostForm.Get("resource"), r.PostForm.Has("resource")); err != nil {
			tokenError(w, http.StatusBadRequest, "invalid_target", err.Error())
			return
		}
		// A strict entry refuses a grant of somebody it does not name, and
		// that is not the token's fault: refused before the token is taken,
		// it is still good when the entry ends or is set linked-only.
		//
		// Only for the client the grant was issued to: to any other the answer
		// is the one below, the same as without a strict entry (the token is
		// spent and its family revoked), or a wrong client could tell a live
		// grant of a disabled person from a bogus token.
		//
		// The same for an administrator's key that cannot be judged because the
		// FIDO metadata is not current: the service's fault, so the token is not
		// spent (a refusal of the KEY, refusalAdminKey, does spend it below).
		if why := s.grantRefused(peek.who); why == refusalAdminOutage && peek.client.ID == client.ID {
			s.logf("token: %s (%s via %s)", why, orUnnamed(peek.who.username), peek.who.idp)
			tokenError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the administrator key cannot be checked right now: try again later")
			return
		} else if why == refusalUnlinked && peek.client.ID == client.ID {
			// Every refusal is counted, as at the login; the line is throttled.
			s.counters.inc("bridge_guard_refusals_total", "unlinked")
			if s.refusalLogDue("token", peek.who, why) {
				s.logf("token: %s: %s (%s via %s)", errDisabled, why, orUnnamed(peek.who.username), peek.who.idp)
			}
			tokenError(w, http.StatusBadRequest, "invalid_grant", "access has been disabled")
			return
		}
	}
	// Kept under their hashes (state.go): what the store holds is no token.
	g, ok := s.takeRefresh(hashToken(rt))
	if ok {
		defer s.rotating.done(g)
	}
	if !ok {
		if family, reused := s.rotated.take(hashToken(rt)); reused {
			s.revokeFamily(family)
			s.logf("token: a rotated refresh token of %s was used again; its family is revoked", client.ID)
		}
		tokenError(w, http.StatusBadRequest, "invalid_grant", "the refresh token is not valid")
		return
	}
	// A copy: the grant the store held is also read, unlocked, by a request
	// that looked at it before this one took it, and this request narrows the
	// scopes and sets the client below.
	own := *g
	g = &own
	// The token was retired by takeRefresh, in the same step that took it.
	if g.client.ID != client.ID {
		// Taken above, so it is spent: a refresh token shown to the wrong
		// client is one that has leaked.
		s.revokeFamily(g.family)
		tokenError(w, http.StatusBadRequest, "invalid_grant", "the refresh token was issued to another client")
		return
	}
	// The grant that comes back from the database may hold only the client's ID
	// (state.go); from here on it holds the client as authenticated just now.
	g.client = client
	if _, alive := s.families.get(g.family); !alive {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "the refresh token was revoked")
		return
	}
	// The grant that goes on is the narrowed one: it does not come back if the
	// list is widened again. The grant is the one read and checked above, which
	// refused it when nothing of it was left; were it empty here the token would
	// carry no scope, never more.
	g.scopes = client.clipScopes(g.scopes)
	scopes := narrowed(g.scopes, asked)
	// RFC 8707 2.2: a refresh may ask for a token for one of the resources
	// the grant is for; the refresh token keeps the whole grant. Checked
	// above before the token was spent; checked again here against the
	// grant actually taken.
	aud, err := s.targetAudience(client, scopes, g.resources, r.PostForm.Get("resource"), r.PostForm.Has("resource"))
	if err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_target", err.Error())
		return
	}
	resp, jti, err := s.issue(client, g.who, scopes, "", aud)
	if err != nil {
		s.logf("token: %v", err)
		if errors.Is(err, errDisabled) {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "access has been disabled")
			return
		}
		if errors.Is(err, errClientGone) {
			tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return
		}
		if errors.Is(err, errKindRefused) {
			tokenError(w, http.StatusBadRequest, "access_denied", "this client does not take this kind of account")
			return
		}
		tokenError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	// A rotation stays in its family, with the family's end.
	next := token()
	g.lastUsed = s.now()
	s.refresh.put(hashToken(next), g, g.until)
	// A family ended since it was read above -- a logout, an operator -- is gone
	// here: nothing of this rotation stays, and no token goes out for it.
	if !s.families.update(g.family, func(j *[]string) { *j = append(*j, jti) }) {
		s.refresh.take(hashToken(next))
		s.issued.take(jti)
		tokenError(w, http.StatusBadRequest, "invalid_grant", "the refresh token was revoked")
		return
	}
	if err := s.stillAnswers(client); err != nil {
		s.logf("token: %v", err)
		s.refresh.take(hashToken(next))
		s.revokeFamily(g.family)
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	// A logout between the take above and the put could not see this family.
	if s.sessionEnded(g.who.sid) {
		s.refresh.take(hashToken(next))
		s.issued.take(jti)
		s.revokeFamily(g.family)
		tokenError(w, http.StatusBadRequest, "invalid_grant", "the session was ended")
		return
	}
	resp["refresh_token"] = next
	s.counters.inc("bridge_tokens_issued_total", "refresh_token")
	s.logf("token: refresh_token issued to %s for %s", client.ID, orUnnamed(g.who.username))
	writeJSON(w, http.StatusOK, resp)
}

// rotations are the grants of the rotations being served: a refresh token
// taken from the store and not yet replaced is in no store, and a revocation
// that scans the stores alone does not see its family.
type rotations struct {
	mu sync.Mutex
	m  map[*refreshGrant]struct{}
}

// done ends a rotation: what it made is in the stores by now, or was refused.
func (r *rotations) done(g *refreshGrant) {
	r.mu.Lock()
	delete(r.m, g)
	r.mu.Unlock()
}

// takeRefresh takes a refresh token out of the store, retires it, and
// records its rotation as being served, in ONE step under the lock that
// eachRefresh holds to read all three:
//   - retired at once, not after the new one is issued: a second request with
//     the same token, between the two, found it neither alive nor retired and
//     was refused without the family being revoked -- reuse unseen;
//   - listed as being served, so that a revocation that scans between the take
//     and the new token being stored still finds the family.
//
// The caller ends the rotation with s.rotating.done.
func (s *server) takeRefresh(hash string) (*refreshGrant, bool) {
	s.rotating.mu.Lock()
	defer s.rotating.mu.Unlock()
	g, ok := s.refresh.take(hash)
	if !ok {
		return nil, false
	}
	s.rotated.put(hash, g.family, g.until)
	if s.rotating.m == nil {
		s.rotating.m = map[*refreshGrant]struct{}{}
	}
	s.rotating.m[g] = struct{}{}
	return g, true
}

// eachRefresh calls fn for every refresh grant there is: those in the store,
// by token, and those of rotations being served, under the empty token.
func (s *server) eachRefresh(fn func(rt string, g *refreshGrant)) {
	s.rotating.mu.Lock()
	defer s.rotating.mu.Unlock()
	s.refresh.each(fn)
	for g := range s.rotating.m {
		fn("", g)
	}
}

// revokeFamily ends a family: its refresh tokens stop rotating, and the
// access tokens it bought stop working at /userinfo. It says how many of
// those were still alive.
func (s *server) revokeFamily(family string) int {
	jtis, _ := s.families.take(family)
	n := 0
	for _, j := range jtis {
		if _, ok := s.issued.take(j); ok {
			n++
		}
	}
	return n
}

// narrowed is the scopes a refresh asks for: those of the grant, or the
// subset asked (RFC 6749 6).
func narrowed(granted, asked []string) []string {
	if len(asked) == 0 {
		return granted
	}
	var out []string
	for _, sc := range asked {
		if slices.Contains(granted, sc) && !slices.Contains(out, sc) {
			out = append(out, sc)
		}
	}
	return out
}
