// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"maps"
	"slices"
	"time"
)

// An application session is what one login at an identity provider began: the
// ID tokens of every client that person then signed in to carry its sid, and
// logout (logout.go) ends it -- the refresh tokens and access tokens bought
// under it, and, for the clients that registered a back-channel logout URI,
// their own sessions (backchannel.go).
//
// The bridge keeps no browser session of its own: a login lives in a sealed
// cookie for as long as it takes (loginseal.go). What it does keep, to know
// which clients a person is signed in to, is this record, by sid.

const (
	// maxSessions bounds the records. Past it the oldest is forgotten: its tokens
	// still end by their own lifetimes, but logout no longer reaches its clients.
	maxSessions = 100000
	// minSessionLife is how long a session is remembered at least: also how long
	// after its ID token expired a logout may still name it (RP-Initiated Logout
	// 1.0 section 2: an expired ID token is accepted for a recent session).
	minSessionLife = 24 * time.Hour
	// maxSessionClients bounds the clients one session names.
	maxSessionClients = 64
	// endedSessionLife is how long an ended sid is refused: it only has to outlast
	// a token request already in flight when the logout ran.
	endedSessionLife = time.Hour
)

// errSessionEnded is what a token request in an ended session is answered with.
var errSessionEnded = errors.New("the session was ended")

// sessionRec is one session.
type sessionRec struct {
	Username string    `json:"username,omitempty"`
	IdP      string    `json:"idp,omitempty"`
	Subject  string    `json:"subject,omitempty"`
	Cred     string    `json:"credential,omitempty"`
	Started  time.Time `json:"started"`
	// Subs is the sub each client was told, by client ID: the clients that got a
	// token in this session, and what a logout token for them names.
	Subs map[string]string `json:"subs"`
}

func (r sessionRec) clients() []string {
	ids := make([]string, 0, len(r.Subs))
	for id := range r.Subs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// noteSession records that client got a token, with sub, in who's session.
func (s *server) noteSession(client *clientBlock, who *person, sub string) {
	if who.sid == "" {
		return
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.sessionEnded(who.sid) {
		return // logout won: the record must not come back
	}
	life := max(client.refreshTTL, minSessionLife)
	expires := s.now().Add(life)
	rec, ok := s.sessions.get(who.sid)
	if !ok {
		rec = sessionRec{Username: who.username, IdP: who.idp, Subject: who.subject, Cred: who.credential,
			Started: s.now(), Subs: map[string]string{}}
	} else {
		// A copy: the stored map is read without this lock by logout.
		rec.Subs = maps.Clone(rec.Subs)
	}
	if _, there := rec.Subs[client.ID]; !there && len(rec.Subs) >= maxSessionClients {
		return
	}
	rec.Subs[client.ID] = sub
	// The session lives as long as its longest-lived client's grant.
	if old, _ := s.sessionExpiry(who.sid); old.After(expires) {
		expires = old
	}
	s.sessions.put(who.sid, rec, expires)
}

// sessionEnded says whether logout ended sid.
func (s *server) sessionEnded(sid string) bool {
	if sid == "" {
		return false
	}
	_, ended := s.endedSIDs.get(sid)
	return ended
}

// sessionExpiry is when the record under sid expires.
func (s *server) sessionExpiry(sid string) (time.Time, bool) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	e, ok := s.sessions.m[sid]
	return e.expires, ok
}

// endSession ends the session sid: its record, the refresh tokens, access tokens
// and unexchanged codes bought under it. It returns the record it ended, if
// there was one.
//
// The clients that registered a backchannel_logout_uri are told (backchannel.go).
//
// ⛔ What it cannot end: an access token is a signed statement a resource server
// checks on its own (see revokePerson), and the own sessions of a client with no
// backchannel_logout_uri.
func (s *server) endSession(sid string) (sessionRec, bool) {
	if sid == "" {
		return sessionRec{}, false
	}
	// ⛔ The end is recorded FIRST, under the lock noteSession takes, and only then
	// is anything revoked: a rotation or code exchange in flight holds its token
	// outside every store, so revokeSID cannot see it; it looks the sid up here
	// after it has stored what it made (sessionEnded), and takes that back.
	s.sessMu.Lock()
	s.endedSIDs.put(sid, struct{}{}, s.now().Add(endedSessionLife))
	rec, ok := s.sessions.take(sid)
	s.sessMu.Unlock()
	// Whether or not the record was held: the tokens carry the sid on their own.
	s.revokeSID(sid)
	if ok {
		s.logoutClients(sid, rec, "")
	}
	return rec, ok
}

// revokeSID takes back what was bought under sid.
func (s *server) revokeSID(sid string) {
	var rts, jtis, codes, families []string
	s.refresh.each(func(rt string, g *refreshGrant) {
		if g.who.sid == sid {
			rts = append(rts, rt)
			families = append(families, g.family)
		}
	})
	for _, rt := range rts {
		s.refresh.take(rt)
	}
	for _, f := range families {
		s.revokeFamily(f)
	}
	s.issued.each(func(jti string, it issuedToken) {
		if it.sid == sid {
			jtis = append(jtis, jti)
		}
	})
	for _, j := range jtis {
		s.issued.take(j)
	}
	s.codes.each(func(c string, g *grant) {
		if g.who != nil && g.who.sid == sid {
			codes = append(codes, c)
		}
	})
	for _, c := range codes {
		s.codes.take(c)
	}
}
