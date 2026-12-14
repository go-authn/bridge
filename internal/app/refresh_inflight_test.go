// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// atIssue runs fn the first time the token of a refresh is being made: the
// refresh token is taken from the store by then, and the new one is not yet
// stored.
func atIssue(f *fixture, fn func()) *atomic.Bool {
	var done atomic.Bool
	f.s.now = func() time.Time {
		if !done.Load() {
			pcs := make([]uintptr, 32)
			frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
			for {
				fr, more := frames.Next()
				if strings.HasSuffix(fr.Function, "(*server).issue") && done.CompareAndSwap(false, true) {
					fn()
					break
				}
				if !more {
					break
				}
			}
		}
		return time.Now()
	}
	return &done
}

// A revocation that runs while a refresh is being served must end that
// family too: the refresh token is in no store at that point, and the
// revocation by person, by institution or of everything must still reach
// what the rotation is about to store.
func TestARevocationDuringARotationEndsItsFamily(t *testing.T) {
	cases := map[string]func(s *server){
		"everything": func(s *server) {
			s.revokeMatching(func(_, _, _ string) bool { return true })
		},
		"institution": func(s *server) {
			var idp string
			s.eachRefresh(func(_ string, g *refreshGrant) { idp = g.who.idp })
			_, _ = s.revokeIdP(idp)
		},
		"client": func(s *server) {
			var id string
			s.eachRefresh(func(_ string, g *refreshGrant) { id = g.client.ID })
			s.revokeClient(id)
		},
		"person": func(s *server) {
			var u string
			s.eachRefresh(func(_ string, g *refreshGrant) { u = g.who.username })
			_, _ = s.revokePerson(u)
		},
	}
	for name, revoke := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, deviceClients)
			f.s.poll = 1e9
			ep, _ := endpoints(t.Context(), f.s.cfg.Issuer)
			cfg := &oauth2.Config{ClientID: "rclone", Endpoint: ep}
			tok := f.deviceToken("rclone", "openid")
			done := atIssue(f, func() { revoke(f.s) })
			defer func() { f.s.now = time.Now }()

			got, err := cfg.TokenSource(t.Context(), &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
			if !done.Load() {
				t.Fatal("the revocation never ran: the test did not reach the point it is about")
			}
			if err == nil {
				t.Fatalf("a refresh served during a revocation got a token (%d chars)", len(got.AccessToken))
			}
			if n := len(f.s.refresh.m); n != 0 {
				t.Errorf("%d refresh tokens are left after the revocation", n)
			}
			if n := f.s.families.count(); n != 0 {
				t.Errorf("%d families are left after the revocation", n)
			}
		})
	}
}

// A person known only by the grant being rotated is still named by it.
func TestSubjectsOfSeesAGrantBeingRotated(t *testing.T) {
	f := newFixture(t, deviceClients)
	until := time.Now().Add(time.Hour)
	f.s.refresh.put("h", &refreshGrant{family: "fam", until: until, who: &person{username: "carol@x.example", subject: "sub-carol"}}, until)
	if _, ok := f.s.takeRefresh("h"); !ok {
		t.Fatal("takeRefresh found nothing")
	}
	got := f.s.subjectsOf("carol@x.example")
	if len(got) != 1 || got[0] != "sub-carol" {
		t.Fatalf("subjectsOf = %q, want the subject of the grant being rotated", got)
	}
}

// A family whose token is being rotated is still the person's application, and
// the institution still names the person: the portal lists it, so that it can
// be ended, and the institution's people are all told.
func TestARotationIsListedAndNamed(t *testing.T) {
	f := newFixture(t, deviceClients)
	until := time.Now().Add(time.Hour)
	who := &person{username: "carol@x.example", subject: "sub-carol", idp: "https://idp.example.org"}
	f.s.refresh.put("h", &refreshGrant{family: "fam", until: until, who: who, client: &clientBlock{ID: "c"}}, until)
	f.s.families.put("fam", nil, until)
	if _, ok := f.s.takeRefresh("h"); !ok {
		t.Fatal("takeRefresh found nothing")
	}
	if got := f.s.grantsOf(who); len(got) != 1 {
		t.Errorf("grantsOf lists %d families during the rotation, want 1", len(got))
	}
	if got := f.s.peopleOf(who.idp); len(got) != 1 || got[0] != who.username {
		t.Errorf("peopleOf = %q during the rotation, want the person", got)
	}
	// The next token is stored as well: still one row for the family.
	f.s.refresh.put("n", &refreshGrant{family: "fam", until: until, who: who, client: &clientBlock{ID: "c"}}, until)
	if got := f.s.grantsOf(who); len(got) != 1 {
		t.Errorf("grantsOf lists %d rows for one family", len(got))
	}
}

// A grant whose family has ended is not an application of the person: its
// token stays in the store until it expires, and cannot be used.
func TestAnEndedFamilyIsNotListed(t *testing.T) {
	f := newFixture(t, deviceClients)
	until := time.Now().Add(time.Hour)
	who := &person{username: "carol@x.example", subject: "sub-carol", idp: "https://idp.example.org"}
	f.s.refresh.put("h", &refreshGrant{family: "gone", until: until, who: who, client: &clientBlock{ID: "c"}}, until)
	if got := f.s.grantsOf(who); len(got) != 0 {
		t.Errorf("grantsOf lists %d ended families", len(got))
	}
}

// A token taken is retired in the same step: a second request that finds it
// neither in the store nor retired would be refused without its family being
// revoked.
func TestATakenRefreshTokenIsRetiredAtOnce(t *testing.T) {
	s := &server{refresh: newTTL[*refreshGrant](time.Now), rotated: newTTL[string](time.Now)}
	until := time.Now().Add(time.Hour)
	s.refresh.put("h", &refreshGrant{family: "fam", until: until}, until)
	g, ok := s.takeRefresh("h")
	if !ok || g.family != "fam" {
		t.Fatalf("takeRefresh = %v, %v", g, ok)
	}
	if fam, ok := s.rotated.take("h"); !ok || fam != "fam" {
		t.Errorf("the taken token is not retired: rotated holds %q, %v", fam, ok)
	}
	seen := 0
	s.eachRefresh(func(rt string, g *refreshGrant) {
		if rt == "" && g.family == "fam" {
			seen++
		}
	})
	if seen != 1 {
		t.Errorf("the rotation is listed %d times, want 1", seen)
	}
	s.rotating.done(g)
	s.eachRefresh(func(string, *refreshGrant) { seen++ })
	if seen != 1 {
		t.Error("a rotation that is over is still listed")
	}
	if _, ok := s.takeRefresh("h"); ok {
		t.Error("a token was taken twice")
	}
}
