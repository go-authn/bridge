// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// Many requests with the same refresh token at once: the one that wins
// narrows the scopes of the grant it took while the others still read the
// grant they looked at. Run under -race, the two must not share the slice.
func TestConcurrentRefreshesDoNotShareTheGrantScopes(t *testing.T) {
	f := newFixture(t, deviceClients)
	f.s.poll = 1e9
	ep, _ := endpoints(t.Context(), f.s.cfg.Issuer)
	cfg := &oauth2.Config{ClientID: "rclone", Endpoint: ep}
	for range 20 {
		tok := f.deviceToken("rclone", "openid")
		var wg sync.WaitGroup
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = cfg.TokenSource(t.Context(), &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
			}()
		}
		wg.Wait()
	}
}

// The grant a request looked at before another took it is read unlocked, so
// the one that takes it must work on a copy. Deterministic: the grant the
// store held is the same object after the rotation as before it, field for
// field, whatever the interleaving.
func TestARotationLeavesTheGrantItTookUntouched(t *testing.T) {
	f := newFixture(t, deviceClients)
	f.s.poll = 1e9
	ep, _ := endpoints(t.Context(), f.s.cfg.Issuer)
	cfg := &oauth2.Config{ClientID: "rclone", Endpoint: ep}
	tok := f.deviceToken("rclone", "openid")

	f.s.refresh.mu.Lock()
	orig := f.s.refresh.m[hashToken(tok.RefreshToken)].v
	f.s.refresh.mu.Unlock()
	if orig == nil {
		t.Fatal("the grant is not in the store under its hash")
	}
	before := *orig
	before.scopes = append([]string(nil), orig.scopes...)

	if _, err := cfg.TokenSource(t.Context(), &oauth2.Token{RefreshToken: tok.RefreshToken}).Token(); err != nil {
		t.Fatal(err)
	}
	if !orig.lastUsed.Equal(before.lastUsed) {
		t.Errorf("the rotation wrote lastUsed of the grant it took: %v -> %v", before.lastUsed, orig.lastUsed)
	}
	if orig.client != before.client || !slices.Equal(orig.scopes, before.scopes) {
		t.Errorf("the rotation wrote the client or scopes of the grant it took")
	}
}

// A family revoked while a refresh is being served -- a logout, an operator --
// must not leave that refresh with a token: the rotation is refused, and
// what it made is taken back.
func TestARefreshWhoseFamilyEndsMidwayIssuesNothing(t *testing.T) {
	f := newFixture(t, deviceClients)
	f.s.poll = 1e9
	ep, _ := endpoints(t.Context(), f.s.cfg.Issuer)
	cfg := &oauth2.Config{ClientID: "rclone", Endpoint: ep}
	tok := f.deviceToken("rclone", "openid")

	// The family ends the first time the token is being made: after the
	// handler saw it alive, before it recorded the new access token in it.
	var done atomic.Bool
	f.s.now = func() time.Time {
		if !done.Load() {
			pcs := make([]uintptr, 32)
			frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
			for {
				fr, more := frames.Next()
				if strings.HasSuffix(fr.Function, "(*server).issue") && done.CompareAndSwap(false, true) {
					f.s.families.mu.Lock()
					clear(f.s.families.m)
					f.s.families.mu.Unlock()
					break
				}
				if !more {
					break
				}
			}
		}
		return time.Now()
	}
	defer func() { f.s.now = time.Now }()

	got, err := cfg.TokenSource(t.Context(), &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
	if !done.Load() {
		t.Fatal("the family was never ended: the test did not reach the point it is about")
	}
	if err == nil {
		t.Fatalf("a refresh whose family ended got a token (%d chars)", len(got.AccessToken))
	}
	if n := len(f.s.refresh.m); n != 0 {
		t.Errorf("%d refresh tokens are left, the rotated one among them", n)
	}
}
