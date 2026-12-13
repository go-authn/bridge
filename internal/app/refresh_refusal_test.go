// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
)

// strictCutGrant is a refresh token bought before the record named anybody,
// under a strict entry that now refuses it.
func strictCutGrant(t *testing.T) (*fixture, adminv1.AdminServiceClient, *oauth2.Token) {
	t.Helper()
	f, c, _ := disableFixture(t, false)
	tok, err := f.deviceLogin(assertionOpts{eppn: bob.eppn})
	if err != nil {
		t.Fatal(err)
	}
	f.s.identities = newIdentities(f.s.now)
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: "nobody@" + idpScope, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	return f, c, tok
}

// Twenty refusals of one kept token are one line, as the refusals at the login
// are: the throttle lets one line through per window and the counter counts
// them all (TestAThrottledRefusalOfAnotherPersonIsStillCounted).
func TestTheRefusalOfAKeptRefreshTokenIsLoggedOncePerWindow(t *testing.T) {
	f, _, tok := strictCutGrant(t)
	var logs bytes.Buffer
	gLogInto(f, &logs)
	for range 20 {
		if f.refreshWorks(tok) {
			t.Fatal("a strict entry lets a grant of somebody it does not name be refreshed")
		}
	}
	if n := strings.Count(f.logs(&logs), refusalUnlinked); n != 1 {
		t.Fatalf("%d lines for 20 refusals of one token, want 1", n)
	}
}

// The refusal of a strict entry is for the client the grant is the client's:
// another client that shows the token is told what it is told without a strict
// entry, the token is spent and its family revoked, and nothing says the grant
// is of a disabled person.
func TestAWrongClientCannotTellAStrictRefusalFromAnyOther(t *testing.T) {
	f, c, tok := strictCutGrant(t)
	res, err := http.PostForm(f.s.cfg.Issuer+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.RefreshToken}, "client_id": {"plain"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "another client") {
		t.Fatalf("a wrong client is answered %d %s, want the answer of any leaked token", res.StatusCode, body)
	}
	if strings.Contains(string(body), "disabled") {
		t.Fatalf("a wrong client is told of the disabled person: %s", body)
	}
	if _, err := c.SetGuard(t.Context(), &adminv1.SetGuardRequest{Username: "nobody@" + idpScope, Guard: guardLinkedOnly}); err != nil {
		t.Fatal(err)
	}
	if f.refreshWorks(tok) {
		t.Fatal("a refresh token shown to another client still works: its family is not revoked")
	}
}
