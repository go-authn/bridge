// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-authn/saml"
	"github.com/go-authn/saml/samltest"
)

// With no `idps` listed, any IdP of the federation can log people in, so two
// entity IDs of its metadata where one is the other followed by "!" are
// refused: a subject is written entity ID, "!", identifier, and the records
// kept under the two could not be told apart. An IdP unrelated to them is
// still allowed.
func TestAFederationIdPNestedInAnotherIsNotAllowed(t *testing.T) {
	f := newFixture(t, "")
	if len(f.s.cfg.SAML.IdPs) != 0 {
		t.Fatal("the fixture lists its IdPs: the test measures nothing")
	}
	nested := idpEntity + "!inner"
	fed := &samltest.Federation{Signer: f.fedKey.samltest(), IdPs: []*samltest.IdP{
		{EntityID: idpEntity, Scope: idpScope, SSO: "https://" + idpScope + "/SSO", Name: idpScope, Signer: f.idp.samltest()},
		{EntityID: nested, Scope: idpScope, SSO: "https://" + idpScope + "/SSO2", Name: "inner", Signer: f.idp.samltest()},
		{EntityID: otherIdP, Scope: "other-univ.example", SSO: "https://other-univ.example/SSO", Name: "other-univ.example", Signer: f.other.samltest()},
	}}
	b, err := fed.Metadata(24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(b) }))
	t.Cleanup(srv.Close)
	f.s.fed.URL = srv.URL
	if err := f.s.fed.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.s.fed.IdP(nested); !ok {
		t.Fatal("the metadata does not hold the nested entity ID: the test measures nothing")
	}
	for _, id := range []string{idpEntity, nested} {
		if f.s.allowedIdP(id) {
			t.Errorf("%s is allowed beside an entity ID it is nested with", id)
		}
	}
	if !f.s.allowedIdP(otherIdP) {
		t.Error("an IdP nested with none is refused")
	}
	// The local accounts' entity ID is one more of them.
	local := f.s.cfg.localEntityID()
	if !f.s.nestedInFederation(local + "!x") {
		t.Error("an entity ID that extends the local accounts' is allowed")
	}
	// A grant bought through one of the pair before is held to the same rule,
	// and a person of an unrelated IdP, or of the local accounts, is not.
	bob := &person{username: "bob@" + idpScope, idp: nested, subject: nested + "!bob"}
	if why := f.s.refused(bob); why != "institution nested with another" {
		t.Errorf("a grant bought through a nested IdP: refused for %q", why)
	}
	if why := f.s.refused(&person{username: "bob@other-univ.example", idp: otherIdP, subject: otherIdP + "!bob"}); why != "" {
		t.Errorf("a person of an unrelated IdP is refused: %s", why)
	}
	// The choose page asks once per IdP: an answer must not walk (or copy) the
	// federation's IdPs each time, whose count is not ours to bound. Once the
	// index is built, a question allocates nothing that grows with them.
	f.s.nestedInFederation(otherIdP)
	if n := testing.AllocsPerRun(50, func() { f.s.nestedInFederation(otherIdP) }); n > 2 {
		t.Errorf("nestedInFederation allocates %v times a call: it rebuilds its index", n)
	}
	if ix := f.s.nestedIdx.Load(); ix == nil || ix.md != f.s.fed.Metadata() {
		t.Error("the index is not the one of the metadata in use")
	}
	// The document passes its validUntil and no refresh succeeds: there is no
	// metadata in use, and a grant bought before stays held to the rule.
	f.s.fed.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if f.s.fed.Metadata() != nil {
		t.Fatal("the metadata is still in use after its validUntil: the test measures nothing")
	}
	if why := f.s.refused(bob); why != "institution nested with another" {
		t.Errorf("a grant bought through a nested IdP once the metadata lapsed: refused for %q", why)
	}
	// A configuration that lists its IdPs is checked when it is loaded, not here:
	// the federation's nested entry does not refuse a listed one.
	f.s.cfg.SAML.IdPs = []string{idpEntity}
	if !f.s.allowedIdP(idpEntity) {
		t.Error("a listed IdP is refused for an entry of the federation it is nested with")
	}
}

// With no federation metadata read yet, only the local accounts' entity ID can
// be nested with another: the check answers from it and does not fail.
func TestNestingWithoutFederationMetadata(t *testing.T) {
	f := newFixture(t, "")
	if len(f.s.cfg.SAML.IdPs) != 0 {
		t.Fatal("the fixture lists its IdPs: the test measures nothing")
	}
	f.s.fed = &saml.Federation{}
	if f.s.fed.Metadata() != nil {
		t.Fatal("a federation that was never refreshed holds metadata")
	}
	if f.s.nestedInFederation(idpEntity) {
		t.Error("an entity ID nested with nothing is refused")
	}
	if !f.s.nestedInFederation(f.s.cfg.localEntityID() + "!x") {
		t.Error("an entity ID that extends the local accounts' is allowed")
	}
}
