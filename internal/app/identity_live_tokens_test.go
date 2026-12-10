package app

import (
	"testing"

	adminv1 "github.com/go-authn/bridge/proto/bridge/admin/v1"
)

// Behavioural, written against the API that existed before the guard modes
// (DisablePerson with no mode): a person disabled by username while her
// tokens are live cannot come back through an identifier the record holds
// under no username. Fails before the guard, passes with it.
func TestADisabledPersonCannotReturnThroughAnOpaqueIdentifier(t *testing.T) {
	f, c, _ := disableFixture(t, false)
	for _, o := range []assertionOpts{alice, {eptid: "opaque-alice"}, bob} {
		if _, err := f.deviceLogin(o); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.DisablePerson(t.Context(), &adminv1.DisablePersonRequest{Username: alice.eppn, Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	runOutcomes(t, f, []outcomeCase{
		{"eptid seen before in a row of its own", assertionOpts{eptid: "opaque-alice"}, outRefused},
		{"a persistent NameID never seen", assertionOpts{nameID: persistentNameID(f, "opaque-alice-2")}, outRefused},
		{"control: bob", bob, outIn},
	})
}
