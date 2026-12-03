// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"encoding/json"
	"testing"
)

// FuzzRegistryRows signs whatever the fuzzer decodes as a client row (so the
// MAC is right and the parser goes past it) and loads it with the loader the
// server uses. It must never panic, and a client the loader serves as active
// must pass validate: nothing the checks let through is a row the structure
// refuses.
func FuzzRegistryRows(f *testing.F) {
	for _, s := range []string{
		`{}`,
		`{"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Lab","auth":"client_secret_basic","status":"active"}`,
		`{"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Lab","auth":"none","redirect_uris":["https://app.example.org/cb"],"scopes":["openid"],"grants":["authorization_code","refresh_token"],"status":"active","review_at":1}`,
		`{"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","secret_alg":"v1","secret_hash":"x","status":"pending"}`,
		`{"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","status":"deleted","redirect_uris":[null]}`,
	} {
		f.Add([]byte(s))
	}
	km := make([]byte, 32)
	cfg := regConfig(false, "alice", "bob")
	blk := &clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}}
	if err := blk.check(cfg); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var c storedClient
		if json.Unmarshal(raw, &c) != nil {
			return
		}
		signed, err := signClientRow(km, &c)
		if err != nil {
			return
		}
		res := loadStoredClients(&clientLoad{
			Rows: map[string][]byte{c.ID: signed}, Key: km, IssuerHost: "bridge.example.org", Ceiling: blk,
		})
		for _, lc := range res.Clients {
			if lc.Effective == clientActive {
				if err := lc.storedClient.validate(); err != nil {
					t.Fatalf("an active client the loader serves fails validate: %v\n%s", err, signed)
				}
			}
		}
	})
}
