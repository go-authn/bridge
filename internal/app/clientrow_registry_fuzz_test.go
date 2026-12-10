// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"encoding/base64"
	"testing"
)

// fuzzRowKey is the key the fuzzed rows are stored under.
const fuzzRowKey = "bc-aaaaaaaaaaaaaaaaaaaaaaaaaa"

// signRawRow gives raw, the bytes of a row WITHOUT its MAC member (the object
// as the fuzzer wrote it, not as encoding/json would), the MAC the loader
// expects, so that the parser reads the fuzzer's own bytes: a repeated name, a
// name outside ASCII, an unknown member, data after the value. ok is false when
// raw cannot be an object with a member to add one to.
func signRawRow(km []byte, key string, raw []byte) ([]byte, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) < 3 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return nil, false
	}
	covered := raw[:len(raw)-1]
	mac := base64.RawURLEncoding.EncodeToString(rowMAC(km, clientRowKind, key, covered))
	return append(append([]byte{}, covered...), macMemberPrefix+mac+`"}`...), true
}

// loadRawRow loads one signed row the way the server does, with the registry
// row that records it (so that the row is not read as a rollback).
func loadRawRow(km []byte, blk *clientRegistrationBlock, signed []byte) *clientLoadResult {
	rows := map[string][]byte{fuzzRowKey: signed}
	meta, _ := signRegistryMeta(km, 1, rows)
	st := &registryState{Generation: 1, Digest: registryDigest(rows)}
	return loadStoredClients(&clientLoad{Rows: rows, Meta: meta, File: st, Key: km, IssuerHost: "bridge.example.org", Ceiling: blk})
}

// FuzzRegistryRows signs the fuzzer's own bytes as a client row (so the MAC is
// right and the parser goes past it) and loads it with the loader the server
// uses. It must never panic, and a client the loader serves as active must pass
// validate: nothing the checks let through is a row the structure refuses.
func FuzzRegistryRows(f *testing.F) {
	for _, s := range []string{
		`{}`,
		`{"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Lab","auth":"client_secret_basic","status":"active"}`,
		`{"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","id":"bc-bbbbbbbbbbbbbbbbbbbbbbbbbb","status":"active"}`,
		`{"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","unknown":1,"status":"active"}`,
		`{"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","status":"deleted","redirect_uris":[null]}`,
		servedRowSeed,
	} {
		f.Add([]byte(s))
	}
	km := make([]byte, 32)
	cfg := regConfig(true, "alice", "bob")
	blk := &clientRegistrationBlock{RedirectHosts: []string{"app.example.org"}}
	lenient(blk)
	if err := blk.check(cfg); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		signed, ok := signRawRow(km, fuzzRowKey, raw)
		if !ok {
			return
		}
		res := loadRawRow(km, blk, signed)
		for _, lc := range res.Clients {
			if lc.Effective == clientActive {
				if err := lc.storedClient.validate(); err != nil {
					t.Fatalf("an active client the loader serves fails validate: %v\n%s", err, signed)
				}
			}
		}
	})
}

// servedRowSeed is a row the loader serves as active (a public client within
// the ceiling, approved by a second person): the corpus starts from a row the
// target's one assertion is evaluated on.
const servedRowSeed = `{"v":1,"id":"bc-aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"Lab","status":"active","source":"portal","auth":"none","secret_prev_until":0,"redirect_uris":["https://app.example.org/cb"],"scopes":["openid"],"grant_types":["authorization_code","refresh_token"],"pkce":"required","accounts":["local","federated"],"subject":"pairwise","within_ceiling":true,"approved_by":"bob","created_by":"alice","created_at":1796308399,"created_with":null,"updated_by":"alice","updated_at":1796308399,"last_used":0,"review_at":4102444800}`
