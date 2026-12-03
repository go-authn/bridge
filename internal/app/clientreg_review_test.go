package app

// Regression tests for the review of go-authn/bridge#144 (two reviews, with
// reproducers). Each one fails on the code the review was written against.

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ---- scopes ----

func postToken(t *testing.T, f *fixture, form url.Values) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", f.s.cfg.Issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("fileshare-ssf", "an-ssf-receiver-secret-long-enough")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	return res.StatusCode, body
}

func TestClientCredentialsHonourTheScopesList(t *testing.T) {
	f := ssfFixture(t)
	cl, ok := f.s.cfg.client("fileshare-ssf")
	if !ok {
		t.Fatal("no client")
	}
	ask := url.Values{"grant_type": {"client_credentials"}, "scope": {"ssf"}}

	cl.Scopes = []string{"openid"}
	if code, body := postToken(t, f, ask); code != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Errorf("scopes = [openid], scope=ssf: %d %v", code, body)
	}
	// Asked for nothing, the default is clipped to the list: nothing is left.
	if code, body := postToken(t, f, url.Values{"grant_type": {"client_credentials"}}); code != http.StatusBadRequest || body["error"] != "invalid_scope" {
		t.Errorf("scopes = [openid], no scope: %d %v", code, body)
	}
	// The control: a list that holds ssf changes nothing.
	cl.Scopes = []string{"openid", "ssf"}
	if code, body := postToken(t, f, ask); code != http.StatusOK || body["scope"] != "ssf" {
		t.Errorf("scopes = [openid ssf], scope=ssf: %d %v", code, body)
	}
	if code, body := postToken(t, f, url.Values{"grant_type": {"client_credentials"}}); code != http.StatusOK || body["scope"] != "ssf" {
		t.Errorf("scopes = [openid ssf], no scope: %d %v", code, body)
	}
	cl.Scopes = nil // no list: as before the field existed
	if code, body := postToken(t, f, ask); code != http.StatusOK {
		t.Errorf("no list: %d %v", code, body)
	}
}

func TestClipScopesNeverWidens(t *testing.T) {
	c := &clientBlock{}
	g := []string{"openid", "groups", "profile"}
	if got := c.clipScopes(g); len(got) != 3 {
		t.Errorf("no list: %v", got)
	}
	c.Scopes = []string{"profile", "email", "openid"}
	if got := c.clipScopes(g); strings.Join(got, " ") != "openid profile" {
		t.Errorf("a list that holds two of three, and one more: %v", got)
	}
	c.Scopes = []string{"email"}
	if got := c.clipScopes(g); len(got) != 0 {
		t.Errorf("no overlap: %v", got)
	}
}

// A grant made before the list was written does not outlive it.
func TestARefreshIsNarrowedByTheCurrentScopesList(t *testing.T) {
	for _, tc := range []struct {
		name  string
		list  []string
		scope string // "" = the refresh is refused
	}{
		{"narrowed to one scope", []string{"openid"}, "openid"},
		{"narrowed to two", []string{"openid", "profile", "email"}, "openid profile"},
		{"no overlap left", []string{"email"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, cfg := deviceFixture(t)
			cfg.Scopes = []string{"openid", "groups", "profile"}
			da, err := cfg.DeviceAuth(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			f.approve(newBrowser(t), da.VerificationURIComplete, true, alice)
			tok, err := cfg.DeviceAccessToken(t.Context(), da)
			if err != nil {
				t.Fatal(err)
			}
			cl, _ := f.s.cfg.client("rclone")
			cl.Scopes = tc.list // the operator narrows the client
			stale := *tok
			stale.Expiry = time.Now().Add(-time.Minute)
			fresh, err := cfg.TokenSource(t.Context(), &stale).Token()
			if tc.scope == "" {
				if err == nil {
					t.Fatalf("a refresh was served for a grant the client may no longer hold: scope %v", fresh.Extra("scope"))
				}
				// Refused BEFORE the token is spent: once the operator widens the
				// list again, the same refresh token still works.
				cl.Scopes = []string{"openid", "groups", "profile"}
				again := *tok
				again.Expiry = time.Now().Add(-time.Minute)
				if _, err := cfg.TokenSource(t.Context(), &again).Token(); err != nil {
					t.Errorf("the refused refresh spent the token: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused, though the list still holds %v: %v", tc.list, err)
			}
			if got, _ := fresh.Extra("scope").(string); got != tc.scope {
				t.Errorf("scope %q, want %q", got, tc.scope)
			}
		})
	}
}

// ---- the stored row ----

func rbFile(t *testing.T, km []byte, gen uint64, rows map[string][]byte) *registryState {
	t.Helper()
	raw, err := signRegistryFile(km, gen, rows)
	if err != nil {
		t.Fatal(err)
	}
	var st registryState
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	return &st
}

// A restored backup is not accepted just because the file beside the salt is gone.
func TestRollbackWithoutTheFileIsSeen(t *testing.T) {
	km := testKm(t)
	old := rowsOf(t, km, goodClient(idA))
	res := loadIn(t, km, old, 2, nil)
	if !res.RolledBack || res.UpdateFile || !strings.Contains(res.Why, "file is missing") {
		t.Fatalf("generation 2 with no file: RolledBack=%v UpdateFile=%v %q", res.RolledBack, res.UpdateFile, res.Why)
	}
	if c := res.byID(idA); c == nil || c.Effective != clientPending {
		t.Errorf("%+v", c)
	}
	// No absent file is legitimate, generation 1 included (round 2, N2): the file
	// is written at generation 0 when the registry is created.
	if res := loadIn(t, km, old, 1, nil); !res.RolledBack || res.UpdateFile {
		t.Errorf("generation 1: %+v", res)
	}
	// Rows with no registry row and no file at all.
	res = loadStoredClients(&clientLoad{Rows: old, Key: km, Ceiling: ceilingForTest(t)})
	if !res.RolledBack {
		t.Error("client rows with no registry row and no file went unseen")
	}
}

// Only a database exactly one write ahead of the file is a crash.
func TestOnlyOneGenerationAheadIsACrash(t *testing.T) {
	km := testKm(t)
	rows := rowsOf(t, km, goodClient(idA))
	file := rbFile(t, km, 3, rows)
	if res := loadIn(t, km, rows, 4, file); res.RolledBack || !res.UpdateFile {
		t.Errorf("one ahead: %+v", res)
	}
	for _, gen := range []uint64{5, 900} {
		res := loadIn(t, km, rows, gen, file)
		if !res.RolledBack || res.UpdateFile || !strings.Contains(res.Why, "more than one write apart") {
			t.Errorf("file 3, database %d: RolledBack=%v UpdateFile=%v %q", gen, res.RolledBack, res.UpdateFile, res.Why)
		}
	}
}

// One junk row, written by somebody with no key, turns off no client.
func TestOneJunkRowTurnsOffNobody(t *testing.T) {
	km := testKm(t)
	rows := rowsOf(t, km, goodClient(idA), goodClient(idB))
	meta, _ := signRegistryMeta(km, 5, rows)
	file := rbFile(t, km, 5, rows)
	for name, junk := range map[string][]byte{
		"empty object": []byte(`{}`),
		"not json":     []byte(`x`),
		"empty":        nil,
		"huge":         []byte(`{"mac":"x","pad":"` + strings.Repeat("a", 2*maxClientRowBytes) + `"}`),
	} {
		t.Run(name, func(t *testing.T) {
			in := map[string][]byte{"junk": junk, idA: rows[idA], idB: rows[idB]}
			res := loadStoredClients(&clientLoad{Rows: in, Meta: meta, File: file, Key: km, IssuerHost: "idp.example.org", Ceiling: ceilingForTest(t)})
			if res.RolledBack {
				t.Fatalf("rolled back: %s", res.Why)
			}
			if len(res.Clients) != 2 {
				t.Fatalf("%d clients", len(res.Clients))
			}
			for _, c := range res.Clients {
				if c.Effective != clientActive {
					t.Errorf("%s is %s", c.ID, c.Effective)
				}
			}
			if len(res.Quarantined) != 1 || res.Quarantined[0].Key != `"junk"` {
				t.Errorf("the bad row is not named: %+v", res.Quarantined)
			}
		})
	}
	// The digest is of the rows that hold a MAC: a replay is still seen.
	if res := loadStoredClients(&clientLoad{Rows: map[string][]byte{idA: rows[idA]}, Meta: meta, File: file, Key: km, Ceiling: ceilingForTest(t)}); !res.RolledBack {
		t.Error("a removed row went unseen")
	}
}

func TestTheMACTextHasOneSpelling(t *testing.T) {
	km := testKm(t)
	rows := rowsOf(t, km, goodClient(idA), goodClient(idB))
	meta, _ := signRegistryMeta(km, 5, rows)
	file := rbFile(t, km, 5, rows)
	raw := string(rows[idA])
	at := strings.LastIndex(raw, macMemberPrefix) + len(macMemberPrefix)
	mac := raw[at : len(raw)-2]
	if len(mac) != macTextLen {
		t.Fatalf("%d", len(mac))
	}
	// The last character of 43 carries two unused bits: a lax decoder reads
	// both spellings as the same 32 bytes.
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alpha, mac[len(mac)-1])
	alt := mac[:len(mac)-1] + string(alpha[last^1])
	lax, _ := base64.RawURLEncoding.DecodeString(alt)
	good, _ := base64.RawURLEncoding.DecodeString(mac)
	if string(lax) != string(good) {
		t.Fatal("the control does not hold: the lax decoding differs")
	}
	spellings := map[string]string{
		"last character": raw[:at] + alt + `"}`,
		"a newline":      raw[:at+10] + "\n" + raw[at+10:],
		"padding":        raw[:at] + mac + `="}`,
	}
	if std := strings.NewReplacer("-", "+", "_", "/").Replace(mac); std != mac {
		spellings["std alphabet"] = raw[:at] + std + `"}`
	}
	for name, spelled := range spellings {
		in := map[string][]byte{idA: []byte(spelled), idB: rows[idB]}
		res := loadStoredClients(&clientLoad{Rows: in, Meta: meta, File: file, Key: km, IssuerHost: "idp.example.org", Ceiling: ceilingForTest(t)})
		if len(res.Quarantined) != 1 || res.Quarantined[0].Key != `"`+idA+`"` || res.byID(idA) != nil || res.byID(idB) == nil {
			// (The registry alarm is up as well: a row the registry recorded is
			// gone from it. That is the intended fail-closed, not asserted here.)
			t.Errorf("%s: %+v", name, res.Quarantined)
		}
	}
}

// The MAC covers the bytes: a different spelling of the same JSON is another row.
func TestTheMACCoversTheStoredBytes(t *testing.T) {
	km := testKm(t)
	raw := rowsOf(t, km, goodClient(idA))[idA]
	// "name" written with an escape, the same JSON value.
	respelled := []byte(strings.Replace(string(raw), `"name":"Lab notebook"`, "\"name\":\"Lab\\u0020notebook\"", 1))
	if string(respelled) == string(raw) {
		t.Fatal("the control did not change the bytes")
	}
	if err := verifyRow(km, clientRowKind, idA, respelled); err == nil {
		t.Error("another spelling of the same JSON verified")
	}
	if err := verifyRow(km, clientRowKind, idA, raw); err != nil {
		t.Errorf("the row itself: %v", err)
	}
}

// A shadowed duplicate name does not move the MAC any more: the bytes do.
func TestADuplicateNameIsRefused(t *testing.T) {
	km := testKm(t)
	raw := rowsOf(t, km, goodClient(idA))[idA]
	dup := append([]byte(`{"redirect_uris":["https://evil.example/cb"],"status":"disabled",`), raw[1:]...)
	if err := verifyRow(km, clientRowKind, idA, dup); err == nil {
		t.Error("a row with a shadowed duplicate verified")
	}
	// Correctly signed, but repeating a name: the loader refuses it, and says why.
	signed := func(body string) []byte {
		return append([]byte(body), macMemberPrefix+base64.RawURLEncoding.EncodeToString(rowMAC(km, clientRowKind, idA, []byte(body)))+`"}`...)
	}
	good := string(raw[:len(raw)-macMemberLen])
	for name, body := range map[string]string{
		"top level": good + `,"status":"disabled"`,
		"by case":   good + `,"STATUS":"disabled"`,
		"by escape": good + ",\"st\\u0061tus\":\"disabled\"",
		"nested":    strings.Replace(good, `"jwks"`, `"jwks"`, 1) + `,"x":{"a":1,"a":2}`,
	} {
		res := loadStoredClients(&clientLoad{Rows: map[string][]byte{idA: signed(body)}, Key: km, Ceiling: ceilingForTest(t)})
		if len(res.Quarantined) != 1 || len(res.Clients) != 0 {
			t.Errorf("%s: %+v", name, res)
		}
	}
	if err := strictDecode([]byte(`{"a":1,"a":2}`), &struct {
		A int `json:"a"`
	}{}); err == nil {
		t.Error("strictDecode accepted a repeated name")
	}
	if err := strictDecode([]byte(`{"a":[{"b":1,"b":2}]}`), &map[string]any{}); err == nil {
		t.Error("strictDecode accepted a repeated name in an array")
	}
	if err := strictDecode([]byte(`{"a":1} {"a":2}`), &map[string]any{}); err == nil {
		t.Error("strictDecode accepted data after the value")
	}
}

// The cap comes before the parse, and the row count is bounded.
func TestTheRegistryIsBoundedBeforeItIsParsed(t *testing.T) {
	km := testKm(t)
	big := []byte(`{"mac":"x","pad":"` + strings.Repeat("a", 8<<20) + `"}`)
	res := loadStoredClients(&clientLoad{Rows: map[string][]byte{idA: big}, Key: km, Ceiling: ceilingForTest(t)})
	if len(res.Quarantined) != 1 || !strings.Contains(res.Quarantined[0].Reason, "larger") {
		t.Errorf("%+v", res.Quarantined)
	}
	// Too many rows: nothing loads, and the alarm is up.
	rows := make(map[string][]byte, maxRegistryRows+1)
	for i := 0; i <= maxRegistryRows; i++ {
		// Only a key with the shape of a generated id counts toward the bound.
		id := make([]byte, 16)
		id[0], id[1], id[2] = byte(i), byte(i>>8), byte(i>>16)
		rows["bc-"+strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(id))] = []byte(`{}`)
	}
	if len(rows) <= maxRegistryRows {
		t.Skipf("only %d distinct keys", len(rows))
	}
	res = loadStoredClients(&clientLoad{Rows: rows, Key: km, Ceiling: ceilingForTest(t)})
	if !res.RolledBack || len(res.Clients) != 0 || len(res.Quarantined) != 0 || res.Digest != "" {
		t.Errorf("rolled back %v, %d clients, %d quarantined: %s", res.RolledBack, len(res.Clients), len(res.Quarantined), res.Why)
	}
	// Too many bytes, with few rows.
	fat := map[string][]byte{}
	for i := 0; i < maxRegistryBytes/maxClientRowBytes+2; i++ {
		fat[string(rune('a'+i%26))+strings.Repeat("x", i)] = make([]byte, maxClientRowBytes)
	}
	res = loadStoredClients(&clientLoad{Rows: fat, Key: km, Ceiling: ceilingForTest(t)})
	if !res.RolledBack || len(res.Quarantined) != 0 {
		t.Errorf("%d rows of %d bytes: %v %s", len(fat), maxClientRowBytes, res.RolledBack, res.Why)
	}
}

// A registered client has no loopback redirect: configuration-only (design 5.5).
func TestARegisteredClientHasNoLoopbackRedirect(t *testing.T) {
	km := testKm(t)
	for _, uri := range []string{"http://127.0.0.1:8080/cb", "http://[::1]:9000/cb", "http://localhost/cb"} {
		if _, err := checkRedirectURI(uri, "idp.example.org"); err == nil || !strings.Contains(err.Error(), "configuration-only") && !strings.Contains(err.Error(), "https") {
			t.Errorf("%s: %v", uri, err)
		}
		c := goodClient(idA)
		c.Auth, c.SecretAlg, c.SecretHash = "none", "", ""
		c.RedirectURIs = []string{uri}
		res := loadStoredClients(&clientLoad{Rows: rowsOf(t, km, c), Key: km, Ceiling: ceilingForTest(t)})
		if len(res.Clients) != 0 || len(res.Quarantined) != 1 {
			t.Errorf("%s: a stored public client with it loaded: %+v", uri, res)
		}
	}
}
