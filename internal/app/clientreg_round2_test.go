package app

import (
	"fmt"
	"strings"
	"testing"
)

// Round 2 of the security review of slice 1 (N1 to N4).

// N1: encoding/json matches a field under Unicode simple folding (U+017F is s,
// U+212A is k), so a name that differs from another by such a letter is a
// repeated name for the decoder and not for a ToLower. A name outside ASCII is
// refused at every depth. The JSON escapes below are decoded to the real
// characters by the parser.
func TestANonASCIIMemberNameIsRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"long s":           `{"generation":1,"digest":"first","digeſt":"second","mac":"x"}`,
		"kelvin":           `{"a":{"keys":[],"Keys":[]}}`,
		"kelvin alone":     `{"Keys":[]}`,
		"long s in jwks":   `{"jwks":{"keyſ":[]}}`,
		"inside an array":  `[{"digeſt":"x"}]`,
		"literal long s":   "{\"digeſt\":\"x\"}",
		"escaped, no dupe": `{"digest":"a","digeſt":"b"}`,
	} {
		if err := noDuplicateNames([]byte(raw)); err == nil {
			t.Errorf("%s: %s was accepted", name, raw)
		}
	}
	// ASCII keeps working, and a repeat is still a repeat.
	if err := noDuplicateNames([]byte(`{"a":{"b":1},"c":[{"d":2}]}`)); err != nil {
		t.Errorf("a plain document: %v", err)
	}
	if err := noDuplicateNames([]byte(`{"Digest":1,"digest":2}`)); err == nil {
		t.Error("a case-only repeat was accepted")
	}
	// The value of a member is not a name: non-ASCII text stays valid there.
	if err := noDuplicateNames([]byte(`{"name":"Laboratoire de physique, Strasbourg: é"}`)); err != nil {
		t.Errorf("a non-ASCII value: %v", err)
	}
}

// N2: no registry file past the registry's creation is a rollback, generation 1
// included.
func TestAMissingFileIsARollbackAtEveryGeneration(t *testing.T) {
	km := testKm(t)
	rows := rowsOf(t, km, goodClient(idA))
	for _, gen := range []uint64{1, 2, 3} {
		res := loadIn(t, km, rows, gen, nil)
		if !res.RolledBack || res.UpdateFile || !strings.Contains(res.Why, "file is missing") {
			t.Errorf("generation %d with no file: RolledBack=%v UpdateFile=%v %q", gen, res.RolledBack, res.UpdateFile, res.Why)
		}
		if c := res.byID(idA); c == nil || c.Effective != clientPending {
			t.Errorf("generation %d: %+v", gen, c)
		}
	}
	// The file written at creation holds generation 0: the first mutation that
	// crashed before rewriting it leaves the database one ahead of it.
	res := loadIn(t, km, rows, 1, rbFile(t, km, 0, nil))
	if res.RolledBack || !res.UpdateFile {
		t.Errorf("file at generation 0, database at 1: %+v", res)
	}
}

// N3: junk rows whose key is not the shape of a generated id are quarantined
// without counting toward the bound, so a writer cannot turn every client off
// with a million keyless rows.
func TestKeylessRowsDoNotCountTowardTheBound(t *testing.T) {
	km := testKm(t)
	rows := rowsOf(t, km, goodClient(idA))
	meta, _ := signRegistryMeta(km, 5, rows)
	file := rbFile(t, km, 5, rows)
	for i := 0; i <= maxRegistryRows; i++ {
		rows[fmt.Sprintf("j%d", i)] = nil
	}
	res := loadStoredClients(&clientLoad{Rows: rows, Meta: meta, File: file, Key: km, IssuerHost: "idp.example.org", Ceiling: ceilingForTest(t)})
	if res.RolledBack {
		t.Fatalf("rolled back: %s", res.Why)
	}
	if c := res.byID(idA); c == nil || c.Effective != clientActive {
		t.Errorf("the one real client: %+v", c)
	}
	if len(res.Quarantined) == 0 || len(res.Quarantined) > maxQuarantineReported+1 {
		t.Errorf("%d quarantined entries reported", len(res.Quarantined))
	}
	// Rows of the right shape and no key are still bounded, and the refusal says why.
	rows = map[string][]byte{}
	for i := 0; i <= maxRegistryRows; i++ {
		id := []byte("bc-" + strings.Repeat("a", 26))
		for n, at := i, len(id)-1; n > 0; n, at = n/26, at-1 {
			id[at] = byte('a' + n%26)
		}
		rows[string(id)] = nil
	}
	res = loadStoredClients(&clientLoad{Rows: rows, Key: km, Ceiling: ceilingForTest(t)})
	if !res.RolledBack || len(res.Clients) != 0 || !strings.Contains(res.Why, "at most") {
		t.Errorf("%d rows of the right shape: RolledBack=%v %d clients %q", len(rows), res.RolledBack, len(res.Clients), res.Why)
	}
}
