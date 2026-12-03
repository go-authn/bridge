// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// The MAC member has one spelling: this prefix, 43 canonical characters, and
// the closing brace.
func TestSplitMACHasOneSpelling(t *testing.T) {
	a := strings.Repeat("A", macTextLen)
	cov := `{"id":"x"`
	if c, m, err := splitMAC([]byte(cov + macMemberPrefix + a + `"}`)); err != nil || string(c) != cov || m != a {
		t.Fatalf("the control: %q %q %v", c, m, err)
	}
	for name, raw := range map[string]string{
		"another member name": cov + `,"max":"` + a + `"}`,
		"the std alphabet":    cov + macMemberPrefix + strings.Repeat("A", macTextLen-1) + "+" + `"}`,
		"unused bits set":     cov + macMemberPrefix + strings.Repeat("A", macTextLen-1) + "B" + `"}`,
		"a short text":        cov + macMemberPrefix + a[:42] + `"}`,
	} {
		if _, _, err := splitMAC([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Each refusal of verifyRow and signRow says what it refused, so that a guard
// removed is seen even where a later check refuses the same row.
func TestRowRefusalsSayWhy(t *testing.T) {
	km := testKm(t)
	if err := verifyRow(km, clientRowKind, idA, []byte(`{"id":"x"}`)); err == nil || !strings.Contains(err.Error(), "MAC is missing") {
		t.Errorf("a row with no MAC: %v", err)
	}
	// Validly signed, and too big: only its size is wrong.
	cov := []byte(`{"p":"` + strings.Repeat("a", maxClientRowBytes) + `"`)
	mac := base64.RawURLEncoding.EncodeToString(rowMAC(km, clientRowKind, idA, cov))
	big := string(cov) + macMemberPrefix + mac + `"}`
	if err := verifyRow(km, clientRowKind, idA, []byte(big)); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("a row over the bound: %v", err)
	}
	// A "mac" field that is not the last one cannot be signed.
	first := struct {
		MAC string `json:"mac"`
		X   int    `json:"x"`
	}{}
	if _, err := signRow(km, clientRowKind, idA, &first, func(m string) { first.MAC = m }); err == nil || !strings.Contains(err.Error(), "last") {
		t.Errorf("a mac field first: %v", err)
	}
	// A value that cannot be marshalled is refused for that, not for its shape.
	bad := struct {
		C   chan int `json:"c"`
		MAC string   `json:"mac"`
	}{}
	if _, err := signRow(km, clientRowKind, idA, &bad, func(m string) { bad.MAC = m }); err == nil || strings.Contains(err.Error(), "last") {
		t.Errorf("an unmarshalable value: %v", err)
	}
}

// A truncated or broken document is refused, and in bounded time: the walk
// must stop at the first token error.
func TestTheNameWalkStopsAtABrokenDocument(t *testing.T) {
	for _, raw := range []string{``, `{`, `{"a"`, `{"a":`, `{"a":1,`, `{"a":1,:}`, `[`, `[1,`, `[{"a":1`, `{"a":[1,{"b"`, `{"a":1 "b":2}`} {
		done := make(chan error, 1)
		go func() { done <- noDuplicateNames([]byte(raw)) }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%q: accepted", raw)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%q: the walk did not stop", raw)
		}
	}
}
