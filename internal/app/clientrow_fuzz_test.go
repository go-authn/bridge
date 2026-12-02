// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"testing"
)

// FuzzClientRow feeds arbitrary bytes to the readers of a stored row. They
// must never panic, and a row they accept must hold the one spelling of the
// MAC: its covered bytes and its 43 characters, nothing after.
func FuzzClientRow(f *testing.F) {
	for _, s := range []string{
		``, `{}`, `{"a":1,"mac":""}`,
		`{"id":"x","mac":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
		`{"id":"x","id":"y","mac":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
		`{"Name":"a","name":"b"}`, `{"a":{"b":1,"B":2}}`, `{"a":[{"x":1,"X":1}]}`,
		`{"id":"x"} {}`, `[1,2`, "\x00\xff",
	} {
		f.Add([]byte(s))
	}
	km := make([]byte, 32)
	f.Fuzz(func(t *testing.T, raw []byte) {
		covered, mac, err := splitMAC(raw)
		if err == nil {
			if len(mac) != macTextLen || !bytes.Equal(raw, append(append(append([]byte{}, covered...), macMemberPrefix...), []byte(mac+`"}`)...)) {
				t.Fatalf("splitMAC accepted %q as %q + %q", raw, covered, mac)
			}
		}
		_ = verifyRow(km, "client", "bc-aaaaaaaaaaaaaaaaaaaaaaaaaa", raw)
		var c storedClient
		_ = strictDecode(raw, &c)
		_ = noDuplicateNames(raw)
	})
}
