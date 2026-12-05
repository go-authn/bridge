// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// A private-use redirect URI has no host, so the fingerprint that asks a person
// again when "the hosts of the redirect URIs" change has to hold its scheme:
// another scheme is another application receiving the code (RFC 8252 7.1).
func TestClientFingerprintCoversPrivateUseSchemes(t *testing.T) {
	fp := func(uris ...string) string {
		return clientFingerprint(&clientBlock{Scopes: []string{"openid"}, RedirectURIs: uris})
	}
	if fp("com.example.app:/cb") == fp("com.evil.app:/cb") {
		t.Error("a changed private-use scheme kept the fingerprint: nobody is asked again")
	}
	if fp("com.example.app:/cb") == fp() {
		t.Error("a private-use redirect adds nothing to the fingerprint")
	}
	if fp("com.example.app:/cb") != fp("COM.Example.App:/other") {
		t.Error("the path or the case of a private-use redirect changed the fingerprint")
	}
	// A web redirect and a private-use one are not interchangeable.
	if fp("https://app.example.org/cb") == fp("app.example.org:/cb") {
		t.Error("a web host and a private-use scheme of the same text share a fingerprint")
	}
	// Clients with web redirects only keep the fingerprint they had, so an
	// upgrade asks nobody again: the hash of "openid" NUL "app.example.org".
	sum := sha256.Sum256([]byte("openid\x00app.example.org"))
	if got := fp("https://app.example.org/cb"); got != hex.EncodeToString(sum[:]) {
		t.Errorf("the fingerprint of a web-only client changed: %s", got)
	}
}
