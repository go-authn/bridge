package app

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The provider's SP reads AES-GCM only: saml refuses AES-CBC unless
// SP.AllowCBC is set, and the provider does not set it. Unlike the test
// below, this one needs no xmlsec1, so it runs everywhere.
func TestSPDoesNotAllowCBC(t *testing.T) {
	if newFixture(t, "").s.sp.AllowCBC {
		t.Fatal("the provider's SP allows AES-CBC")
	}
}

// A signed response whose assertion is encrypted with AES-128-CBC is refused
// at the ACS, for that reason. The same builder with AES-128-GCM logs in, so
// the refusal is about the cipher and not about the response.
func TestCBCAssertionIsRefusedAtTheACS(t *testing.T) {
	f := newFixture(t, "")
	signed := func(reqID string, cbc bool, cipher string) string {
		t.Helper()
		doc, err := base64.StdEncoding.DecodeString(f.respondJudged(reqID, assertionOpts{eppn: mallory, cbc: cbc}))
		if err != nil {
			t.Fatal(err)
		}
		// The cipher asked for is the cipher sent.
		if !strings.Contains(string(doc), "#"+cipher+`"`) {
			t.Fatalf("no %s in the response:\n%s", cipher, doc)
		}
		return string(doc)
	}

	b, reqID, relay := f.begin(t)
	if who, st := f.post(t, b, relay, signed(reqID, false, "aes128-gcm")); who != mallory {
		t.Fatalf("the GCM response was not accepted: who=%q status=%d", who, st)
	}

	b, reqID, relay = f.begin(t)
	r := b.post(f.s.cfg.Issuer+"/saml/acs", url.Values{
		"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(signed(reqID, true, "aes128-cbc")))},
		"RelayState":   {relay},
	})
	defer r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d, want the CBC response refused", r.StatusCode)
	}
	const want = "an AES-CBC assertion is refused"
	if got := f.log.last(); !strings.Contains(got, want) {
		t.Fatalf("logged %q, want %q", got, want)
	}
}
