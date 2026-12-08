package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// The judge skips only on xmlsec1's "key is not found"; every other failure is
// fatal and keeps stderr.
func TestClassifyXmlsec(t *testing.T) {
	exit1 := errors.New("exit status 1")

	body, notFound, fatal := classifyXmlsec("<?xml version=\"1.0\"?>\n<a/>\n", "", nil)
	if body != "<a/>" || notFound || fatal != nil {
		t.Fatalf("success: %q %v %v", body, notFound, fatal)
	}

	body, notFound, fatal = classifyXmlsec("", "func=xmlSecKeysMngrGetKey:error=45:key is not found\nError: failed", exit1)
	if body != "" || !notFound || fatal != nil {
		t.Fatalf("key is not found: %q %v %v", body, notFound, fatal)
	}

	body, notFound, fatal = classifyXmlsec("", "Error: unable to open template\n", exit1)
	if body != "" || notFound || fatal == nil {
		t.Fatalf("other failure: %q %v %v", body, notFound, fatal)
	}
	if !strings.Contains(fatal.Error(), "unable to open template") || !errors.Is(fatal, exit1) {
		t.Fatalf("fatal lost stderr or the cause: %v", fatal)
	}

	// Exit 0 with nothing on stdout is fatal, never a pass.
	for _, out := range []string{"", " \n", "<?xml version=\"1.0\"?>\n"} {
		body, notFound, fatal = classifyXmlsec(out, "warn: nothing\n", nil)
		if body != "" || notFound || fatal == nil {
			t.Fatalf("empty output %q: %q %v %v", out, body, notFound, fatal)
		}
		if !strings.Contains(fatal.Error(), "no output") || !strings.Contains(fatal.Error(), "warn: nothing") {
			t.Fatalf("empty output %q: fatal lost its reason or stderr: %v", out, fatal)
		}
	}
}

// A service provider key that is not RSA must fail the judge, not skip it.
func TestRequireRSAKey(t *testing.T) {
	rsaCert := partyKey(t, "rsa-for-requirersa").cert
	if err := requireRSAKey(rsaCert); err != nil {
		t.Fatalf("an RSA certificate was refused: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ec"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ec.PublicKey, ec)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	err = requireRSAKey(c)
	if err == nil || !strings.Contains(err.Error(), "not an RSA one") {
		t.Fatalf("an EC certificate was not refused: %v", err)
	}
}
