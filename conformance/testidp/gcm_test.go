package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/crewjam/saml/xmlenc"
)

// TestAES128GCMRoundTrip opens what testidp seals the way an SP does: the
// RSA-OAEP (SHA-1) key from xenc:EncryptedKey, then AES-128-GCM over a
// CipherValue laid out as 12-byte IV, ciphertext, 16-byte tag.
func TestAES128GCMRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	plain := []byte("<saml:Assertion>hello</saml:Assertion>")
	enc := xmlenc.OAEP()
	enc.BlockCipher = aes128GCM{}
	enc.DigestMethod = &xmlenc.SHA1
	ed, err := enc.Encrypt(cert, plain, nil)
	if err != nil {
		t.Fatal(err)
	}

	if m := ed.FindElement("./EncryptionMethod"); m == nil || m.SelectAttrValue("Algorithm", "") != aes128GCMAlgorithm {
		t.Fatalf("EncryptionMethod is not aes128-gcm")
	}
	ek := ed.FindElement("./KeyInfo/EncryptedKey/CipherData/CipherValue")
	cv := ed.FindElement("./CipherData/CipherValue")
	if ek == nil || cv == nil {
		t.Fatal("EncryptedKey or CipherData missing")
	}
	wrapped, err := base64.StdEncoding.DecodeString(ek.Text())
	if err != nil {
		t.Fatal(err)
	}
	cek, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, key, wrapped, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cek) != 16 {
		t.Fatalf("content key is %d bytes, want 16", len(cek))
	}
	sealed, err := base64.StdEncoding.DecodeString(cv.Text())
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != 12+len(plain)+16 {
		t.Fatalf("CipherValue is %d bytes, want %d", len(sealed), 12+len(plain)+16)
	}
	got, err := aead.Open(nil, sealed[:12], sealed[12:], nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round trip gave %q", got)
	}
}
