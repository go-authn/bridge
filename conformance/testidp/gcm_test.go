package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/beevik/etree"
	cj "github.com/crewjam/saml"
	"github.com/crewjam/saml/xmlenc"
	dsig "github.com/russellhaering/goxmldsig"
)

var (
	errForced = errors.New("forced")
	// errLater is what the step AFTER a forced failure returns: getting it
	// means the guard on the forced failure let the call go on.
	errLater = errors.New("a later step ran")
)

// noPanic runs f, failing the test by assertion if f panics: a refused
// input must come back as an error, never as a crash.
func noPanic[T any](t *testing.T, f func() T) (v T) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panicked instead of returning: %v", r)
		}
	}()
	return f()
}

func newRSA(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key, selfSigned(t, key.Public(), key)
}

func selfSigned(t *testing.T, pub crypto.PublicKey, priv crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// keyDescriptor publishes cert for use, its base64 folded the way
// metadata folds it, so stripSpace has something to strip.
func keyDescriptor(use string, cert *x509.Certificate) cj.KeyDescriptor {
	b64 := base64.StdEncoding.EncodeToString(cert.Raw)
	folded := "\n  " + b64[:40] + "\r\n\t" + b64[40:] + " \n"
	return cj.KeyDescriptor{Use: use, KeyInfo: cj.KeyInfo{X509Data: cj.X509Data{X509Certificates: []cj.X509Certificate{{Data: folded}}}}}
}

// open decrypts an xenc:EncryptedData the way an SP does: the RSA-OAEP
// (SHA-1) content key from xenc:EncryptedKey, then AES-128-GCM over a
// CipherValue laid out as 12-byte IV, ciphertext, 16-byte tag.
func open(t *testing.T, key *rsa.PrivateKey, ed *etree.Element) []byte {
	t.Helper()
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
	if len(sealed) < 12+16 {
		t.Fatalf("CipherValue is %d bytes", len(sealed))
	}
	plain, err := aead.Open(nil, sealed[:12], sealed[12:], nil)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func TestAES128GCMRoundTrip(t *testing.T) {
	key, cert := newRSA(t)
	plain := []byte("<saml:Assertion>hello</saml:Assertion>")
	enc := xmlenc.OAEP()
	enc.BlockCipher = aes128GCM{}
	enc.DigestMethod = &xmlenc.SHA1
	ed, err := enc.Encrypt(cert, plain, nil)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := base64.StdEncoding.DecodeString(ed.FindElement("./CipherData/CipherValue").Text())
	if len(sealed) != 12+len(plain)+16 {
		t.Fatalf("CipherValue is %d bytes, want %d", len(sealed), 12+len(plain)+16)
	}
	if got := open(t, key, ed); !bytes.Equal(got, plain) {
		t.Fatalf("round trip gave %q", got)
	}
}

func TestAES128GCMRefuses(t *testing.T) {
	c := aes128GCM{}
	if c.Algorithm() != aes128GCMAlgorithm || c.KeySize() != 16 {
		t.Fatalf("Algorithm %q, KeySize %d", c.Algorithm(), c.KeySize())
	}
	for _, key := range []interface{}{"0123456789abcdef", make([]byte, 24), make([]byte, 15)} {
		if _, err := c.Encrypt(key, []byte("x"), nil); err == nil {
			t.Errorf("Encrypt took the key %T of length %v", key, key)
		}
	}
	if _, err := c.Decrypt(make([]byte, 16), etree.NewElement("x")); err == nil {
		t.Error("Decrypt did not refuse")
	}
}

func TestAES128GCMPassesOnFailures(t *testing.T) {
	cases := map[string]func(){
		"cipher": func() {
			newCipher = func([]byte) (cipher.Block, error) { return nil, errForced }
			newGCM = func(cipher.Block) (cipher.AEAD, error) { return nil, errLater }
		},
		"gcm": func() {
			newGCM = func(b cipher.Block) (cipher.AEAD, error) {
				a, _ := cipher.NewGCM(b)
				return a, errForced
			}
			randRead = func([]byte) (int, error) { return 0, errLater }
		},
		"iv": func() {
			randRead = func([]byte) (int, error) { return 0, errForced }
		},
	}
	for name, force := range cases {
		t.Run(name, func(t *testing.T) {
			restoreSeams(t)
			force()
			err := noPanic(t, func() error {
				_, err := (aes128GCM{}).Encrypt(make([]byte, 16), []byte("x"), nil)
				return err
			})
			if !errors.Is(err, errForced) {
				t.Fatalf("err = %v, want the forced one", err)
			}
		})
	}
}

func restoreSeams(t *testing.T) {
	s, w, e, c, g, r := signEnveloped, serialize, encrypt, newCipher, newGCM, randRead
	t.Cleanup(func() { signEnveloped, serialize, encrypt, newCipher, newGCM, randRead = s, w, e, c, g, r })
}

// request is an AuthnRequest from an SP publishing kds, as crewjam's
// ServeSSO hands it to the AssertionMaker after validating it.
func request(t *testing.T, kds ...cj.KeyDescriptor) *cj.IdpAuthnRequest {
	t.Helper()
	key, cert := newRSA(t)
	meta, _ := url.Parse("https://idp.example.org/metadata")
	sso, _ := url.Parse("https://idp.example.org/sso")
	sp := &cj.SPSSODescriptor{}
	sp.KeyDescriptors = kds
	return &cj.IdpAuthnRequest{
		IDP:                     &cj.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *meta, SSOURL: *sso},
		HTTPRequest:             httptest.NewRequest("POST", sso.String(), nil),
		Request:                 cj.AuthnRequest{ID: "id-1"},
		ServiceProviderMetadata: &cj.EntityDescriptor{EntityID: "https://sp.example.org"},
		SPSSODescriptor:         sp,
		ACSEndpoint:             &cj.IndexedEndpoint{Location: "https://sp.example.org/acs"},
		Now:                     time.Now(),
	}
}

func maker(t *testing.T) gcmAssertions {
	key, cert := newRSA(t)
	return gcmAssertions{base: cj.DefaultAssertionMaker{}, key: key, cert: cert}
}

var session = &cj.Session{ID: "s", NameID: "alice", CreateTime: time.Now()}

// signedAssertion checks el is the assertion, its Signature where the
// schema puts it: right after the Issuer, not appended last.
func signedAssertion(t *testing.T, el *etree.Element) {
	t.Helper()
	if el.Tag != "Assertion" {
		t.Fatalf("got a %s, want an Assertion", el.Tag)
	}
	kids := el.ChildElements()
	if len(kids) < 3 || kids[0].Tag != "Issuer" || kids[1].Tag != "Signature" {
		t.Fatalf("Assertion children do not start Issuer, Signature")
	}
}

func TestMakeAssertionEncryptsToTheSPKey(t *testing.T) {
	spKey, spCert := newRSA(t)
	_, other := newRSA(t)
	for name, kds := range map[string][]cj.KeyDescriptor{
		"encryption key": {keyDescriptor("signing", other), keyDescriptor("encryption", spCert), keyDescriptor("", other)},
		"key of no use":  {keyDescriptor("signing", other), keyDescriptor("", spCert)},
	} {
		t.Run(name, func(t *testing.T) {
			req := request(t, kds...)
			if err := maker(t).MakeAssertion(req, session); err != nil {
				t.Fatal(err)
			}
			ea := req.AssertionEl
			if ea == nil || ea.Tag != "EncryptedAssertion" || len(ea.ChildElements()) != 1 {
				t.Fatalf("AssertionEl is not one EncryptedAssertion")
			}
			ed := ea.ChildElements()[0]
			if ed.Tag != "EncryptedData" || ed.SelectAttrValue("Type", "") != "http://www.w3.org/2001/04/xmlenc#Element" {
				t.Fatalf("EncryptedAssertion does not hold an Element EncryptedData")
			}
			doc := etree.NewDocument()
			if err := doc.ReadFromBytes(open(t, spKey, ed)); err != nil {
				t.Fatal(err)
			}
			signedAssertion(t, doc.Root())
		})
	}
}

func TestMakeAssertionSignsOnlyWithoutAnSPKey(t *testing.T) {
	restoreSeams(t)
	encrypt = func(xmlenc.RSA, interface{}, []byte, []byte) (*etree.Element, error) {
		t.Error("encrypted with no SP encryption certificate")
		return etree.NewElement("xenc:EncryptedData"), nil
	}
	_, other := newRSA(t)
	req := request(t, keyDescriptor("signing", other), cj.KeyDescriptor{Use: "encryption"})
	if err := noPanic(t, func() error { return maker(t).MakeAssertion(req, session) }); err != nil {
		t.Fatal(err)
	}
	signedAssertion(t, req.AssertionEl)
}

// failingMaker makes a whole assertion, then reports a failure: a maker
// that ignored the failure would go on to sign and encrypt it.
type failingMaker struct{}

func (failingMaker) MakeAssertion(req *cj.IdpAuthnRequest, s *cj.Session) error {
	if err := (cj.DefaultAssertionMaker{}).MakeAssertion(req, s); err != nil {
		return err
	}
	return errForced
}

func TestMakeAssertionPassesOnFailures(t *testing.T) {
	_, spCert := newRSA(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecCert := selfSigned(t, ecKey.Public(), ecKey)
	bad := cj.KeyDescriptor{Use: "encryption", KeyInfo: cj.KeyInfo{X509Data: cj.X509Data{X509Certificates: []cj.X509Certificate{{Data: "not base64!"}}}}}

	var corrupt base64.CorruptInputError
	cases := []struct {
		name  string
		kds   []cj.KeyDescriptor
		force func(*gcmAssertions)
		want  error
		as    interface{}
	}{
		{name: "base maker", kds: []cj.KeyDescriptor{keyDescriptor("encryption", spCert)},
			force: func(g *gcmAssertions) { g.base = failingMaker{} }, want: errForced},
		{name: "signing", kds: []cj.KeyDescriptor{keyDescriptor("encryption", spCert)},
			force: func(*gcmAssertions) {
				// The element comes back too, so ignoring the error would
				// go on and encrypt it.
				signEnveloped = func(_ *dsig.SigningContext, el *etree.Element) (*etree.Element, error) { return el, errForced }
			}, want: errForced},
		{name: "signature not last", kds: []cj.KeyDescriptor{keyDescriptor("encryption", spCert)},
			force: func(*gcmAssertions) {
				signEnveloped = func(_ *dsig.SigningContext, el *etree.Element) (*etree.Element, error) {
					el.CreateCharData("trailing")
					return el, nil
				}
			}},
		// The base64 error itself: the bytes decoded before the bad one
		// would fail x509 parsing too, for another reason.
		{name: "certificate base64", kds: []cj.KeyDescriptor{bad}, force: func(*gcmAssertions) {}, as: &corrupt},
		{name: "serialise", kds: []cj.KeyDescriptor{keyDescriptor("encryption", spCert)},
			force: func(*gcmAssertions) {
				serialize = func(*etree.Document) ([]byte, error) { return nil, errForced }
			}, want: errForced},
		{name: "encrypt", kds: []cj.KeyDescriptor{keyDescriptor("encryption", spCert)},
			force: func(*gcmAssertions) {
				encrypt = func(xmlenc.RSA, interface{}, []byte, []byte) (*etree.Element, error) {
					return etree.NewElement("xenc:EncryptedData"), errForced
				}
			}, want: errForced},
		{name: "non-RSA SP key", kds: []cj.KeyDescriptor{keyDescriptor("encryption", ecCert)}, force: func(*gcmAssertions) {}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			restoreSeams(t)
			g := maker(t)
			c.force(&g)
			req := request(t, c.kds...)
			err := noPanic(t, func() error { return g.MakeAssertion(req, session) })
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) || (c.as != nil && !errors.As(err, c.as)) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if req.AssertionEl != nil {
				t.Fatal("AssertionEl set on a failure")
			}
		})
	}
}

func TestEncryptionCertOfNoDescriptor(t *testing.T) {
	type result struct {
		cert *x509.Certificate
		err  error
	}
	r := noPanic(t, func() result {
		cert, err := encryptionCert(nil)
		return result{cert, err}
	})
	if cert, err := r.cert, r.err; cert != nil || err != nil {
		t.Fatalf("encryptionCert(nil) = %v, %v", cert, err)
	}
}
