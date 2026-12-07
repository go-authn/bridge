// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const mailTestPassword = "s3cret-pw"

// mailTestConfig writes a configuration with a mail block pointed at host:port
// and loads it as `mail-test` does. mailExtra goes inside the block; pwRef is
// "" for the file: secret holding mailTestPassword.
func mailTestConfig(t *testing.T, host string, port int, pwRef, mailExtra string) (*config, []string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file: secrets need an owner-only access list, which a test's temp dir does not give")
	}
	f := newFixture(t, "")
	good := writeAccountsFile(t, localAccountsText())
	base, err := os.ReadFile(f.cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(t.TempDir(), "smtp.password")
	if err := os.WriteFile(pw, []byte(mailTestPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pwRef == "" {
		pwRef = "file:" + filepath.ToSlash(pw)
	}
	text := string(base) + fmt.Sprintf("local {\n accounts_file = %q\n scope = %q\n}\n", filepath.ToSlash(good), localScope) + stateExtra(t) +
		fmt.Sprintf("mail {\n host = %q\n port = %d\n security = \"tls\"\n username = \"bridge\"\n password_from = %q\n from = \"bridge@example.org\"\n%s}\n", host, port, pwRef, mailExtra)
	p := filepath.Join(t.TempDir(), "bridge.hcl")
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	files := []string{p}
	c, err := loadConfigIn(files, true)
	if err == nil {
		t.Cleanup(func() { c.close() })
	}
	return c, files, err
}

func fakePort(f *fakeSMTP) int { return f.ln.Addr().(*net.TCPAddr).Port }

// runTest runs mail-test against the fake and returns what it printed and its error.
func runMailTestAgainst(t *testing.T, f *fakeSMTP, tc *tls.Config, arg, mailExtra string) (string, error) {
	t.Helper()
	cfg, files, err := mailTestConfig(t, "127.0.0.1", fakePort(f), "", mailExtra)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = runMailTest(context.Background(), cfg, tc, files, arg, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC), &out)
	return out.String(), err
}

func TestMailTestSendsOneMailAndPrintsTheReply(t *testing.T) {
	f := smtpOK("tls")
	tc := startSMTP(t, f, "127.0.0.1")
	out, err := runMailTestAgainst(t, f, tc, "alice@example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "250 queued") || !strings.Contains(out, "alice@example.org") {
		t.Errorf("output %q does not show the recipient and the server's reply", out)
	}
	if f.mailCount() != 1 {
		t.Fatalf("%d mails, want exactly 1", f.mailCount())
	}
	raw := f.lastMail()
	if !strings.Contains(raw, "Subject: authn-bridge: SMTP test") || !strings.Contains(raw, "To: alice@example.org") {
		t.Errorf("headers:\n%s", raw)
	}
	body := f.lastBody(t)
	if !strings.Contains(body, "2026-12-07T10:00:00Z") || !strings.Contains(body, "authn-bridge at http") {
		t.Errorf("body names neither the time nor the issuer:\n%s", body)
	}
}

func TestMailTestStarttls(t *testing.T) {
	f := smtpOK("starttls")
	tc := startSMTP(t, f, "127.0.0.1")
	cfg, files, err := mailTestConfig(t, "127.0.0.1", fakePort(f), "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mail.Security = "starttls"
	var out bytes.Buffer
	if err := runMailTest(context.Background(), cfg, tc, files, "alice@example.org", time.Now(), &out); err != nil {
		t.Fatal(err)
	}
	if f.mailCount() != 1 {
		t.Errorf("%d mails", f.mailCount())
	}
}

func TestMailTestAuthRejectedNeverShowsThePassword(t *testing.T) {
	f := smtpOK("tls")
	f.pw = "another-password" // the server wants something else
	tc := startSMTP(t, f, "127.0.0.1")
	out, err := runMailTestAgainst(t, f, tc, "alice@example.org", "")
	if err == nil {
		t.Fatal("a rejected AUTH succeeded")
	}
	all := out + err.Error()
	if strings.Contains(all, mailTestPassword) {
		t.Errorf("the password is in the output: %q", all)
	}
	if !strings.Contains(err.Error(), "stage AUTH") {
		t.Errorf("error %q does not name the AUTH stage", err)
	}
	if f.mailCount() != 0 {
		t.Error("a mail was sent")
	}
}

func TestMailTestNamesEachStage(t *testing.T) {
	for _, tc := range []struct{ name, stage string }{
		{"RCPT TO", "MAIL/RCPT"}, {"MAIL FROM", "MAIL/RCPT"}, {"DATA", "DATA"}, {"END", "DATA"},
	} {
		f := smtpOK("tls")
		f.reject = tc.name
		tlsCfg := startSMTP(t, f, "127.0.0.1")
		_, err := runMailTestAgainst(t, f, tlsCfg, "alice@example.org", "")
		if err == nil || !strings.Contains(err.Error(), "stage "+tc.stage+":") {
			t.Errorf("%s refused: %v, want stage %s", tc.name, err, tc.stage)
		}
	}
	// TLS: the certificate names another host.
	f := smtpOK("tls")
	tlsCfg := startSMTP(t, f, "other.example.org")
	if _, err := runMailTestAgainst(t, f, tlsCfg, "alice@example.org", ""); err == nil || !strings.Contains(err.Error(), "stage TLS:") {
		t.Errorf("wrong certificate: %v, want stage TLS", err)
	}
	// dial: nothing listens.
	g := smtpOK("tls")
	startSMTP(t, g, "127.0.0.1")
	cfg, files, err := mailTestConfig(t, "127.0.0.1", fakePort(g), "", "")
	if err != nil {
		t.Fatal(err)
	}
	g.ln.Close()
	if err := runMailTest(context.Background(), cfg, nil, files, "alice@example.org", time.Now(), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "stage dial:") {
		t.Errorf("closed port: %v, want stage dial", err)
	}
}

// A server that refuses the greeting (RFC 5321 3.1: 554) is a dial-stage failure,
// on both ways in.
func TestMailTestRefusedGreetingIsTheDialStage(t *testing.T) {
	for _, security := range []string{"tls", "starttls"} {
		f := smtpOK(security)
		f.greet = "554 no service here"
		tc := startSMTP(t, f, "127.0.0.1")
		cfg, files, err := mailTestConfig(t, "127.0.0.1", fakePort(f), "", "")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Mail.Security = security
		err = runMailTest(context.Background(), cfg, tc, files, "alice@example.org", time.Now(), &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "stage dial:") || !strings.Contains(err.Error(), "554") {
			t.Errorf("%s: %v, want stage dial naming the 554", security, err)
		}
	}
}

// A message that cannot be written out is reported as the write failing, never
// as a success or as the reply that was not read.
func TestMailSendReportsAFailedWriteOfTheMessage(t *testing.T) {
	f := smtpOK("tls")
	f.reject = "HANGUP"
	tc := startSMTP(t, f, "127.0.0.1")
	m := f.block(t, "tls")
	big := bytes.Repeat([]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd\r\n"), 1<<17) // 8 MiB
	_, err := m.sendReply(context.Background(), tc, "alice@example.org", big)
	var se *mailStageError
	if !errors.As(err, &se) || se.Stage != stageData || !strings.Contains(err.Error(), "write") {
		t.Errorf("%v, want stage DATA naming the write", err)
	}
}

// A From that cannot be sent is refused before the server is spoken to.
func TestMailTestRefusesAnUnsendableFrom(t *testing.T) {
	f := smtpOK("tls")
	tc := startSMTP(t, f, "127.0.0.1")
	cfg, files, err := mailTestConfig(t, "127.0.0.1", fakePort(f), "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mail.From = "bridge@example.org\r\nBcc: x@example.org"
	err = runMailTest(context.Background(), cfg, tc, files, "alice@example.org", time.Now(), &bytes.Buffer{})
	if err == nil || strings.Contains(err.Error(), "stage") || f.saw("MAIL") {
		t.Errorf("%v (MAIL seen: %v), want a refusal before any session", err, f.saw("MAIL"))
	}
}

// A configuration that does not load fails the command with its own error.
func TestMailTestCommandReportsABadConfig(t *testing.T) {
	var out bytes.Buffer
	cmd := newMailTestCmd(&out, func() []string { return []string{filepath.Join(t.TempDir(), "absent.hcl")} })
	cmd.SetArgs([]string{"alice@example.org"})
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.Execute(); err == nil || strings.Contains(err.Error(), "stage") {
		t.Errorf("%v, want a configuration error", err)
	}
}

func TestMailTestRecipeQuotesEveryWordAndKeepsTheAddress(t *testing.T) {
	got, err := mailTestRecipeFor("smtp-password", []string{"/etc/b.hcl", "/srv/my dir/c.hcl"}, "o'neil@example.org")
	if err != nil {
		t.Fatal(err)
	}
	want := "sudo systemd-run --pipe --wait -p User=authn-bridge -p LoadCredentialEncrypted=smtp-password:/etc/credstore.encrypted/smtp-password /usr/local/bin/authn-bridge mail-test --config /etc/b.hcl --config '/srv/my dir/c.hcl' 'o'\\''neil@example.org'"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	rel, err := mailTestRecipeFor("c", []string{"conf.hcl"}, "")
	abs, aerr := filepath.Abs("conf.hcl")
	w, werr := shellWord(abs)
	if aerr != nil || werr != nil {
		t.Fatal(aerr, werr)
	}
	if err != nil || !strings.Contains(rel, "--config "+w) || strings.HasSuffix(rel, " ") {
		t.Errorf("a relative path must become absolute: %q, %v", rel, err)
	}
	for _, bad := range []string{"a;b\nrm", "x y", "a\x1bb"} {
		if _, err := mailTestRecipeFor(bad, nil, ""); err == nil {
			t.Errorf("credential %q accepted", bad)
		}
		if _, err := mailTestRecipeFor("c", []string{bad}, ""); err == nil {
			t.Errorf("path %q accepted", bad)
		}
	}
	if q, _ := mailTestRecipeFor("a;b$(x)", nil, ""); !strings.Contains(q, "'a;b$(x)'") {
		t.Errorf("metacharacters not quoted: %q", q)
	}
}

func TestShellWordAndRecipeRefusals(t *testing.T) {
	if w, err := shellWord(""); err != nil || w != "''" {
		t.Errorf("empty word: %q, %v", w, err)
	}
	if _, err := mailTestRecipeFor("c", nil, "a\nb@example.org"); err == nil || !strings.Contains(err.Error(), "address:") {
		t.Errorf("address with a newline: %v", err)
	}
	f := smtpOK("tls")
	startSMTP(t, f, "127.0.0.1")
	cfg, files, err := mailTestConfig(t, "127.0.0.1", fakePort(f), "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mail.unresolved = "bad\nname"
	err = runMailTest(context.Background(), cfg, nil, files, "alice@example.org", time.Now(), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "no recipe can be printed") || strings.Contains(err.Error(), "systemd-run") {
		t.Errorf("%v, want a refusal that prints no recipe", err)
	}
}

func TestScrubReplyHidesAPasswordStraddlingTheOldCut(t *testing.T) {
	m := &mailBlock{Username: "bridge", password: mailTestPassword}
	in := strings.Repeat("x", 510) + mailTestPassword
	if got := scrubReply(in, m); strings.Contains(got, "s3cr") {
		t.Errorf("part of the password shown: %q", got[500:])
	}
	for _, enc := range []*base64.Encoding{base64.URLEncoding, base64.RawURLEncoding} {
		blob := enc.EncodeToString([]byte("\x00bridge\x00" + mailTestPassword))
		if got := scrubReply("535 "+blob, m); strings.Contains(got, blob) {
			t.Errorf("URL-safe blob shown: %q", got)
		}
	}
}

func TestScrubReplyMapsANewlineToASpace(t *testing.T) {
	if got := scrubReply("250 a\nb\tc\x00d", &mailBlock{}); got != "250 a b\tc?d" {
		t.Errorf("%q", got)
	}
}

func TestMailTestRefusesBadAddresses(t *testing.T) {
	f := smtpOK("tls")
	tc := startSMTP(t, f, "127.0.0.1")
	long := strings.Repeat("a", 60) + "@" + strings.Repeat("b", 250) + ".org"
	for name, addr := range map[string]string{
		"two addresses": "a@example.org, b@example.org",
		"two, no space": "a@example.org,b@example.org",
		"crlf":          "a@example.org\r\nBcc: x@example.org",
		"lf":            "a@example.org\nRCPT TO:<x@example.org>",
		"display name":  "Alice <a@example.org>",
		"angle":         "<a@example.org>",
		"too long":      long,
		"long local":    strings.Repeat("a", 65) + "@example.org",
		"no at":         "alice",
		"non ascii":     "é@example.org",
	} {
		out, err := runMailTestAgainst(t, f, tc, addr, "")
		if err == nil || !strings.HasPrefix(err.Error(), "address: ") {
			t.Errorf("%s: %q gave %v (%q), want an address refusal", name, addr, err, out)
		}
	}
	if f.mailCount() != 0 || f.saw("MAIL") {
		t.Error("the server was spoken to for a refused address")
	}
}

func TestMailTestNeedsAMailBlock(t *testing.T) {
	g := newGuarded(t, time.Hour)
	var out bytes.Buffer
	err := runMailTest(context.Background(), g.s.cfg, nil, nil, "alice@example.org", time.Now(), &out)
	if err == nil || !strings.Contains(err.Error(), "no mail block") {
		t.Errorf("no mail block: %v", err)
	}
}

func TestMailTestSystemdCredentialOutsideAUnit(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	cfg, files, err := mailTestConfig(t, "127.0.0.1", 465, "systemd-creds:smtp-password", "")
	if err != nil {
		t.Fatal(err)
	}
	files = []string{"/etc/authn-bridge"}
	err = runMailTest(context.Background(), cfg, nil, files, "alice@example.org", time.Now(), &bytes.Buffer{})
	want := "sudo systemd-run --pipe --wait -p User=authn-bridge -p LoadCredentialEncrypted=smtp-password:/etc/credstore.encrypted/smtp-password /usr/local/bin/authn-bridge mail-test --config /etc/authn-bridge"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error %v, want the recipe %q", err, want)
	}
}

func TestMailTestToField(t *testing.T) {
	f := smtpOK("tls")
	tc := startSMTP(t, f, "127.0.0.1")
	// test_to used when there is no argument.
	if _, err := runMailTestAgainst(t, f, tc, "", " test_to = \"ops@example.org\"\n"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastMail(), "To: ops@example.org") {
		t.Errorf("test_to not used:\n%s", f.lastMail())
	}
	// The argument overrides it.
	if _, err := runMailTestAgainst(t, f, tc, "alice@example.org", " test_to = \"ops@example.org\"\n"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.lastMail(), "To: alice@example.org") || f.mailCount() != 2 {
		t.Errorf("argument did not override test_to:\n%s", f.lastMail())
	}
	// Neither: a refusal that names the field.
	if _, err := runMailTestAgainst(t, f, tc, "", ""); err == nil || !strings.Contains(err.Error(), "test_to") {
		t.Errorf("no address and no test_to: %v", err)
	}
	if f.mailCount() != 2 {
		t.Error("a mail was sent with no address")
	}
	// An invalid test_to is a configuration error, with the same validator.
	for _, bad := range []string{"a@example.org, b@example.org", "Alice <a@example.org>", "a@example.org\r\nBcc: x@example.org", strings.Repeat("a", 65) + "@example.org"} {
		_, _, err := mailTestConfig(t, "127.0.0.1", fakePort(f), "", fmt.Sprintf(" test_to = %q\n", bad))
		if err == nil || !strings.Contains(err.Error(), "test_to") {
			t.Errorf("test_to %q: %v, want a configuration error", bad, err)
		}
	}
}

func TestCheckLineShowsTestTo(t *testing.T) {
	m := &mailBlock{Host: "smtp.example.org", Port: 465, Username: "bridge", TestTo: "ops@example.org"}
	if got := m.checkLine(); !strings.HasSuffix(got, "test mail → ops@example.org") {
		t.Errorf("%q", got)
	}
	m.TestTo = ""
	if got := m.checkLine(); strings.Contains(got, "test mail") {
		t.Errorf("%q", got)
	}
}

// A server that echoes what it was sent must not get the password onto the screen.
func TestScrubReplyHidesEchoedSecrets(t *testing.T) {
	m := &mailBlock{Username: "bridge", password: mailTestPassword}
	plain := base64.StdEncoding.EncodeToString([]byte("\x00bridge\x00" + mailTestPassword))
	for _, in := range []string{
		"535 bad password " + mailTestPassword,
		"535 got " + base64.StdEncoding.EncodeToString([]byte(mailTestPassword)),
		"535 got " + plain,
		"535 got " + base64.RawStdEncoding.EncodeToString([]byte(mailTestPassword)),
	} {
		got := scrubReply(in, m)
		if strings.Contains(got, mailTestPassword) || strings.Contains(got, plain) || strings.Contains(got, base64.StdEncoding.EncodeToString([]byte(mailTestPassword))) {
			t.Errorf("scrubReply(%q) = %q", in, got)
		}
	}
	if got := scrubReply("250 ok\r\x1b[31m", m); strings.ContainsAny(got, "\r\x1b\n") {
		t.Errorf("control characters survive: %q", got)
	}
}

func FuzzMailAddr(f *testing.F) {
	for _, s := range []string{"a@example.org", "Alice <a@example.org>", "a@b.org, c@d.org", "a@b.org\r\nBcc: x@y.org", "", "@", "a@", "\"a b\"@example.org", strings.Repeat("a", 300) + "@x.org"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := mailAddr(s)
		if err != nil {
			return
		}
		// Whatever is accepted is one bare address: no control character, no
		// separator, within RFC 5321 4.5.3.1 limits, and unchanged.
		if a != s || len(s) > 254 || strings.ContainsAny(s, "\r\n <>,;\"\x00") {
			t.Fatalf("mailAddr accepted %q", s)
		}
		if at := strings.LastIndexByte(s, '@'); at < 1 || at > 64 {
			t.Fatalf("mailAddr accepted %q with a local-part of %d", s, at)
		}
		if _, err := buildMessage("bridge@example.org", s, mailTestSubject, time.Unix(0, 0), "x"); err != nil {
			t.Fatalf("an accepted address %q cannot be put in a message: %v", s, err)
		}
	})
}
