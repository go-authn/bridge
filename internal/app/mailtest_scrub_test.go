// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A password that is not UTF-8 ends in a byte that, next to the byte the server
// sends after the echo, makes a rune: textproto's %q then prints that rune (or
// its \u escape) and not the \x escape of the password's own quoted form.
func TestMailTestHidesANonUTF8PasswordEchoedInAQuotedReply(t *testing.T) {
	const pw = "s3cret-pw-ends-\xc2"
	f := smtpOK("tls")
	f.pw = pw
	f.reject = "RCPT TO"
	f.refusal = "550 no mailbox for " + pw + "\x85 here"
	tc := startSMTP(t, f, "127.0.0.1")
	cfg, files, err := mailTestConfig(t, "127.0.0.1", fakePort(f), "", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Mail.password = pw
	var out bytes.Buffer
	err = runMailTest(context.Background(), cfg, tc, files, "alice@example.org", time.Now(), &out)
	if err == nil {
		t.Fatal("a refused RCPT succeeded")
	}
	if all := out.String() + err.Error(); strings.Contains(all, "s3cret") {
		t.Errorf("a part of the password is in the output: %q", all)
	}
}

// The same, at the text level: the quoted echo of a non-UTF-8 password whose
// neighbour completes a rune.
func TestScrubReplyHidesANonUTF8PasswordNextToARuneBuildingByte(t *testing.T) {
	m := &mailBlock{Username: "bridge", password: "s3cret-pw-ends-\xc2"}
	err := &textproto.Error{Code: 550, Msg: "no mailbox for " + m.password + "\x85 here"}
	if got := scrubReply(err.Error(), m); strings.Contains(got, "s3cret") {
		t.Errorf("scrubReply(%q) = %q", err.Error(), got)
	}
}

// A server that cuts its echo short (a line limit, a buffer) still shows the
// start of the password, or of its base64 or hex form.
func TestScrubReplyHidesATruncatedEcho(t *testing.T) {
	const pw = "s3cret-pw-long-enough"
	m := &mailBlock{Username: "bridge", password: pw}
	b64 := base64.StdEncoding.EncodeToString([]byte(pw))
	hx := hex.EncodeToString([]byte(pw))
	for _, tc := range []struct{ in, leak string }{
		{"535 got " + pw[:12], "s3cret"},
		{"535 got " + b64[:14], b64[:8]},
		{"535 got " + hx[:16], hx[:8]},
		{"535 got " + pw[7:], "pw-long"},
	} {
		if got := scrubReply(tc.in, m); strings.Contains(got, tc.leak) {
			t.Errorf("scrubReply(%q) = %q still shows %q", tc.in, got, tc.leak)
		}
	}
}

// A reply the server wraps over lines (RFC 5321 4.2.1 continuation lines carry
// the code again) splits the echo in two.
func TestScrubReplyHidesAnEchoSplitOverLines(t *testing.T) {
	const pw = "s3cret-pw-long-enough"
	m := &mailBlock{Username: "bridge", password: pw}
	b64 := base64.StdEncoding.EncodeToString([]byte(pw))
	for _, in := range []string{
		"535-got " + pw[:10] + "\r\n535 " + pw[10:],
		"535-got " + pw[:10] + "\n" + pw[10:],
		"535-got " + b64[:12] + "\r\n535-" + b64[12:],
	} {
		got := scrubReply(in, m)
		for _, leak := range []string{"s3cret", "pw-long", "enough", b64[:8], b64[12:20]} {
			if strings.Contains(got, leak) {
				t.Errorf("scrubReply(%q) = %q still shows %q", in, got, leak)
			}
		}
	}
}

// The user name is a secret of the same kind as the password: its base64 and
// hex forms are echoed back by a server that logs the AUTH it received.
func TestScrubReplyHidesTheUserNameEncoded(t *testing.T) {
	const user = "bridge-user"
	m := &mailBlock{Username: user, password: "pw-x-y-z-1"}
	for _, enc := range []string{
		hex.EncodeToString([]byte(user)),
		strings.ToUpper(hex.EncodeToString([]byte(user))),
		base64.StdEncoding.EncodeToString([]byte(user)),
		base64.RawStdEncoding.EncodeToString([]byte(user)),
		base64.URLEncoding.EncodeToString([]byte(user)),
		base64.RawURLEncoding.EncodeToString([]byte(user)),
	} {
		if got, want := scrubReply("535 user "+enc+" unknown", m), "535 user *** unknown"; got != want {
			t.Errorf("scrubReply of %q = %q, want %q", enc, got, want)
		}
	}
}

// A line break followed by a reply code is dropped to join a wrapped echo; that
// must not eat the bytes of a secret that itself looks like a reply code.
func TestScrubReplyKeepsHidingASecretThatLooksLikeAReplyCodeAfterALineBreak(t *testing.T) {
	m := &mailBlock{Username: "123-4567", password: "123-456-789"}
	for _, in := range []string{"535-unknown user\n123-4567", "535-bad\n123-456-789"} {
		got := scrubReply(in, m)
		if strings.Contains(got, "123-") || strings.Contains(got, "4567") || strings.Contains(got, "789") {
			t.Errorf("scrubReply(%q) = %q leaks", in, got)
		}
	}
}

// A server may fold the case of what it echoes.
func TestScrubReplyHidesAnEchoWhoseCaseWasChanged(t *testing.T) {
	m := &mailBlock{Username: "Alice.Admin@Example.org", password: "Tr0ub4dor&3-horse"}
	for _, in := range []string{
		"550 no user alice.admin@example.org here",
		"535 bad TR0UB4DOR&3-HORSE here",
	} {
		got := scrubReply(in, m)
		if strings.Contains(strings.ToLower(got), "alice.admin") || strings.Contains(strings.ToLower(got), "tr0ub4dor") {
			t.Errorf("scrubReply(%q) = %q leaks", in, got)
		}
	}
}

// A base64 echo of a secret that follows one or two other bytes is not aligned
// as the base64 of the secret alone.
func TestScrubReplyHidesBase64OfASecretAtEveryAlignment(t *testing.T) {
	const pw = "s3cret-pw-ends-here"
	m := &mailBlock{Username: "bridge", password: pw}
	for _, pre := range []string{"x", "xy", "xyz"} {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			e := enc.EncodeToString([]byte(pre + pw))
			got := scrubReply("535 echo "+e+" end", m)
			// what is left of the encoded password must be shorter than a partial echo
			if strings.Contains(got, e[4:len(e)-4]) {
				t.Errorf("scrubReply left the base64 of %q+pw in %q", pre, got)
			}
		}
	}
}

// Separated hex, percent and backslash-x dumps of a secret.
func TestScrubReplyHidesSeparatedAndPercentEncodedEchoes(t *testing.T) {
	const pw = "s3cret-pw-ends-here"
	m := &mailBlock{Username: "bridge", password: pw}
	var sp, co, pc, bx []string
	for _, c := range []byte(pw) {
		h := hex.EncodeToString([]byte{c})
		sp, co, pc, bx = append(sp, h), append(co, h), append(pc, "%"+h), append(bx, "\\x"+h)
	}
	for _, e := range []string{strings.Join(sp, " "), strings.Join(co, ":"), strings.Join(pc, ""), strings.Join(bx, "")} {
		got := scrubReply("535 echo "+e+" end", m)
		// The separator next to the echo may go with it; no byte pair may stay.
		if !strings.Contains(got, "***") || strings.ContainsAny(strings.TrimPrefix(got, "535 echo"), "0123456789%\\:") {
			t.Errorf("scrubReply of %q = %q", e, got)
		}
	}
}

// A URL encoder escapes only the bytes that need it, so the echo is not the
// all-bytes %xx form.
func TestScrubReplyHidesAURLEncodedSecretThatEscapesOnlySomeBytes(t *testing.T) {
	const pw = "p@ss:w0rd!x#y"
	m := &mailBlock{Username: "bridge", password: pw}
	for _, e := range []string{url.QueryEscape(pw), url.PathEscape(pw)} {
		got := scrubReply("535 echo "+e+" end", m)
		if strings.Contains(got, "w0rd") || strings.Contains(got, "%40ss") || !strings.Contains(got, "***") {
			t.Errorf("scrubReply of %q = %q", e, got)
		}
	}
}
