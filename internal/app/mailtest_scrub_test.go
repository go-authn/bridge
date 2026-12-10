// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/textproto"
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
