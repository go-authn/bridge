// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-hamadryad/hamadryad/cobra"
)

// mail-test sends ONE fixed mail through mailBlock.sendReply, the code the
// invitations and the notices use, and says where it stopped if it did. It
// exists so that a production SMTP setup is checked before a person needs a
// notice: `check` only reads the block.

const mailTestSubject = "authn-bridge: SMTP test"

// checkLine is the mail line of `authn-bridge check`.
func (m *mailBlock) checkLine() string {
	line := fmt.Sprintf("mail          %s:%d as %s, password read", m.Host, m.Port, m.Username)
	if m.unresolved != "" {
		line = fmt.Sprintf("mail          %s:%d as %s, credential %s: resolved only inside the service", m.Host, m.Port, m.Username, m.unresolved)
	}
	if m.TestTo != "" {
		line += ", test mail → " + m.TestTo
	}
	return line
}

func newMailTestCmd(out io.Writer, files func() []string) *cobra.Command {
	return &cobra.Command{
		Use:   "mail-test [address]",
		Short: "send one test mail through the configured SMTP server and print its reply",
		Long: `mail-test sends one plain-text mail ("` + mailTestSubject + `") through the mail block, with
the same code the invitations and notices use, and prints the SMTP server's final
reply. It fails naming the stage: dial, TLS, AUTH, MAIL/RCPT or DATA.

The recipient is the address given, exactly one bare address, or else the test_to
field of the mail block.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			arg := ""
			if len(args) == 1 {
				arg = args[0]
			}
			cfg, err := loadConfigIn(files(), false)
			if err != nil {
				return err
			}
			defer cfg.close()
			return runMailTest(cmd.Context(), cfg, nil, files(), arg, time.Now(), out)
		},
	}
}

// runMailTest is the command after the configuration is loaded. tc is the TLS
// configuration (nil: the system roots; tests pass their own).
func runMailTest(ctx context.Context, cfg *config, tc *tls.Config, files []string, arg string, now time.Time, out io.Writer) error {
	m := cfg.Mail
	if m == nil {
		return errors.New("no mail block in the configuration: there is no SMTP setup to test")
	}
	to := arg
	if to == "" {
		to = m.TestTo
	}
	if to == "" {
		return errors.New("no address: give one on the command line, or set test_to in the mail block")
	}
	to, err := mailAddr(to)
	if err != nil {
		return fmt.Errorf("address: %w", err)
	}
	reply, stage, err := m.testMail(ctx, tc, cfg.Issuer, to, now)
	if err != nil {
		if stage == "" {
			return err
		}
		return fmt.Errorf("mail-test failed at stage %s: %s", stage, err)
	}
	fmt.Fprintf(out, "mail sent to %s through %s:%d; the server replied: %s\n", to, m.Host, m.Port, reply)
	return nil
}

// testMail sends the one fixed test mail to the already validated address to,
// through sendReply: the code the CLI and the administrators' page share. On
// success it returns the server's final reply, scrubbed. On a failure from the
// SMTP session it returns the stage (dial, TLS, AUTH, MAIL/RCPT, DATA) and the
// error text, scrubbed; a message that could not be built has an empty stage.
func (m *mailBlock) testMail(ctx context.Context, tc *tls.Config, issuer, to string, now time.Time) (reply, stage string, err error) {
	body := fmt.Sprintf("This is a test of the SMTP setup of the authn-bridge at %s.\n\nSent at %s.\n", issuer, now.UTC().Format(time.RFC3339))
	msg, err := buildMessage(m.From, to, mailTestSubject, now, body)
	if err != nil {
		return "", "", err
	}
	reply, err = m.sendReply(ctx, tc, to, msg)
	if err != nil {
		stage = "unknown"
		var se *mailStageError
		if errors.As(err, &se) {
			stage = se.Stage
		}
		return "", stage, errors.New(scrubReply(err.Error(), m))
	}
	return scrubReply(reply, m), "", nil
}

// quotedInner is s as strconv.Quote writes it, without the enclosing quotes.
func quotedInner(s string) string {
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}

// minPartialEcho is the length from which a stretch of a secret's form, shown
// alone, is taken for the secret (a shorter one would hide ordinary words).
const minPartialEcho = 6

// secretForms are the ways a server can echo s: as is, quoted as net/textproto
// formats a reply (%q), in hex and in the four base64 alphabets.
func secretForms(s string) []string {
	forms := []string{
		s,
		quotedInner(s),
		hex.EncodeToString([]byte(s)),
		// What real encoders write: only the bytes that need it are escaped.
		url.QueryEscape(s),
		url.PathEscape(s),
	}
	// A hex dump with a separator, or percent / backslash-x escapes.
	for _, f := range [...]struct{ prefix, sep string }{{"", " "}, {"", ":"}, {"", "-"}, {"", ","}, {"%", ""}, {"\\x", ""}} {
		parts := make([]string, len(s))
		for i := 0; i < len(s); i++ {
			parts[i] = f.prefix + hex.EncodeToString([]byte{s[i]})
		}
		forms = append(forms, strings.Join(parts, f.sep))
	}
	// Base64 of s, as it is written when s follows 0, 1 or 2 other bytes: the
	// characters that mix the neighbour's bits with s's are left out.
	for _, enc := range [...]*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		for pad, drop := range [...]int{0, 2, 3} {
			e := enc.EncodeToString([]byte(strings.Repeat("\x00", pad) + s))
			if drop < len(e) {
				forms = append(forms, e[drop:])
			}
		}
	}
	return forms
}

// foldASCII is s with its ASCII capitals made small (the length is kept, so an
// offset in the result is an offset in s): a server can change the case of what
// it echoes.
func foldASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// scrubNeedles returns what scrubReply hides: the forms to hide whole (the AUTH
// PLAIN blob, the password, the user name) and, among them, those long enough
// for a part of them to be hidden too.
func scrubNeedles(m *mailBlock) (full, partial []string) {
	add := func(forms []string) {
		for _, f := range forms {
			if f == "" {
				continue
			}
			f = foldASCII(f)
			full = append(full, f)
			if len(f) >= 2*minPartialEcho {
				partial = append(partial, f)
			}
		}
	}
	if p := m.password; p != "" {
		add(secretForms("\x00" + m.Username + "\x00" + p))
		add(secretForms(p))
	}
	if u := m.Username; u != "" {
		add(secretForms(u))
	}
	return full, partial
}

// joinReplyLines is s without its line breaks, each with the reply code and
// separator ("535-", "535 ") that may follow it, and the offset in s of each
// byte of the result.
//
// With codes false only the line breaks go: a secret that looks like a reply
// code is then still seen whole.
func joinReplyLines(s string, codes bool) (string, []int) {
	var b strings.Builder
	at := make([]int, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || (s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n') {
			if s[i] == '\r' {
				i++
			}
			if codes && i+4 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) && (s[i+4] == '-' || s[i+4] == ' ') {
				i += 4
			}
			continue
		}
		b.WriteByte(s[i])
		at = append(at, i)
	}
	return b.String(), at
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// scrubReply makes text from a server (or an error that quotes one) safe to
// print: the password, and the base64 and hex forms a server could echo back,
// are replaced, and what is not printable ASCII (RFC 5321 4.2 textstring) is
// replaced by a space. The text is bounded.
func scrubReply(s string, m *mailBlock) string {
	// Work on a bounded input: what is cut here would be cut below anyway.
	if len(s) > 4*maxMailReply {
		s = s[:4*maxMailReply]
	}
	full, partial := scrubNeedles(m)
	// j is s without the line breaks (and the reply codes that continue a line,
	// RFC 5321 4.2.1) a server can wrap an echo with; at[k] is where j[k] is in s.
	mark := make([]bool, len(s))
	// Both views are searched: without the codes, a secret that looks like one
	// is seen whole; without them removed, the echo is seen as a wrapped one.
	for _, codes := range [...]bool{true, false} {
		j, at := joinReplyLines(s, codes)
		j = foldASCII(j)
		hide := func(a, b int) { // j[a:b]
			for k := at[a]; k <= at[b-1]; k++ {
				mark[k] = true
			}
		}
		for _, n := range full {
			for from := 0; from < len(j); {
				i := strings.Index(j[from:], n)
				if i < 0 {
					break
				}
				hide(from+i, from+i+len(n))
				from += i + len(n)
			}
		}
		// A server can cut its echo short, or the quoting of a neighbour can change
		// how the end of the secret is written: any stretch of a secret's forms that
		// is long enough to identify it is hidden too.
		for _, n := range partial {
			for i := 0; i+minPartialEcho <= len(j); i++ {
				if !strings.Contains(n, j[i:i+minPartialEcho]) {
					continue
				}
				l := minPartialEcho
				for i+l < len(j) && strings.Contains(n, j[i:i+l+1]) {
					l++
				}
				hide(i, i+l)
				i += l - 1
			}
		}
	}
	var b strings.Builder
	for k := 0; k < len(s); k++ {
		if !mark[k] {
			b.WriteByte(s[k])
			continue
		}
		b.WriteString("***")
		for k+1 < len(s) && mark[k+1] {
			k++
		}
	}
	s = b.String()
	s = strings.Map(func(r rune) rune {
		if r == '\t' || (r >= 0x20 && r < 0x7f) {
			return r
		}
		if r == '\n' {
			return ' '
		}
		return '?'
	}, s)
	if len(s) > 2*maxMailReply {
		s = s[:2*maxMailReply] + "..."
	}
	return s
}
