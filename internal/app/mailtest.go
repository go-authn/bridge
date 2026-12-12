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

// scrubReply makes text from a server (or an error that quotes one) safe to
// print: the password, and the base64 and hex forms a server could echo back,
// are replaced, and what is not printable ASCII (RFC 5321 4.2 textstring) is
// replaced by a space. The text is bounded.
func scrubReply(s string, m *mailBlock) string {
	if p := m.password; p != "" {
		enc := base64.StdEncoding
		// The AUTH PLAIN blob forms come first: each ends with (or contains)
		// the form of the password alone, which would otherwise be replaced
		// first and leave the user name's part of the blob unmatched.
		blob := []byte("\x00" + m.Username + "\x00" + p)
		for _, secret := range []string{
			hex.EncodeToString(blob),
			strings.ToUpper(hex.EncodeToString(blob)),
			enc.EncodeToString(blob),
			base64.RawStdEncoding.EncodeToString(blob),
			base64.URLEncoding.EncodeToString(blob),
			base64.RawURLEncoding.EncodeToString(blob),
			p,
			// net/textproto formats a reply with %q: a password holding a quote,
			// a backslash or a control character is then printed escaped.
			quotedInner(p),
			hex.EncodeToString([]byte(p)),
			strings.ToUpper(hex.EncodeToString([]byte(p))),
			enc.EncodeToString([]byte(p)),
			base64.RawStdEncoding.EncodeToString([]byte(p)),
			base64.URLEncoding.EncodeToString([]byte(p)),
			base64.RawURLEncoding.EncodeToString([]byte(p)),
		} {
			s = strings.ReplaceAll(s, secret, "***")
		}
	}
	// The user name goes after the password: a password that contains it must
	// still be matched whole.
	if u := m.Username; u != "" {
		s = strings.ReplaceAll(s, quotedInner(u), "***")
		s = strings.ReplaceAll(s, u, "***")
	}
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
