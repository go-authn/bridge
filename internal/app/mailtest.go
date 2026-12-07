// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// mail-test sends ONE fixed mail through mailBlock.sendReply, the code the
// invitations and the notices use, and says where it stopped if it did. It
// exists so that a production SMTP setup is checked before a person needs a
// notice: `check` only reads the block.

const (
	mailTestSubject = "authn-bridge: SMTP test"
	mailTestRecipe  = "sudo systemd-run --pipe --wait -p User=authn-bridge -p LoadCredentialEncrypted=%[1]s:/etc/credstore.encrypted/%[1]s /usr/local/bin/authn-bridge mail-test%[2]s%[3]s"
)

// shellWord quotes s for a POSIX shell, so that the recipe printed for an
// operator to paste cannot run anything but what it shows. Control characters
// (a newline would end the command) are refused.
func shellWord(s string) (string, error) {
	if s == "" {
		return "''", nil
	}
	safe := true
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' {
			return "", fmt.Errorf("%q has a control character", s)
		}
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._/@:+=,-", r)) {
			safe = false
		}
	}
	if safe {
		return s, nil
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'", nil
}

// mailTestRecipeFor is the systemd-run command that runs mail-test inside a
// unit holding the sealed credential: absolute config paths (the transient unit
// starts in /), the address when one was given, every word quoted.
func mailTestRecipeFor(credential string, files []string, addr string) (string, error) {
	cred, err := shellWord(credential)
	if err != nil {
		return "", fmt.Errorf("credential name: %w", err)
	}
	if len(files) == 0 {
		files = []string{"/etc/authn-bridge"}
	}
	var cfgs strings.Builder
	for _, f := range files {
		if !strings.HasPrefix(f, "/") { // the recipe runs on a POSIX host
			if abs, err := filepath.Abs(f); err == nil {
				f = abs
			}
		}
		w, err := shellWord(f)
		if err != nil {
			return "", fmt.Errorf("config path: %w", err)
		}
		cfgs.WriteString(" --config " + w)
	}
	a := ""
	if addr != "" {
		w, err := shellWord(addr)
		if err != nil {
			return "", fmt.Errorf("address: %w", err)
		}
		a = " " + w
	}
	return fmt.Sprintf(mailTestRecipe, cred, cfgs.String(), a), nil
}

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
			cfg, err := loadConfigIn(files(), true)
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
	if m.unresolved != "" {
		recipe, err := mailTestRecipeFor(m.unresolved, files, arg)
		if err != nil {
			return fmt.Errorf("password_from: the systemd credential exists only inside a unit, and $CREDENTIALS_DIRECTORY is not set here; no recipe can be printed: %w", err)
		}
		return fmt.Errorf("password_from: the systemd credential %q exists only inside a unit, and $CREDENTIALS_DIRECTORY is not set here; run mail-test inside one:\n  %s", m.unresolved, recipe)
	}
	body := fmt.Sprintf("This is a test of the SMTP setup of the authn-bridge at %s.\n\nSent at %s.\n", cfg.Issuer, now.UTC().Format(time.RFC3339))
	msg, err := buildMessage(m.From, to, mailTestSubject, now, body)
	if err != nil {
		return err
	}
	reply, err := m.sendReply(ctx, tc, to, msg)
	if err != nil {
		stage := "unknown"
		var se *mailStageError
		if errors.As(err, &se) {
			stage = se.Stage
		}
		return fmt.Errorf("mail-test failed at stage %s: %s", stage, scrubReply(err.Error(), m))
	}
	fmt.Fprintf(out, "mail sent to %s through %s:%d; the server replied: %s\n", to, m.Host, m.Port, scrubReply(reply, m))
	return nil
}

// scrubReply makes text from a server (or an error that quotes one) safe to
// print: the password, and the base64 forms a server could echo back, are
// replaced, and what is not printable ASCII (RFC 5321 4.2 textstring) is
// replaced by a space. The text is bounded.
func scrubReply(s string, m *mailBlock) string {
	if p := m.password; p != "" {
		enc := base64.StdEncoding
		for _, secret := range []string{
			p,
			enc.EncodeToString([]byte(p)),
			enc.EncodeToString([]byte("\x00" + m.Username + "\x00" + p)),
			base64.RawStdEncoding.EncodeToString([]byte(p)),
			base64.RawStdEncoding.EncodeToString([]byte("\x00" + m.Username + "\x00" + p)),
			base64.URLEncoding.EncodeToString([]byte(p)),
			base64.RawURLEncoding.EncodeToString([]byte(p)),
			base64.URLEncoding.EncodeToString([]byte("\x00" + m.Username + "\x00" + p)),
			base64.RawURLEncoding.EncodeToString([]byte("\x00" + m.Username + "\x00" + p)),
		} {
			s = strings.ReplaceAll(s, secret, "***")
		}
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
