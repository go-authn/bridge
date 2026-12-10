// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	netmail "net/mail"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-authn/secretsource"
)

// The mail block: how the bridge tells a person, through a channel that holds
// none of their passkeys, that the removal of one was requested or cancelled
// (#122). A key can always cancel a pending removal, so a thief holding one key
// can cancel the removal the owner asked for with another; only a notice the
// thief cannot reach lets the owner see it.
//
//	mail {
//	  host          = "smtp.example.org"
//	  security      = "tls"                              # "tls" (465) or "starttls" (587)
//	  username      = "authn-bridge"
//	  password_from = "systemd-creds:smtp-password"      # a secretsource reference; password_file = PATH is the deprecated alias of "file:PATH"
//	  from          = "authn-bridge@example.org"
//	}
//
// The rules are not options. TLS is always on, before anything is said that
// matters: implicit TLS, or STARTTLS that the server offers and completes (a
// server that does not is refused, never talked to in clear). The server's
// certificate is verified against the system roots. Credentials are required,
// and are sent only once TLS is up, never to localhost over cleartext either.
type mailBlock struct {
	Host     string `hcl:"host"`
	Port     int    `hcl:"port,optional"`
	Security string `hcl:"security,optional"`
	Username string `hcl:"username"`
	// PasswordFrom is a secretsource reference to the SMTP password, such as
	// "systemd-creds:smtp" or "file:/etc/authn-bridge/smtp.password". The
	// configuration never holds the secret itself (never the environment or a
	// command line either).
	PasswordFrom string `hcl:"password_from,optional"`
	// PasswordFile is the deprecated spelling of password_from = "file:PATH".
	PasswordFile string `hcl:"password_file,optional"`
	From         string `hcl:"from"`
	// TestTo is where `authn-bridge mail-test` sends when it is given no
	// address: one bare address, validated like the one on the command line.
	TestTo string `hcl:"test_to,optional"`
	// Window is the least time between two mails to one account: notices that
	// arrive within it are collapsed into one digest. Default 10m, 1m to 24h.
	Window string `hcl:"window,optional"`

	password string
	window   time.Duration
	// outside is set for `authn-bridge check`, which runs outside the unit;
	// unresolved is then the name of the systemd credential it could not read.
	outside    bool
	unresolved string
}

const (
	defaultMailWindow = 10 * time.Minute
	maxMailPassword   = 4 << 10
	mailTimeout       = 30 * time.Second
)

func (m *mailBlock) check() error {
	if m.Host == "" || strings.ContainsAny(m.Host, " /\\@\t\r\n") {
		return fmt.Errorf("host %q: a host name", m.Host)
	}
	switch m.Security {
	case "":
		m.Security = "tls"
	case "tls", "starttls":
	default:
		return fmt.Errorf("security %q: \"tls\" (implicit TLS) or \"starttls\"; mail without TLS is not an option", m.Security)
	}
	if m.Port == 0 {
		m.Port = 465
		if m.Security == "starttls" {
			m.Port = 587
		}
	}
	if m.Port < 1 || m.Port > 65535 {
		return fmt.Errorf("port %d is not a port", m.Port)
	}
	if m.PasswordFrom != "" && m.PasswordFile != "" {
		return errors.New("password_from and password_file are both set: keep password_from (password_file is its deprecated alias)")
	}
	ref := m.PasswordFrom
	if m.PasswordFile != "" {
		ref = "file:" + m.PasswordFile
	}
	if m.Username == "" || ref == "" {
		return errors.New("username and password_from are required: the bridge sends mail through an authenticated server only")
	}
	if strings.ContainsAny(m.Username, "\x00\r\n") {
		return errors.New("username: no NUL, CR or LF")
	}
	if _, err := mailAddr(m.From); err != nil {
		return fmt.Errorf("from: %w", err)
	}
	if m.TestTo != "" {
		if _, err := mailAddr(m.TestTo); err != nil {
			return fmt.Errorf("test_to: %w", err)
		}
	}
	m.window = defaultMailWindow
	if m.Window != "" {
		d, err := time.ParseDuration(m.Window)
		if err != nil || d < time.Minute || d > 24*time.Hour {
			return fmt.Errorf("window %q: a duration from 1m to 24h", m.Window)
		}
		m.window = d
	}
	ctx, cancel := context.WithTimeout(context.Background(), mailTimeout)
	defer cancel()
	sec, err := secretsource.Open(ctx, ref)
	if err != nil {
		// A systemd credential exists only inside the unit that loads it
		// (LoadCredentialEncrypted= puts it in $CREDENTIALS_DIRECTORY): `check`,
		// run from a shell, cannot see it unless root (it is read from
		// /etc/credstore.encrypted), and says so instead of failing. The service and
		// `mail-test` (outside false) refuse to go on without it.
		if name, ok := strings.CutPrefix(ref, "systemd-creds:"); ok && m.outside && os.Getenv("CREDENTIALS_DIRECTORY") == "" {
			m.unresolved = name
			return nil
		}
		if strings.HasPrefix(ref, "systemd-creds:") {
			return fmt.Errorf("password_from: the credential %q is not available (is LoadCredentialEncrypted=%s:... in the unit, and the file encrypted for this host?): %w", strings.TrimPrefix(ref, "systemd-creds:"), strings.TrimPrefix(ref, "systemd-creds:"), err)
		}
		return fmt.Errorf("password_from: %w", err)
	}
	defer sec.Close()
	// systemd-creds: returns the bytes exactly; a lone trailing newline from
	// `echo` is not part of a password, any other control character is refused.
	p := strings.TrimRight(string(sec.Bytes()), "\r\n")
	if p == "" || len(p) > maxMailPassword || strings.ContainsAny(p, "\x00\r\n") {
		return errors.New("password_from: one non-empty line without NUL")
	}
	m.password = p
	return nil
}

// mailAddr is an address the bridge will put in an envelope or a header: a bare
// ASCII addr-spec, no display name, no control character. It is the one
// validator for the sender, the recipient and every header value built from them.
func mailAddr(s string) (string, error) {
	if s == "" || len(s) > 254 {
		return "", errors.New("an e-mail address")
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return "", fmt.Errorf("%q: an address of printable ASCII", s)
		}
	}
	a, err := netmail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" || strings.ContainsAny(s, "<>,;\"") {
		return "", fmt.Errorf("%q: a bare address such as alice@example.org", s)
	}
	// RFC 5321 §4.5.3.1.1: a local-part is at most 64 octets (the whole path is
	// at most 256, §4.5.3.1.3, which the 254 above leaves room for "<" and ">").
	if at := strings.LastIndexByte(s, '@'); at > 64 {
		return "", fmt.Errorf("%q: a local-part of at most 64 octets (RFC 5321 4.5.3.1.1)", s)
	}
	return s, nil
}

// ---- the authentication, after TLS only ----

var (
	errMailNoSTARTTLS = errors.New("the server does not offer STARTTLS: nothing is sent in clear")
	errMailNoAuth     = errors.New("the server offers no AUTH mechanism the bridge supports (PLAIN, LOGIN) after TLS")
	errMailClear      = errors.New("refusing to send credentials over a connection that is not TLS")
)

// mailAuth is PLAIN or LOGIN. Unlike smtp.PlainAuth it has no exception for
// localhost: Start refuses whenever the connection is not TLS.
type mailAuth struct {
	mech, user, pass string
}

func (a *mailAuth) Start(si *smtp.ServerInfo) (string, []byte, error) {
	if !si.TLS {
		return "", nil, errMailClear
	}
	switch a.mech {
	case "PLAIN":
		return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
	case "LOGIN":
		return "LOGIN", nil, nil
	}
	return "", nil, errMailNoAuth
}

func (a *mailAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if a.mech != "LOGIN" {
		return nil, errors.New("unexpected challenge")
	}
	switch strings.ToLower(strings.TrimRight(string(from), ": ")) {
	case "username":
		return []byte(a.user), nil
	case "password":
		return []byte(a.pass), nil
	}
	return nil, errors.New("unexpected LOGIN challenge")
}

// pickAuth is the strongest mechanism the server lists among the ones supported:
// PLAIN, then LOGIN. "" when none.
func pickAuth(advertised string) string {
	have := map[string]bool{}
	for _, f := range strings.Fields(strings.ToUpper(advertised)) {
		have[f] = true
	}
	for _, m := range []string{"PLAIN", "LOGIN"} {
		if have[m] {
			return m
		}
	}
	return ""
}

// ---- sending ----

// send delivers msg from the configured sender to one recipient. tc is the TLS
// configuration (nil: the system roots; tests pass their own roots). Everything,
// the dial included, ends within mailTimeout.
func (m *mailBlock) send(ctx context.Context, tc *tls.Config, to string, msg []byte) error {
	_, err := m.sendReply(ctx, tc, to, msg)
	if err != nil {
		// Every caller logs or prints this error, and its text can quote the
		// server: scrub and bound it here, once, not at each call site.
		stage := ""
		var se *mailStageError
		if errors.As(err, &se) {
			stage = se.Stage
		}
		return stageErr(stage, &scrubbedError{msg: scrubReply(err.Error(), m), err: err})
	}
	return nil
}

// scrubbedError prints the scrubbed text of an error and still answers
// errors.Is and errors.As for the error it replaces.
type scrubbedError struct {
	msg string
	err error
}

func (e *scrubbedError) Error() string { return e.msg }
func (e *scrubbedError) Unwrap() error { return e.err }

// The stages of one delivery, named in the error of a failed one so that
// `authn-bridge mail-test` can say where it stopped.
const (
	stageDial = "dial"
	stageTLS  = "TLS"
	stageAuth = "AUTH"
	stageRcpt = "MAIL/RCPT"
	stageData = "DATA"
)

// mailStageError is a delivery error that knows its stage. Its text is the
// wrapped error's, unchanged, so the notices and invitations print what they
// always printed.
type mailStageError struct {
	Stage string
	Err   error
}

func (e *mailStageError) Error() string { return e.Err.Error() }
func (e *mailStageError) Unwrap() error { return e.Err }

func stageErr(stage string, err error) error { return &mailStageError{Stage: stage, Err: err} }

// maxMailReply bounds the reply text kept: a reply line is at most 512 octets
// (RFC 5321 4.5.3.1.5).
const maxMailReply = 512

// maxMailSession bounds what one delivery reads from the server, in all: the
// greeting, every reply, the TLS handshake. net/textproto reads a reply line
// without a limit, and a server (or whoever sits in front of it) could make the
// bridge buffer lines until the memory is gone; a real session is a few KiB.
const maxMailSession = 1 << 20

var errMailTooMuch = errors.New("the server sent more than 1 MiB in one session: refused")

// capConn is a net.Conn that stops reading after left bytes. It remembers that
// it did: bufio.Reader.ReadLine hands back the partial line it holds and drops
// the read error, so net/smtp can accept a greeting cut at the limit and the
// refusal would only show later as some unrelated failure.
type capConn struct {
	net.Conn
	left    int64
	tripped bool
}

func (c *capConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		c.tripped = true
		return 0, errMailTooMuch
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.Conn.Read(p)
	c.left -= int64(n)
	return n, err
}

// cut is the error to act on after a step that read from the server: when the
// limit was hit, errMailTooMuch, even if the step itself reported success
// (bufio.Reader.ReadLine drops the read error behind a partial line).
func (c *capConn) cut(err error) error {
	if err == nil && c.tripped {
		return errMailTooMuch
	}
	return err
}

// sendReply is send, and returns the server's final reply to the end of the
// message ("250 2.0.0 queued as ..."): the one mail-test prints. A failure is
// a *mailStageError.
func (m *mailBlock) sendReply(ctx context.Context, tc *tls.Config, to string, msg []byte) (reply string, err error) {
	from, err := mailAddr(m.From)
	if err != nil {
		return "", err
	}
	if to, err = mailAddr(to); err != nil {
		return "", fmt.Errorf("recipient: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, mailTimeout)
	defer cancel()
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if tc != nil {
		cfg = tc.Clone()
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
		cfg.InsecureSkipVerify = false
	}
	cfg.ServerName = m.Host

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(m.Host, strconv.Itoa(m.Port)))
	if err != nil {
		return "", stageErr(stageDial, fmt.Errorf("connecting: %w", err))
	}
	defer conn.Close()
	cc := &capConn{Conn: conn, left: maxMailSession}
	conn = cc
	// Whatever failed after the limit was hit failed because of it: keep the
	// stage, name the cause.
	defer func() {
		var se *mailStageError
		if err != nil && cc.tripped && errors.As(err, &se) {
			reply, err = "", stageErr(se.Stage, errMailTooMuch)
		}
	}()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	var c *smtp.Client
	if m.Security == "tls" {
		t := tls.Client(conn, cfg)
		if err := t.HandshakeContext(ctx); err != nil {
			return "", stageErr(stageTLS, fmt.Errorf("TLS: %w", err))
		}
		c, err = smtp.NewClient(t, m.Host)
		if err = cc.cut(err); err != nil {
			return "", stageErr(stageDial, fmt.Errorf("SMTP: %w", err))
		}
	} else {
		c, err = smtp.NewClient(conn, m.Host)
		if err = cc.cut(err); err != nil {
			return "", stageErr(stageDial, fmt.Errorf("SMTP: %w", err))
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			c.Close()
			return "", stageErr(stageTLS, errMailNoSTARTTLS)
		}
		if err := c.StartTLS(cfg); err != nil {
			c.Close()
			return "", stageErr(stageTLS, fmt.Errorf("SMTP: %w", err))
		}
	}
	defer c.Close()
	// Both paths above end with TLS up (implicit: the handshake is done;
	// STARTTLS: c.StartTLS succeeded), and mailAuth.Start refuses to send the
	// credentials on a connection that is not TLS, whatever got us here.
	mech := ""
	if ok, params := c.Extension("AUTH"); ok {
		mech = pickAuth(params)
	}
	if mech == "" {
		return "", stageErr(stageAuth, errMailNoAuth)
	}
	if err := c.Auth(&mailAuth{mech: mech, user: m.Username, pass: m.password}); err != nil {
		return "", stageErr(stageAuth, fmt.Errorf("authentication: %w", err))
	}
	if err := c.Mail(from); err != nil {
		return "", stageErr(stageRcpt, fmt.Errorf("MAIL FROM: %w", err))
	}
	if err := c.Rcpt(to); err != nil {
		return "", stageErr(stageRcpt, fmt.Errorf("RCPT TO: %w", err))
	}
	// DATA is spoken through c.Text, as smtp.Client.Data does, because Data's
	// writer drops the text of the final reply and mail-test prints it.
	id, err := c.Text.Cmd("DATA")
	if err == nil {
		c.Text.StartResponse(id)
		_, _, err = c.Text.ReadResponse(354)
		c.Text.EndResponse(id)
	}
	if err != nil {
		return "", stageErr(stageData, fmt.Errorf("DATA: %w", err))
	}
	dw := c.Text.DotWriter()
	_, werr := dw.Write(msg)
	if err := errors.Join(werr, dw.Close()); err != nil {
		return "", stageErr(stageData, fmt.Errorf("DATA: %w", err))
	}
	code, text, err := c.Text.ReadResponse(250)
	// A reply cut at the limit can parse as a success (the read error is lost
	// behind a partial line), and so can any earlier step: the limit having been
	// hit anywhere in the session refuses the delivery.
	if err = cc.cut(err); err != nil {
		return "", stageErr(stageData, fmt.Errorf("DATA: %w", err))
	}
	c.Quit()
	// Not cut here: the caller scrubs the whole text and then bounds what it
	// prints, so a secret straddling a cut is never half shown.
	return fmt.Sprintf("%d %s", code, text), nil
}

// ---- the message ----

// headerValue refuses what would end a header line or forge another: any
// control character, and so CR and LF, and the Unicode line separators.
func headerValue(name, v string) error {
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return fmt.Errorf("header %s: a control or line-break character is refused", name)
		}
	}
	return nil
}

// buildMessage is a plain-text mail, headers built from validated parts only.
func buildMessage(from, to, subject string, date time.Time, body string) ([]byte, error) {
	for name, v := range map[string]string{"From": from, "To": to, "Subject": subject} {
		if err := headerValue(name, v); err != nil {
			return nil, err
		}
	}
	if _, err := mailAddr(from); err != nil {
		return nil, fmt.Errorf("from: %w", err)
	}
	if _, err := mailAddr(to); err != nil {
		return nil, fmt.Errorf("to: %w", err)
	}
	var id [12]byte
	rand.Read(id[:]) // crypto/rand.Read does not fail (it aborts the program if it must)
	domain := from[strings.LastIndexByte(from, '@')+1:]
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", from)
	h("To", to)
	h("Subject", mime.QEncoding.Encode("utf-8", subject))
	h("Date", date.UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+hex.EncodeToString(id[:])+"@"+domain+">")
	h("MIME-Version", "1.0")
	h("Auto-Submitted", "auto-generated")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	q := quotedprintable.NewWriter(&b)
	q.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")))
	q.Close()
	return b.Bytes(), nil
}

// textField makes something a client sent safe to print in a mail body: no
// control characters, bounded.
func textField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "..."
	}
	return s
}
