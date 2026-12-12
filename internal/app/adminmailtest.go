// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"
)

// An administrator sends the test mail from /account/mail-test: the same
// message, through the same code, as `authn-bridge mail-test` (mailBlock.testMail),
// and the page says what the CLI says: the server's final reply, or the stage
// that failed (dial, TLS, AUTH, MAIL/RCPT, DATA).
//
// Who may: the people who may invite (adminGate): a local administrator with a
// fresh passkey step-up, on a POST from the page with its CSRF token.
//
// To whom: there is NO free recipient. The form offers the mail block's test_to
// and the administrator's own address, as two buttons; any other value of `to`
// is refused. The page therefore cannot be made to mail a third party.
//
// How often: one per minute and ten per hour for each administrator, and ten per
// hour for all of them, counted when a send is about to start.
//
// The password is never shown (testMail scrubs it from the reply); the page
// shows host:port, not the user name.
const (
	mailTestAdminGap    = time.Minute
	mailTestAdminMax    = 10
	mailTestWindow      = time.Hour
	mailTestGlobalMax   = 10
	mailTestSendTimeout = 30 * time.Second
	mailTestToTest      = "test_to"
	mailTestToSelf      = "self"
)

// mailTestAllowed counts one more test mail of admin, false when the
// administrator sent one in the last minute, or when ten were sent in the last
// hour by the administrator or by all of them.
func (s *server) mailTestAllowed(admin string) bool {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	now := s.now()
	if s.mailTests == nil {
		s.mailTests = map[string][]time.Time{}
	}
	old := func(t time.Time) bool { return now.Sub(t) >= mailTestWindow }
	mine := slices.DeleteFunc(s.mailTests[admin], old)
	all := slices.DeleteFunc(s.mailTestsAll, old)
	s.mailTests[admin], s.mailTestsAll = mine, all
	if len(mine) >= mailTestAdminMax || len(all) >= mailTestGlobalMax {
		return false
	}
	if n := len(mine); n > 0 && now.Sub(mine[n-1]) < mailTestAdminGap {
		return false
	}
	s.mailTests[admin] = append(mine, now)
	s.mailTestsAll = append(all, now)
	return true
}

// mailTestTargets are the two recipients the page can offer, "" when absent.
func (s *server) mailTestTargets(admin string) (test, self string) {
	test = s.cfg.Mail.TestTo
	if m, err := mailAddr(s.localMail(admin)); err == nil {
		self = m
	}
	return test, self
}

func (s *server) accountMailTest(w http.ResponseWriter, r *http.Request) {
	csrf, sess, addr, ok := s.adminGate(w, r, "mail-test", "You may not send the test mail.")
	if !ok {
		return
	}
	admin := sess.who.username
	test, self := s.mailTestTargets(admin)
	m := s.cfg.Mail
	view := map[string]any{"CSRF": csrf, "Test": test, "Self": self, "Endpoint": fmt.Sprintf("%s:%d", m.Host, m.Port)}
	if r.Method == http.MethodGet {
		s.render(w, http.StatusOK, "mailtest", view)
		return
	}
	var to string
	switch r.PostForm.Get("to") {
	case mailTestToTest:
		to = test
	case mailTestToSelf:
		to = self
	default:
		s.page(w, http.StatusBadRequest, "Choose one of the two recipients the page offers.")
		return
	}
	if to == "" {
		s.page(w, http.StatusBadRequest, "That recipient has no address.")
		return
	}
	if !s.mailTestAllowed(admin) {
		s.logf("account: audit: mail-test refused for %s from %s: too many (1 per %s, %d per %s each, %d per %s in all)",
			admin, addr, mailTestAdminGap, mailTestAdminMax, mailTestWindow, mailTestGlobalMax, mailTestWindow)
		s.page(w, http.StatusTooManyRequests, "Too many test mails: try again later.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), mailTestSendTimeout)
	defer cancel()
	reply, stage, err := m.testMail(ctx, s.mailTLS, s.cfg.Issuer, to, s.now())
	view["To"] = to
	status := http.StatusOK
	switch {
	case err == nil:
		view["Reply"] = reply
		s.logf("account: audit: mail-test by %s from %s to %s through %s: %s", admin, addr, to, view["Endpoint"], reply)
	default:
		status = http.StatusBadGateway
		if stage == "" {
			stage = "message"
		}
		view["Stage"], view["Reply"] = stage, err.Error()
		s.logf("account: audit: mail-test by %s from %s to %s through %s failed at stage %s: %s", admin, addr, to, view["Endpoint"], stage, err)
	}
	s.render(w, status, "mailtest", view)
}
