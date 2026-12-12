// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The administrator's web test mail (adminmailtest.go): who may, to whom, how
// often, what the page says and what it never shows.

func (e *adminEnv) mailTest(method, cookie string, v url.Values) (int, string) {
	e.t.Helper()
	var body io.Reader
	if v != nil {
		body = strings.NewReader(v.Encode())
	}
	req, err := http.NewRequest(method, e.s.cfg.Issuer+"/account/mail-test", body)
	if err != nil {
		e.t.Fatal(err)
	}
	if v != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	res, err := newBrowser(e.t).c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return res.StatusCode, readBody(res)
}

func (e *adminEnv) mailTestPost(s *accountSess, to string) (int, string) {
	return e.mailTest("POST", s.cookie, url.Values{"csrf": {s.csrf}, "to": {to}})
}

// later moves the clock and signs alice in again: the passkey step-up an
// administrator needs is only a few minutes old.
func (e *adminEnv) later(d time.Duration) *accountSess {
	e.advance(d)
	e.sess = e.signedIn(e.alice, "alice")
	return e.sess
}

func newMailTestEnv(t *testing.T) *adminEnv {
	e := newAdminEnv(t)
	e.s.cfg.Mail.TestTo = "ops@example.org"
	return e
}

// An administrator sends the test mail to test_to, then to their own address:
// the page shows the server's reply and the endpoint, never the password, and
// the audit line says who, to whom and the reply.
func TestAnAdministratorSendsTheTestMailFromThePage(t *testing.T) {
	e := newMailTestEnv(t)
	if st, body := e.accountPage(e.sess.cookie); st != http.StatusOK || !strings.Contains(body, `id="mailtest-link"`) {
		t.Fatalf("the account page has no link: %d", st)
	}
	st, body := e.mailTest("GET", e.sess.cookie, nil)
	if st != http.StatusOK || !strings.Contains(body, `value="test_to"`) || !strings.Contains(body, `value="self"`) ||
		!strings.Contains(body, "ops@example.org") || !strings.Contains(body, "alice@mesocentre.example") {
		t.Fatalf("the form: %d\n%s", st, body)
	}
	if !strings.Contains(body, `id="mailtest-endpoint"`) || strings.Contains(body, e.s.cfg.Mail.Username) && e.s.cfg.Mail.Username != "" {
		t.Errorf("the endpoint is missing or the user name is shown:\n%s", body)
	}
	st, body = e.mailTestPost(e.sess, mailTestToTest)
	if st != http.StatusOK || !strings.Contains(body, `id="mailtest-sent"`) || !strings.Contains(body, "ops@example.org") {
		t.Fatalf("%d\n%s", st, body)
	}
	st, body = e.mailTestPost(e.later(2*time.Minute), mailTestToSelf)
	if st != http.StatusOK || !strings.Contains(body, "alice@mesocentre.example") {
		t.Fatalf("%d\n%s", st, body)
	}
	mails := e.sent()
	if len(mails) != 2 || mails[0].to != "ops@example.org" || mails[1].to != "alice@mesocentre.example" {
		t.Fatalf("mails: %+v", mails)
	}
	if pw := e.s.cfg.Mail.password; pw != "" && (strings.Contains(body, pw) || strings.Contains(e.log(), pw)) {
		t.Error("the password is shown or logged")
	}
	if !strings.Contains(e.log(), "audit: mail-test by alice") || !strings.Contains(e.log(), "to ops@example.org") {
		t.Errorf("no audit line:\n%s", e.log())
	}
}

func TestTheTestMailIsRefusedToWhoMayNotSendIt(t *testing.T) {
	e := newMailTestEnv(t)
	dave := e.signedIn(e.keyOf("dave", yubikeyBio), "dave")
	if st, _ := e.mailTest("GET", dave.cookie, nil); st != http.StatusForbidden {
		t.Errorf("non-admin GET: %d", st)
	}
	if st, _ := e.mailTestPost(dave, mailTestToTest); st != http.StatusForbidden {
		t.Errorf("non-admin POST: %d", st)
	}
	if _, body := e.accountPage(dave.cookie); strings.Contains(body, "mailtest-link") {
		t.Error("dave's account page offers the test mail")
	}
	e.advance(adminStepUpMax + time.Second)
	if st, _ := e.mailTestPost(e.sess, mailTestToTest); st != http.StatusForbidden {
		t.Errorf("a stale assertion: %d", st)
	}
	if n := len(e.sent()); n != 0 {
		t.Errorf("%d mails sent", n)
	}
}

func TestTheTestMailNeedsTheCSRFToken(t *testing.T) {
	e := newMailTestEnv(t)
	for _, csrf := range []string{"", "forged"} {
		st, _ := e.mailTest("POST", e.sess.cookie, url.Values{"csrf": {csrf}, "to": {mailTestToTest}})
		if st != http.StatusForbidden {
			t.Errorf("csrf %q: %d", csrf, st)
		}
	}
	if st, _ := e.mailTest("POST", e.sess.cookie, url.Values{"to": {mailTestToTest}}); st != http.StatusForbidden {
		t.Errorf("no csrf field: %d", st)
	}
	if n := len(e.sent()); n != 0 {
		t.Errorf("%d mails sent", n)
	}
}

func TestTheTestMailHasNoFreeRecipient(t *testing.T) {
	e := newMailTestEnv(t)
	for _, to := range []string{"", "victim@elsewhere.example", "ops@example.org", "bob@mesocentre.example", "SELF"} {
		if st, _ := e.mailTestPost(e.sess, to); st != http.StatusBadRequest {
			t.Errorf("to %q: %d", to, st)
		}
	}
	// test_to is not configured: that button has no address.
	e.s.cfg.Mail.TestTo = ""
	if st, _ := e.mailTestPost(e.sess, mailTestToTest); st != http.StatusBadRequest {
		t.Errorf("no test_to: %d", st)
	}
	if n := len(e.sent()); n != 0 {
		t.Errorf("%d mails sent", n)
	}
}

func TestTheTestMailIsRateLimited(t *testing.T) {
	e := newMailTestEnv(t)
	if st, b := e.mailTestPost(e.sess, mailTestToTest); st != http.StatusOK {
		t.Fatalf("first: %d\n%s", st, b)
	}
	// One per minute for each administrator.
	if st, _ := e.mailTestPost(e.later(30*time.Second), mailTestToTest); st != http.StatusTooManyRequests {
		t.Fatalf("second within a minute: %d", st)
	}
	if !strings.Contains(e.log(), "mail-test refused for alice") {
		t.Errorf("the refusal is not logged:\n%s", e.log())
	}
	// Ten per hour for each administrator.
	for i := 1; i < mailTestAdminMax; i++ {
		if st, b := e.mailTestPost(e.later(61*time.Second), mailTestToTest); st != http.StatusOK {
			t.Fatalf("send %d: %d\n%s", i+1, st, b)
		}
	}
	if st, _ := e.mailTestPost(e.later(61*time.Second), mailTestToTest); st != http.StatusTooManyRequests {
		t.Fatalf("eleventh within the hour: %d", st)
	}
	// The hour passes: sending resumes.
	if st, _ := e.mailTestPost(e.later(time.Hour), mailTestToTest); st != http.StatusOK {
		t.Fatalf("after the hour: %d", st)
	}
}

func TestTheTestMailIsRateLimitedForAllAdministrators(t *testing.T) {
	e := newMailTestEnv(t)
	for i := 0; i < mailTestGlobalMax; i++ {
		if !e.s.mailTestAllowed("admin" + string(rune('a'+i))) {
			t.Fatalf("send %d refused", i+1)
		}
	}
	if st, _ := e.mailTestPost(e.sess, mailTestToTest); st != http.StatusTooManyRequests {
		t.Fatalf("eleventh across administrators: %d", st)
	}
	if st, _ := e.mailTestPost(e.later(time.Hour+time.Second), mailTestToTest); st != http.StatusOK {
		t.Fatalf("after the hour: %d", st)
	}
}

// A refusal by the server is shown with its stage, escaped, and counts as a send.
func TestTheTestMailShowsTheStageOfAFailure(t *testing.T) {
	e := newMailTestEnv(t)
	e.smtp.rejectRcpt = "ops@example.org"
	st, body := e.mailTestPost(e.sess, mailTestToTest)
	if st != http.StatusBadGateway || !strings.Contains(body, `id="mailtest-failed"`) {
		t.Fatalf("%d\n%s", st, body)
	}
	if !strings.Contains(e.log(), "failed at stage") {
		t.Errorf("the failure is not audited:\n%s", e.log())
	}
}

func TestTheTestMailPageEscapesTheReply(t *testing.T) {
	e := newMailTestEnv(t)
	rec := httptest.NewRecorder()
	evil := "<script>alert(1)</script>" + strings.Repeat("x", 5000)
	e.s.show(rec, "mailtest", map[string]any{"Endpoint": "smtp.example.org:465", "Stage": "DATA", "Reply": evil, "CSRF": "c"})
	out := rec.Body.String()
	if strings.Contains(out, "<script>alert(1)") {
		t.Fatalf("the reply is not escaped:\n%s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Errorf("no escaped reply:\n%s", out)
	}
}

func TestTheTestMailReplyIsBounded(t *testing.T) {
	m := &mailBlock{Host: "smtp.example.org", Port: 465}
	got := scrubReply(strings.Repeat("a", 10*maxMailReply), m)
	if len(got) > 2*maxMailReply+3 {
		t.Errorf("reply of %d bytes is not bounded", len(got))
	}
}
