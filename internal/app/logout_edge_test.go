package app

import (
	"errors"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// finishLogout gets a redirect that cannot be parsed: a page, never a redirect.
func TestFinishLogoutRefusesAnUnparsableURI(t *testing.T) {
	lf := newLogoutFix(t)
	w := httptest.NewRecorder()
	lf.s.finishLogout(w, httptest.NewRequest("GET", "/logout", nil), "%zz", "st")
	if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
		t.Errorf("status %d, Location %q", w.Code, w.Header().Get("Location"))
	}
}

// A hint no published key verifies is refused as such, not for a missing claim
// further down.
func TestCheckHintNamesAnUnverifiedHint(t *testing.T) {
	lf := newLogoutFix(t)
	for _, raw := range []string{"", "garbage", "a.b.c"} {
		_, err := lf.s.checkHint(raw)
		if err == nil || !strings.Contains(err.Error(), "not an ID token of this provider") {
			t.Errorf("checkHint(%q) = %v", raw, err)
		}
	}
}

// The confirmation page is refused (not shown) when no more requests can be
// held in progress.
func TestLogoutAskRefusedWhenFull(t *testing.T) {
	lf := newLogoutFix(t)
	// Production evicts the oldest instead of refusing; the refusal is what a
	// store that does not evict would say, and the page must hold then.
	lf.s.logouts.max, lf.s.logouts.evict = 1, false
	if err := lf.s.logouts.put("filler", &pendingLogout{}, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	res, body := lf.logoutGet(noFollow(), url.Values{"client_id": {"ood"}})
	if res.StatusCode != http.StatusServiceUnavailable || csrfField.MatchString(body) {
		t.Errorf("status %d, form shown: %v", res.StatusCode, csrfField.MatchString(body))
	}
}

// A CSRF token that cannot be derived is a page that says so, and no form.
func TestLogoutAskRefusedWithoutACSRFToken(t *testing.T) {
	lf := newLogoutFix(t)
	old := hkdfKey
	hkdfKey = func(func() hash.Hash, []byte, []byte, string, int) ([]byte, error) {
		return nil, errors.New("no key")
	}
	t.Cleanup(func() { hkdfKey = old })
	res, body := lf.logoutGet(noFollow(), url.Values{"client_id": {"ood"}})
	if res.StatusCode != http.StatusInternalServerError || csrfField.MatchString(body) {
		t.Errorf("status %d, form shown: %v", res.StatusCode, csrfField.MatchString(body))
	}
	// And the answer is refused too, as it was not a token of this provider.
	req := httptest.NewRequest("POST", "/logout/confirm", strings.NewReader("csrf=x&logout=yes"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: logoutCookie, Value: "handle"})
	w := httptest.NewRecorder()
	lf.s.logoutAnswer(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("answer without a derivable token: status %d", w.Code)
	}
}

// A post_logout_redirect_uris in a client block is checked when the
// configuration is loaded, not at the first logout.
func TestConfigRefusesABadPostLogoutURI(t *testing.T) {
	c := newConf(t)
	block := func(uri string) string {
		return `
client "ood" {
  secret_file   = "` + c.secret + `"
  redirect_uris = ["https://ood.example.org/oidc"]
  post_logout_redirect_uris = ["` + uri + `"]
}
`
	}
	if _, err := c.load(t, c.hcl(nil)+block("https://ood.example.org/bye")); err != nil {
		t.Fatalf("a good URI refused: %v", err)
	}
	_, err := c.load(t, c.hcl(nil)+block("http://ood.example.org/bye"))
	if err == nil || !strings.Contains(err.Error(), `client "ood"`) {
		t.Errorf("a cleartext URI was accepted, or the client unnamed: %v", err)
	}
}

// The session registry is read back when the provider starts: a row it cannot
// read stops the start, as every other store's does.
func TestStateRefusesAnUnreadableSessionRow(t *testing.T) {
	f, dbFile := stateFixture(t)
	if dbFile == "" {
		t.Skip("text in an integer column is a SQLite behaviour")
	}
	db := f.s.cfg.State.db
	if _, err := db.Exec(`INSERT INTO bridge_state (kind, k, v, expires) VALUES ('session', 'bad', '{}', 'not-a-time')`); err != nil {
		t.Fatal(err)
	}
	if _, err := newServer(f.s.cfg, io.Discard); err == nil || !strings.Contains(err.Error(), "session") {
		t.Errorf("an unreadable session row: %v", err)
	}
}
