// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// Review of PR #150 (findings of the two reviews): each test fails without the
// guard it names.

// The ceremony is bound to the SESSION that began it, not only to the
// administrator: the same administrator signed in a second time (another
// session, with a fresh step-up of its own) cannot finish what the first began.
func TestAnActionIsBoundToTheSessionThatBeganIt(t *testing.T) {
	e := newGateEnv(t)
	other := e.signedIn(e.alice, "alice")
	if other.cookie == e.sess.cookie {
		t.Fatal("the second sign-in is the same session")
	}
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	st, body := e.finish(other, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusUnauthorized || e.ranCount() != 0 {
		t.Errorf("another session of the same administrator finished the action: %d %s, ran %d", st, body, e.ranCount())
	}
	if !strings.Contains(e.log(), "another administrator or session") {
		t.Errorf("not refused for the session binding:\n%s", e.log())
	}
}

// An administrator may have maxPendingActionsPerAdmin actions waiting; the next
// begin is refused, the earlier ones still finish, another administrator is not
// affected, and the table stays far below the shared ceiling.
func TestAnAdministratorHasABoundedNumberOfPendingActions(t *testing.T) {
	e := newGateEnv(t)
	type pend struct {
		h  string
		ch []byte
	}
	var held []pend
	// Eight different actions, begun from TWO sessions of the same administrator:
	// the bound is the administrator's, not the session's.
	second := e.signedIn(e.alice, "alice")
	for i := 0; i < maxPendingActionsPerAdmin; i++ {
		sess := e.sess
		if i%2 == 1 {
			sess = second
		}
		st, h, ch := e.begin(sess, e.xReq(i))
		if st != http.StatusOK {
			t.Fatalf("begin %d: %d %s", i, st, h)
		}
		held = append(held, pend{h, ch})
	}
	for _, sess := range []*accountSess{e.sess, second} {
		if st, body, _ := e.begin(sess, e.xReq(maxPendingActionsPerAdmin)); st != http.StatusServiceUnavailable {
			t.Errorf("a begin past the per-administrator bound: %d %s", st, body)
		}
	}
	if n := e.s.actions.count(); n != maxPendingActionsPerAdmin {
		t.Errorf("the table holds %d, want %d", n, maxPendingActionsPerAdmin)
	}
	if maxPendingActions > 1024 {
		t.Errorf("the table is not small: %d", maxPendingActions)
	}
	// Another administrator is not affected.
	bobKey := e.keyOf("bob", yubikeyBio)
	bobSess := e.signedIn(bobKey, "bob")
	if st, h, _ := e.begin(bobSess, e.xReq(0)); st != http.StatusOK {
		t.Errorf("another administrator's begin: %d %s", st, h)
	}
	// The held ones still finish, and finishing frees a place.
	if st, body := e.finish(e.sess, e.alice, "alice", held[0].h, held[0].ch, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Fatalf("the first held action: %d %s", st, body)
	}
	if st, h, _ := e.begin(e.sess, e.xReq(maxPendingActionsPerAdmin)); st != http.StatusOK {
		t.Errorf("a begin after one finished: %d %s", st, h)
	}
}

// xReq is a begin of the i-th of many different actions (all of them the probe).
func (e *gateEnv) xReq(i int) map[string]any {
	name := fmt.Sprintf("x%d", i)
	if _, ok := e.s.clientActs[name]; !ok {
		e.s.clientActs[name] = e.s.clientActs["probe"]
	}
	return map[string]any{"action": name, "client": e.client, "params": map[string]string{"note": "n"}}
}

// A begin for the same administrator, action and client replaces the earlier
// prompt, so abandoned prompts never hold the administrator's places; the old
// handle is dead, and a begin of another action or client does not replace it.
func TestABeginReplacesTheAbandonedPromptOfTheSameAction(t *testing.T) {
	e := newGateEnv(t)
	for i := 0; i < 3*maxPendingActionsPerAdmin; i++ {
		if st, h, _ := e.begin(e.sess, e.probeReq("n")); st != http.StatusOK {
			t.Fatalf("begin %d of the same action: %d %s", i, st, h)
		}
	}
	if n := e.s.actions.count(); n != 1 {
		t.Errorf("the table holds %d prompts of one action, want 1", n)
	}
	st1, h1, ch1 := e.begin(e.sess, e.probeReq("first"))
	if st1 != http.StatusOK {
		t.Fatal(st1)
	}
	fresh := e.signedIn(e.alice, "alice")
	st2, h2, ch2 := e.begin(fresh, e.probeReq("second"))
	if st2 != http.StatusOK {
		t.Fatal(st2)
	}
	if st, _ := e.finish(e.sess, e.alice, "alice", h1, ch1, webauthntest.Options{}, nil); st == http.StatusOK || e.ranCount() != 0 {
		t.Errorf("a replaced prompt finished: %d, ran %d", st, e.ranCount())
	}
	if st, body := e.finish(fresh, e.alice, "alice", h2, ch2, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Errorf("the replacing prompt: %d %s", st, body)
	}
	// Another action is a place of its own.
	if st, h, _ := e.begin(e.sess, map[string]any{"action": "plain"}); st != http.StatusOK {
		t.Fatalf("another action: %d %s", st, h)
	}
	if st, h, _ := e.begin(e.sess, e.probeReq("again")); st != http.StatusOK {
		t.Fatalf("the probe again: %d %s", st, h)
	}
	if n := e.s.actions.count(); n != 2 {
		t.Errorf("the table holds %d, want 2 (plain and probe)", n)
	}
}

// The total-size bound is exact: the bound passes, one byte more does not.
func TestTheTotalSizeBoundIsExact(t *testing.T) {
	spec := &clientActionSpec{Params: map[string]int{}}
	at, over := map[string]string{}, map[string]string{}
	per := (clientActionTotalMax - 16*3) / 16 // 16 names of 3 bytes, equal values
	for i := 0; i < 16; i++ {
		n := fmt.Sprintf("w%02d", i)
		spec.Params[n] = 4096
		at[n] = strings.Repeat("v", per)
		over[n] = at[n]
	}
	if 16*3+16*per != clientActionTotalMax {
		t.Fatalf("the arithmetic of the test: %d", 16*3+16*per)
	}
	if why := checkActionParams(spec, at); why != "" {
		t.Errorf("exactly the bound: %q", why)
	}
	over["w00"] += "v"
	if why := checkActionParams(spec, over); why != "the parameters are too large" {
		t.Errorf("one byte past the bound: %q", why)
	}
}

// The line that says the assertion held is written before Run, with who, what,
// on which client, by which key.
func TestTheAuthorisedLineIsWrittenBeforeRun(t *testing.T) {
	e := newGateEnv(t)
	var atRun string
	e.s.clientActs["probe"].Run = func(s *server, in *gatedAction) (any, *actionError) {
		atRun = e.log()
		return nil, nil
	}
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	if st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil); st != http.StatusOK {
		t.Fatalf("finish: %d %s", st, body)
	}
	want := "account: audit: client action authorised: alice probe " + shown(e.client)
	if !strings.Contains(atRun, want) {
		t.Errorf("the authorised line is not in the log when Run starts; want %q in %q", want, atRun)
	}
	if !strings.Contains(e.log(), "account: audit: client: alice probe") {
		t.Errorf("the outcome line is missing: %q", e.log())
	}
}

// The listing opens every client it names, whatever the characters of its ID:
// one escaped path segment, decoded once.
func TestEveryListingLinkOpensItsClient(t *testing.T) {
	e := newGateEnv(t)
	ids := []string{"plain", "https://app.example.org/rp", "a?b", "a", "x#y", "p%2Fq", "sp ace", "100%"}
	for _, id := range ids {
		e.s.cfg.Clients = append(e.s.cfg.Clients, clientBlock{ID: id, Name: "N-" + id})
	}
	_, body := e.get("/account/clients", e.sess)
	re := regexp.MustCompile(`<a href="(clients/[^"]*)" class="font-medium">([^<]*)</a>`)
	found := 0
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		href, name := html.UnescapeString(m[1]), html.UnescapeString(m[2])
		if !strings.HasPrefix(name, "N-") {
			continue
		}
		found++
		st, page := e.get("/account/"+href, e.sess)
		if st != http.StatusOK {
			t.Errorf("link %q for %q: status %d", href, name, st)
			continue
		}
		if !regexp.MustCompile(`<h1 id="t"[^>]*>` + regexp.QuoteMeta(html.EscapeString(name)) + `</h1>`).MatchString(page) {
			t.Errorf("link %q for %q opens another client's page", href, name)
		}
	}
	if found != len(ids) {
		t.Errorf("%d links to configured clients, want %d", found, len(ids))
	}
}

// A removal requested while the key is being verified survives the assertion:
// touchPasskey writes the counter on the row as it is now.
func TestARemovalRequestedDuringFinishIsNotErased(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	key := passkeyKey(e.alice.ID)
	e.s.gateFault = func(p string) error {
		if p == "passkey" { // right after finish read the row
			rec, ok, err := e.s.passkeys.passkey(key)
			if err != nil || !ok {
				t.Errorf("reading: %v %v", ok, err)
				return nil
			}
			rec.RemoveRequested, rec.RemoveAt = e.s.now(), e.s.now().Add(time.Hour)
			if err := e.s.passkeys.savePasskey(rec); err != nil {
				t.Errorf("requesting the removal: %v", err)
			}
		}
		return nil
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.gateFault = nil
	rec, ok, err := e.s.passkeys.passkey(key)
	if err != nil || !ok {
		t.Fatalf("reading after finish: %v %v", ok, err)
	}
	if !rec.pending() {
		t.Errorf("the removal requested while the key was being verified is gone after finish (%d %s)", st, body)
	}
	if rec.SignCount == 0 && rec.LastUsed.IsZero() {
		t.Errorf("the counter was not stored: %+v", rec)
	}
}

// touchPasskey reads again when the row moves under it, and gives up (an error,
// never a silent write over it) when it keeps moving; a row that is not JSON is
// an error too.
func TestTouchPasskeyReadsAgainWhenTheRowMoves(t *testing.T) {
	e := newGateEnv(t)
	key := passkeyKey(e.alice.ID)
	rec, _, err := e.s.passkeys.passkey(key)
	if err != nil {
		t.Fatal(err)
	}
	bump := func() {
		cur, _, _ := e.s.passkeys.passkey(key)
		cur.Transports = append(cur.Transports, "x")
		if err := e.s.passkeys.savePasskey(cur); err != nil {
			t.Error(err)
		}
	}
	calls := 0
	touchBetween = func() {
		if calls++; calls == 1 {
			bump()
		}
	}
	defer func() { touchBetween = nil }()
	was := rec.SignCount
	rec.SignCount = 77
	if still, err := e.s.passkeys.touchPasskey(rec, was); err != nil || !still || calls != 2 {
		t.Fatalf("one move: %v %v after %d reads", still, err, calls)
	}
	got, _, _ := e.s.passkeys.passkey(key)
	if got.SignCount != 77 || len(got.Transports) != len(rec.Transports)+1 {
		t.Errorf("the counter and the concurrent change must both be there: %+v", got)
	}
	reads := 0
	touchBetween = func() { reads++; bump() }
	if still, err := e.s.passkeys.touchPasskey(rec, 77); !errors.Is(err, errTouchContended) || still {
		t.Errorf("a row that always moves: %v %v", still, err)
	}
	if reads != touchTries {
		t.Errorf("a row that always moves was read %d times, want exactly touchTries = %d", reads, touchTries)
	}
	touchBetween = nil
	if _, err := e.s.passkeys.b.db.Exec(`UPDATE bridge_state SET v = `+e.s.passkeys.b.arg(1)+` WHERE kind = `+e.s.passkeys.b.arg(2)+` AND k = `+e.s.passkeys.b.arg(3), "not json", kindPasskey, rec.key()); err != nil {
		t.Fatal(err)
	}
	if still, err := e.s.passkeys.touchPasskey(rec, 77); err == nil || still {
		t.Errorf("a row that is not JSON: %v %v", still, err)
	}
}

// A client written by anybody between begin and finish is refused, not only one

// With the shared table full of other administrators' actions, a begin is
// refused (503) and nothing is evicted.
func TestAFullActionTableRefusesABeginWithoutEvicting(t *testing.T) {
	e := newGateEnv(t)
	for i := 0; i < maxPendingActions; i++ {
		c := &ceremony{login: fmt.Sprintf("other%d", i)}
		if err := e.s.actions.put(fmt.Sprintf("k%d", i), c, e.s.now().Add(ceremonyTTL)); err != nil {
			t.Fatalf("filling the table at %d: %v", i, err)
		}
	}
	if st, body, _ := e.begin(e.sess, e.probeReq("n")); st != http.StatusServiceUnavailable {
		t.Errorf("a begin on a full table: %d %s", st, body)
	}
	if n := e.s.actions.count(); n != maxPendingActions {
		t.Errorf("the table holds %d, want %d", n, maxPendingActions)
	}
}

// The checks that the JSON decoder and the other layers would otherwise hide are
// asserted on the function itself, with the message each one gives.
func TestTheRequestChecksEachRefuseOnTheirOwn(t *testing.T) {
	e := newGateEnv(t)
	spec := &clientActionSpec{Params: map[string]int{"Bad-Name": 16, "ok": 16}}
	for _, c := range []struct {
		name   string
		params map[string]string
		want   string
	}{
		{"a declared name outside the grammar", map[string]string{"Bad-Name": "x"}, "a parameter this action does not take"},
		{"a value that is not UTF-8", map[string]string{"ok": "a\xffb"}, "a parameter is not valid UTF-8"},
		{"a good one", map[string]string{"ok": "fine"}, ""},
	} {
		if got := checkActionParams(spec, c.params); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if _, aerr := e.s.checkClientAction(&clientActionRequest{Action: "probe", Client: strings.Repeat("a", clientIDMax+1)}); aerr == nil || aerr.msg != "the client ID is too long" {
		t.Errorf("an ID past the bound: %v", aerr)
	}
	if _, aerr := e.s.checkClientAction(&clientActionRequest{Action: "probe", Client: "bc-aaaaaaaaaaaaaaaaaaaaaaaaaa"}); aerr == nil || aerr.status != http.StatusNotFound {
		t.Errorf("a client that is not there: %v", aerr)
	}
}

// A passkey that cannot be written is a 500 and runs nothing.
func TestAPasskeyThatCannotBeStoredRunsNothing(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	e.s.gateFault = func(p string) error {
		if p == "touch" {
			return errors.New("disk full")
		}
		return nil
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	e.s.gateFault = nil
	if st != http.StatusInternalServerError || e.ranCount() != 0 {
		t.Errorf("a passkey that cannot be stored: %d %s, ran %d", st, body, e.ranCount())
	}
}

// touchPasskey reports an encoding that fails and a store that fails, and a row
// that is not there is `false` without an error.
func TestTouchPasskeyReportsItsErrors(t *testing.T) {
	e := newGateEnv(t)
	rec, found, err := e.s.passkeys.passkey(passkeyKey(e.alice.ID))
	if err != nil || !found {
		t.Fatalf("reading the key: %v %v", found, err)
	}
	if still, err := e.s.passkeys.touchPasskey(rec, rec.SignCount); err != nil || !still {
		t.Fatalf("touching a present key: %v %v", still, err)
	}
	real := touchMarshal
	touchMarshal = func(any) ([]byte, error) { return nil, errors.New("no encoding") }
	still, err := e.s.passkeys.touchPasskey(rec, rec.SignCount)
	touchMarshal = real
	if err == nil || still {
		t.Errorf("an encoding that fails: %v %v", still, err)
	}
	if err := e.s.passkeys.b.db.Close(); err != nil {
		t.Fatal(err)
	}
	// The store's own error is what comes back, not a later one.
	if still, err := e.s.passkeys.touchPasskey(rec, rec.SignCount); err == nil || still || !strings.Contains(err.Error(), "closed") {
		t.Errorf("a store that fails: %v %v", still, err)
	}
}

// A store that fails at the WRITE is that error, not "the row kept changing".
func TestTouchPasskeyReportsAWriteThatFails(t *testing.T) {
	e := newGateEnv(t)
	rec, _, err := e.s.passkeys.passkey(passkeyKey(e.alice.ID))
	if err != nil {
		t.Fatal(err)
	}
	// Reads work, every write of a passkey row aborts.
	if _, err := e.s.passkeys.b.db.Exec(`CREATE TRIGGER nowrite BEFORE UPDATE ON bridge_state BEGIN SELECT RAISE(ABORT, 'write refused'); END`); err != nil {
		t.Skipf("no trigger on this store: %v", err)
	}
	tries := 0
	touchBetween = func() { tries++ }
	defer func() { touchBetween = nil }()
	still, err := e.s.passkeys.touchPasskey(rec, rec.SignCount)
	if err == nil || still || errors.Is(err, errTouchContended) || !strings.Contains(err.Error(), "write refused") || tries != 1 {
		t.Errorf("a write that fails: %v %v after %d tries", still, err, tries)
	}
}

// A client written by anybody between begin and finish is refused, not only one
// deleted: the action was confirmed for the row the administrator saw.
func TestAClientChangedAfterBeginIsNotActedOn(t *testing.T) {
	e := newGateEnv(t)
	st, h, ch := e.begin(e.sess, e.probeReq("go"))
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	if err := e.reg.setStatus(e.client, "bob", clientDisabled); err != nil {
		t.Fatal(err)
	}
	st, body := e.finish(e.sess, e.alice, "alice", h, ch, webauthntest.Options{}, nil)
	if st != http.StatusConflict || e.ranCount() != 0 {
		t.Errorf("an action ran on a client written since begin: %d %s, ran %d", st, body, e.ranCount())
	}
}

// changeIf is the write half of the same promise: under the writer lock, a row
// that is not the one confirmed is refused.
func TestChangeIfRefusesARowThatIsNotTheConfirmedOne(t *testing.T) {
	e := newGateEnv(t)
	fp, ok := e.reg.fingerprint(e.client)
	if !ok {
		t.Fatal("no fingerprint")
	}
	if err := e.reg.changeIf(e.client, "alice", &fp, func(c *storedClient, _ time.Time) error { c.Status = clientDisabled; return nil }); err != nil {
		t.Fatalf("the confirmed row: %v", err)
	}
	// The same fingerprint again: the row has been written since.
	if err := e.reg.changeIf(e.client, "alice", &fp, func(c *storedClient, _ time.Time) error { c.Status = clientActive; return nil }); err != errClientChanged {
		t.Errorf("a row written since: %v", err)
	}
	if err := e.reg.remove(e.client, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.reg.fingerprint(e.client); ok {
		t.Error("a tombstone has a fingerprint")
	}
}

// The listing carries the load warnings and the degraded state (design 4.2 and
// 5.2), escaped and bounded.
func TestThePortalShowsLoadWarningsAndTheDegradedRegistry(t *testing.T) {
	e := newGateEnv(t)
	sn := *e.reg.snap.Load()
	sn.warnings = []string{"client bc-x: a redirect URI no longer passes: <b>bold</b>"}
	for i := 0; i < 100; i++ {
		sn.warnings = append(sn.warnings, "client bc-y: warn")
	}
	sn.rolledBack, sn.why = true, "the counter went back"
	e.reg.snap.Store(&sn)
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK {
		t.Fatal(st)
	}
	if !strings.Contains(body, `id="clients-warnings"`) || !strings.Contains(body, "no longer passes") {
		t.Errorf("the warnings are not shown:\n%s", body)
	}
	if strings.Contains(body, "<b>bold</b>") || !strings.Contains(body, "&lt;b&gt;bold") {
		t.Errorf("a warning is not escaped:\n%s", body)
	}
	if n := strings.Count(body, "warn</li>"); n > maxQuarantineReported {
		t.Errorf("%d warnings shown, bound %d", n, maxQuarantineReported)
	}
	if !strings.Contains(body, `id="clients-degraded"`) || !strings.Contains(body, "the counter went back") {
		t.Errorf("the degraded state is not shown:\n%s", body)
	}
	sn.warnings, sn.rolledBack, sn.why = nil, false, ""
	e.reg.snap.Store(&sn)
	if _, body := e.get("/account/clients", e.sess); strings.Contains(body, `id="clients-warnings"`) || strings.Contains(body, `id="clients-degraded"`) {
		t.Error("a clean registry shows a warning")
	}
}
