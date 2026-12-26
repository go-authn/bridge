// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/webauthn/webauthntest"
)

// An administrator removes another account's passkey from the portal: the same
// store function as `local-account remove-passkey`, behind the per-action gate.

func (e *gateEnv) holds(login, key string) bool {
	e.t.Helper()
	list, err := e.s.passkeys.passkeys(login)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, r := range list {
		if strings.HasPrefix(r.key(), key) {
			return true
		}
	}
	return false
}

func (e *gateEnv) count(login string) int {
	e.t.Helper()
	list, err := e.s.passkeys.passkeys(login)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(list)
}

func keyOfAuth(a *webauthntest.Authenticator) string { return passkeyKey(a.ID)[:16] }

func TestAnAdministratorRemovesAnotherAccountsPasskey(t *testing.T) {
	e := newActionsEnv(t)
	k1 := e.keyOf("dave", yubikeyBio)
	k2 := e.keyOf("dave", yubikeyBio)
	id1, id2 := keyOfAuth(k1), keyOfAuth(k2)
	h := newHook(t)
	e.s.cfg.Notify = &notifyBlock{URL: h.srv.URL, secret: []byte(testNotifySecret)}
	before := len(e.sent())
	res := e.must("remove-passkey", "", map[string]string{"login": "dave", "key": id1})
	e.s.notifyWG.Wait()
	h.mu.Lock()
	evs := slices.Clone(h.events)
	h.mu.Unlock()
	// the webhook tells an administrator's removal from the holder's own
	if len(evs) != 1 || evs[0].Event != "removal.done" || evs[0].Login != "dave" || evs[0].Key != id1 || evs[0].By != "alice" {
		t.Fatalf("webhook events %+v", evs)
	}
	if res["removed"] != id1 || res["login"] != "dave" {
		t.Fatalf("result %v", res)
	}
	if e.holds("dave", id1) || !e.holds("dave", id2) {
		t.Fatalf("the store holds the wrong keys after the removal")
	}
	if l := e.log(); !strings.Contains(l, "admin alice removed passkey "+id1+" of dave") {
		t.Fatalf("no audit line in the log: %s", l)
	}
	rows, err := e.reg.audit.entries()
	if err != nil {
		t.Fatal(err)
	}
	last := rows[len(rows)-1]
	if last.Admin != "alice" || last.Action != "remove-passkey" || last.Name != "dave/"+id1 || last.Client != "" {
		t.Fatalf("audit row %+v", last)
	}
	var notice *sentMail
	for _, m := range e.sent()[before:] {
		if m.to == "dave@mesocentre.example" {
			m := m
			notice = &m
		}
	}
	if notice == nil {
		t.Fatalf("the holder was not told: %+v", e.sent())
	}
	if !strings.Contains(notice.body, "REMOVED by the administrator alice") || !strings.Contains(notice.body, id1) {
		t.Fatalf("notice: %s", notice.body)
	}
}

func TestAnAdministratorMayRemoveAnotherAccountsLastPasskey(t *testing.T) {
	e := newActionsEnv(t)
	k := e.keyOf("dave", yubikeyBio)
	e.must("remove-passkey", "", map[string]string{"login": "dave", "key": keyOfAuth(k)})
	if e.count("dave") != 0 {
		t.Fatalf("dave still holds %d keys", e.count("dave"))
	}
}

func TestAnAdministratorMayNotRemoveTheirOwnLastPasskey(t *testing.T) {
	e := newActionsEnv(t)
	own := keyOfAuth(e.alice)
	st0 := e.state()
	st, body, _ := e.act("remove-passkey", "", map[string]string{"login": "alice", "key": own})
	if st != http.StatusConflict || !strings.Contains(body, "own last passkey") {
		t.Fatalf("%d %s", st, body)
	}
	if !e.holds("alice", own) {
		t.Fatal("the key was removed")
	}
	if got := e.state(); got != st0 {
		t.Fatalf("state moved: %+v -> %+v", st0, got)
	}
	// with a second key, one may go
	e.keyOf("alice", yubikeyBio)
	e.must("remove-passkey", "", map[string]string{"login": "alice", "key": own})
	if e.holds("alice", own) || e.count("alice") != 1 {
		t.Fatalf("alice holds %d keys", e.count("alice"))
	}
}

// Keys the gate would not take do not count as standing: an administrator whose
// other keys were never proved, or are of a model no longer allowed, would be
// locked out of the portal by removing the one key that opens it.
func TestAnAdministratorMayNotRemoveTheLastKeyThatOpensThePortal(t *testing.T) {
	e := newActionsEnv(t)
	own := keyOfAuth(e.alice)
	unproved := keyOfAuth(e.keyOf("alice", ""))
	refusedModel := keyOfAuth(e.keyOf("alice", "00000000-0000-0000-0000-00000000dead"))
	st, body, _ := e.act("remove-passkey", "", map[string]string{"login": "alice", "key": own})
	if st != http.StatusConflict || !strings.Contains(body, "own last passkey") {
		t.Fatalf("%d %s", st, body)
	}
	if !e.holds("alice", own) {
		t.Fatal("the key that opens the portal was removed")
	}
	res := e.accountReq("GET", "/account/clients/passkeys", e.sess.cookie, nil, "Accept-Language", "en")
	page := readBody(res)
	if strings.Contains(page, `value="`+own+`"`) {
		t.Error("the page offers the key that opens the portal for removal")
	}
	if !strings.Contains(page, `value="`+unproved+`"`) || !strings.Contains(page, `value="`+refusedModel+`"`) {
		t.Error("the page does not offer the keys that cannot open the portal")
	}
	// the keys the gate would not take may go
	e.must("remove-passkey", "", map[string]string{"login": "alice", "key": unproved})
	e.must("remove-passkey", "", map[string]string{"login": "alice", "key": refusedModel})
	if e.count("alice") != 1 || !e.holds("alice", own) {
		t.Fatalf("alice holds %d keys", e.count("alice"))
	}
}

// A model the configuration allows and the metadata has revoked since opens
// nothing either: the gate refuses its keys at finish.
func TestAPasskeyOfARevokedModelDoesNotCountAsStanding(t *testing.T) {
	e := newActionsEnv(t)
	own := keyOfAuth(e.alice)
	other := keyOfAuth(e.keyOf("alice", someOtherAA))
	e.s.cfg.Local.aaguidSet[someOtherAA] = true
	metadata := func(status string) {
		e.mds.set(e.mds.entry(yubikeyBio, "FIDO_CERTIFIED_L1", e.attCA.cert), e.mds.entry(someOtherAA, status, e.attCA.cert))
		e.mds.load(e.s.attest)
	}
	offered := func(key string) bool {
		res := e.accountReq("GET", "/account/clients/passkeys", e.sess.cookie, nil, "Accept-Language", "en")
		return strings.Contains(readBody(res), `value="`+key+`"`)
	}
	// while the model is trusted, the other key stands
	metadata("FIDO_CERTIFIED_L1")
	if !offered(own) {
		t.Fatal("the page does not offer a key although another one opens the portal")
	}
	metadata("REVOKED")
	if offered(own) {
		t.Error("the page offers the key that opens the portal for removal")
	}
	if !offered(other) {
		t.Error("the page does not offer the key of the revoked model")
	}
	st, body, _ := e.act("remove-passkey", "", map[string]string{"login": "alice", "key": own})
	if st != http.StatusConflict || !strings.Contains(body, "own last passkey") {
		t.Fatalf("%d %s", st, body)
	}
	if !e.holds("alice", own) {
		t.Fatal("the key that opens the portal was removed")
	}
	e.must("remove-passkey", "", map[string]string{"login": "alice", "key": other})
	if e.count("alice") != 1 || !e.holds("alice", own) {
		t.Fatalf("alice holds %d keys", e.count("alice"))
	}
}

func TestRemovePasskeyRefusesWhatItCannotResolve(t *testing.T) {
	e := newActionsEnv(t)
	k := e.keyOf("dave", yubikeyBio)
	id := keyOfAuth(k)
	cases := []struct {
		name   string
		params map[string]string
		status int
	}{
		{"unknown login", map[string]string{"login": "nobody", "key": id}, http.StatusNotFound},
		{"unknown key", map[string]string{"login": "dave", "key": "0123456789abcdef"}, http.StatusNotFound},
		{"short key", map[string]string{"login": "dave", "key": id[:3]}, http.StatusNotFound},
		{"missing key", map[string]string{"login": "dave"}, http.StatusBadRequest},
		{"missing login", map[string]string{"key": id}, http.StatusBadRequest},
		{"undeclared param", map[string]string{"login": "dave", "key": id, "x": "y"}, http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st0 := e.state()
			st, body, _ := e.act("remove-passkey", "", c.params)
			if st != c.status {
				t.Fatalf("%d %s, want %d", st, body, c.status)
			}
			if got := e.state(); got != st0 {
				t.Fatalf("state moved: %+v -> %+v", st0, got)
			}
			if !e.holds("dave", id) {
				t.Fatal("the key was removed")
			}
		})
	}
}

func TestRemovePasskeyIsGated(t *testing.T) {
	e := newActionsEnv(t)
	k := e.keyOf("dave", yubikeyBio)
	id := keyOfAuth(k)
	// begin stores the session's CSRF token in the request: one map per call
	newReq := func() map[string]any {
		return map[string]any{"action": "remove-passkey", "params": map[string]string{"login": "dave", "key": id}}
	}
	req := newReq()
	st0 := e.state()

	// wrong CSRF
	bad := &accountSess{cookie: e.sess.cookie, csrf: "wrong"}
	if st, body, _ := e.begin(bad, req); st != http.StatusForbidden {
		t.Fatalf("wrong CSRF: %d %s", st, body)
	}
	// no session
	if st, body, _ := e.begin(&accountSess{}, newReq()); st != http.StatusUnauthorized && st != http.StatusForbidden {
		t.Fatalf("no session: %d %s", st, body)
	}
	// a non-administrator, even with a real assertion
	ds := e.signedIn(k, "dave")
	st, h, ch := e.begin(ds, newReq())
	if st == http.StatusOK {
		st, h = e.finish(ds, k, "dave", h, ch, webauthntest.Options{}, nil)
	}
	if st != http.StatusForbidden {
		t.Fatalf("non-admin: %d %s", st, h)
	}
	if !e.holds("dave", id) {
		t.Fatal("the key was removed")
	}
	if got := e.state(); got != st0 {
		t.Fatalf("state moved: %+v -> %+v", st0, got)
	}
	// an assertion by another administrator's key does not stand for alice
	st, h, ch = e.begin(e.sess, newReq())
	if st != http.StatusOK {
		t.Fatalf("begin: %d %s", st, h)
	}
	if st, body := e.finish(e.sess, k, "alice", h, ch, webauthntest.Options{}, nil); st == http.StatusOK {
		t.Fatalf("a foreign key opened the gate: %s", body)
	}
	if !e.holds("dave", id) {
		t.Fatal("the key was removed")
	}
}

func TestRemovingAKeyOfAnAccountWithoutMailWarnsTheAdministrator(t *testing.T) {
	e := newActionsEnv(t)
	k := e.keyOf("carol", yubikeyBio)
	before := len(e.sent())
	a := e.answer("remove-passkey", "", map[string]string{"login": "carol", "key": keyOfAuth(k)})
	found := false
	for _, w := range a.Warnings {
		if strings.Contains(w, "nobody was told") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings %v", a.Warnings)
	}
	if e.holds("carol", keyOfAuth(k)) {
		t.Fatal("the key was not removed")
	}
	for _, m := range e.sent()[before:] {
		if strings.Contains(m.subject, "Passkey removal") {
			t.Fatalf("a holder notice went out: %+v", m)
		}
	}
}

func TestThePasskeysPageListsTheKeysAndOffersRemoval(t *testing.T) {
	e := newActionsEnv(t)
	k := e.keyOf("dave", yubikeyBio)
	e.enrolled("dave", -7)
	id := keyOfAuth(k)
	// the confirm dialog names the key and the account it is taken from
	for lang, w := range map[string][2]string{
		"fr": {"modèle non prouvé", id + " du compte dave ?"},
		"en": {"model not proved", "Remove passkey " + id + " of the account dave?"},
	} {
		unproven, confirm := w[0], w[1]
		res := e.accountReq("GET", "/account/clients/passkeys", e.sess.cookie, nil, "Accept-Language", lang)
		body := readBody(res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", lang, res.StatusCode, body)
		}
		for _, want := range []string{id, "Test model", unproven, `data-action="remove-passkey"`, "dave", "alice", confirm} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the page lacks %q", lang, want)
			}
		}
	}
	// alice's own last key carries no form: exactly the keys of dave have one
	res := e.accountReq("GET", "/account/clients/passkeys", e.sess.cookie, nil, "Accept-Language", "en")
	body := readBody(res)
	if strings.Contains(body, `value="`+keyOfAuth(e.alice)+`"`) {
		t.Error("alice's own last key is offered for removal")
	}
	if n := strings.Count(body, `data-action="remove-passkey"`); n != 2 {
		t.Errorf("%d removal forms, want 2 (the keys of dave)", n)
	}
}

func TestThePasskeysPageIsRefusedToANonAdministrator(t *testing.T) {
	e := newActionsEnv(t)
	k := e.keyOf("dave", yubikeyBio)
	ds := e.signedIn(k, "dave")
	st, body := e.get("/account/clients/passkeys", ds)
	if st == http.StatusOK || strings.Contains(body, keyOfAuth(e.alice)) {
		t.Fatalf("%d %s", st, body)
	}
	if st, _ := e.get("/account/clients/passkeys", &accountSess{}); st == http.StatusOK {
		t.Fatal("served without a session")
	}
}

func TestThePasskeysPageIsInSevenLanguages(t *testing.T) {
	for _, k := range templateKeys(t, "adminpasskeys") {
		for _, l := range langs {
			if v, ok := lookup(l, k); !ok || v == "" {
				t.Errorf("no %q in %s", k, l)
			}
		}
	}
	e := newActionsEnv(t)
	e.keyOf("dave", yubikeyBio)
	seen := map[string]bool{}
	for _, l := range langs {
		res := e.accountReq("GET", "/account/clients/passkeys", e.sess.cookie, nil, "Accept-Language", l)
		body := readBody(res)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", l, res.StatusCode)
		}
		seen[body] = true
	}
	if len(seen) != len(langs) {
		t.Errorf("%d distinct pages for %d languages", len(seen), len(langs))
	}
}

func TestTheDigestSaysWhoRemovedTheKey(t *testing.T) {
	ev := mailEvent{Kind: "removed-by-admin", By: "alice", Key: "0123456789abcdef"}
	body := digestBody("https://id.example.org", "bob", []mailEvent{ev}, 0)
	if !strings.Contains(body, "REMOVED by the administrator alice") {
		t.Fatalf("%s", body)
	}
	if strings.Contains(body, "REQUESTED") {
		t.Fatalf("%s", body)
	}
	if !strings.Contains(body, "ask your administrator why") {
		t.Fatalf("no word for a removal by an administrator:\n%s", body)
	}
	other := digestBody("https://id.example.org", "bob", []mailEvent{{Kind: "requested", Key: "0123456789abcdef"}}, 0)
	if strings.Contains(other, "ask your administrator why") {
		t.Fatalf("the administrator line in a digest without such a removal:\n%s", other)
	}
}

// The store failing under the page and under the action: each answers 500 and
// changes nothing.

func (e *gateEnv) sqlExec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.s.passkeys.b.db.Exec(q, args...); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

func (e *gateEnv) corruptPasskeyRow() {
	e.t.Helper()
	e.sqlExec(`INSERT INTO bridge_state (kind, k, v, expires) VALUES (?, 'corrupt', '{', ?)`, kindPasskey, e.s.now().Add(24*time.Hour).Unix())
}

func TestTheStoreFailingUnderThePasskeysPage(t *testing.T) {
	sqliteOnly(t)
	t.Run("an unreadable row", func(t *testing.T) {
		e := newActionsEnv(t)
		e.keyOf("dave", yubikeyBio)
		e.corruptPasskeyRow()
		st, body := e.get("/account/clients/passkeys", e.sess)
		if st != http.StatusInternalServerError || strings.Contains(body, "dave") {
			t.Fatalf("%d %s", st, body)
		}
	})
	t.Run("a removal that cannot be carried out", func(t *testing.T) {
		e := newActionsEnv(t)
		e.keyOf("dave", yubikeyBio)
		k := e.keyOf("dave", yubikeyBio)
		list, err := e.s.passkeys.passkeys("dave")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			if r.key()[:16] == keyOfAuth(k) {
				r.RemoveAt = e.s.now().Add(-time.Hour)
				if err := e.s.passkeys.savePasskey(r); err != nil {
					t.Fatal(err)
				}
			}
		}
		e.sqlExec(`CREATE TRIGGER nodelete BEFORE DELETE ON bridge_state BEGIN SELECT RAISE(ABORT, 'refused'); END`)
		st, body := e.get("/account/clients/passkeys", e.sess)
		if st != http.StatusInternalServerError || strings.Contains(body, "dave") {
			t.Fatalf("%d %s", st, body)
		}
	})
}

// The gate reads the administrator's keys first and fails closed on an
// unreadable row, so the page never reaches the listing; the listing is
// asked directly, because it must refuse to answer from a store it cannot
// read in full (a half list would hide an account's keys from the page).
func TestTheListingRefusesAnUnreadableRow(t *testing.T) {
	sqliteOnly(t)
	e := newActionsEnv(t)
	e.keyOf("dave", yubikeyBio)
	rows, logins, err := e.s.passkeys.accountsWithPasskeys()
	if err != nil || len(rows["dave"]) != 1 || len(logins) == 0 {
		t.Fatalf("a readable store: %v %v %v", rows, logins, err)
	}
	e.corruptPasskeyRow()
	rows, logins, err = e.s.passkeys.accountsWithPasskeys()
	if err == nil || rows != nil || logins != nil {
		t.Fatalf("an unreadable row was passed over: %v %v %v", rows, logins, err)
	}
}

// The listing reads the table once and reaps each account's group as
// passkeys() would: a removal that came due is carried out, keys come oldest
// first, accounts sorted.
func TestTheListingReapsEachAccountInOneScan(t *testing.T) {
	e := newActionsEnv(t)
	// Created first young, then due, then old: the store's order must come
	// from the field, not from the order of the writes.
	young := e.keyOf("dave", yubikeyBio)
	due := e.keyOf("dave", yubikeyBio)
	old := e.keyOf("dave", yubikeyBio)
	e.keyOf("carol", yubikeyBio)
	list, err := e.s.passkeys.passkeys("dave")
	if err != nil {
		t.Fatal(err)
	}
	base := e.s.now().Add(-time.Hour)
	created := map[string]time.Time{
		passkeyKey(old.ID):   base,
		passkeyKey(due.ID):   base.Add(time.Minute),
		passkeyKey(young.ID): base.Add(2 * time.Minute),
	}
	for _, r := range list {
		at, ok := created[r.key()]
		if !ok {
			continue
		}
		r.Created = at
		if r.key() == passkeyKey(due.ID) {
			r.RemoveAt = e.s.now().Add(-time.Minute)
		}
		if err := e.s.passkeys.savePasskey(r); err != nil {
			t.Fatal(err)
		}
	}
	rows, logins, err := e.s.passkeys.accountsWithPasskeys()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSorted(logins) || !slices.Contains(logins, "carol") || !slices.Contains(logins, "dave") || len(rows) != len(logins) {
		t.Fatalf("logins %v, rows %v", logins, rows)
	}
	got := rows["dave"]
	if len(got) != 2 || got[0].key() != passkeyKey(old.ID) || got[1].key() != passkeyKey(young.ID) {
		t.Fatalf("dave's keys: %v", got)
	}
	if e.holds("dave", keyOfAuth(due)) {
		t.Fatal("the removal that came due was not carried out")
	}
}

// With no readable account there is no group to reap, so only the scan's own
// checks can refuse an unreadable row.
func TestTheListingRefusesAnUnreadableRowAlone(t *testing.T) {
	sqliteOnly(t)
	e := newActionsEnv(t)
	// the fixture's administrator holds keys too: take them away
	e.sqlExec(`DELETE FROM bridge_state WHERE kind = ?`, kindPasskey)
	e.corruptPasskeyRow()
	rows, logins, err := e.s.passkeys.accountsWithPasskeys()
	if err == nil || rows != nil || logins != nil {
		t.Fatalf("an unreadable row was passed over: %v %v %v", rows, logins, err)
	}
}

// The asserting key is proved present at touchPasskey, outside the lock the
// removal takes: one removed in between must not remove anybody's key.
func TestARemovalSignedByAKeyRemovedMeanwhileIsRefused(t *testing.T) {
	e := newActionsEnv(t)
	own := e.keyOf("alice", yubikeyBio)
	id := keyOfAuth(e.keyOf("dave", yubikeyBio))
	run := func(cred string) *actionError {
		_, aerr := runRemovePasskey(e.s, &gatedAction{Admin: "alice", Action: "remove-passkey", Credential: cred, Params: map[string]string{"login": "dave", "key": id}})
		return aerr
	}
	if _, err := e.s.passkeys.removePasskey("alice", passkeyKey(own.ID)); err != nil {
		t.Fatal(err)
	}
	if aerr := run(passkeyKey(own.ID)); aerr == nil || aerr.status != http.StatusConflict || !strings.Contains(aerr.msg, "removed meanwhile") {
		t.Fatalf("%+v", aerr)
	}
	if !e.holds("dave", id) {
		t.Fatal("the key was removed on the strength of a key that is gone")
	}
	// a key of another account is no better than a removed one
	if aerr := run(passkeyKey(e.keyOf("dave", yubikeyBio).ID)); aerr == nil || aerr.status != http.StatusConflict {
		t.Fatalf("%+v", aerr)
	}
	// and one alice still holds goes through
	if aerr := run(passkeyKey(e.keyOf("alice", yubikeyBio).ID)); aerr != nil {
		t.Fatalf("%+v", aerr)
	}
	if e.holds("dave", id) {
		t.Fatal("the key is still there")
	}
}

func TestTheStoreFailingUnderTheRemoval(t *testing.T) {
	sqliteOnly(t)
	t.Run("an unreadable row", func(t *testing.T) {
		e := newActionsEnv(t)
		id := keyOfAuth(e.keyOf("dave", yubikeyBio))
		e.corruptPasskeyRow()
		// the gate itself fails closed on such a row (it cannot read the
		// administrator's keys), so the action is run past it
		_, aerr := runRemovePasskey(e.s, &gatedAction{Admin: "alice", Action: "remove-passkey", Params: map[string]string{"login": "dave", "key": id}})
		if aerr == nil || aerr.status != http.StatusInternalServerError {
			t.Fatalf("%+v", aerr)
		}
	})
	// Reading dave's keys carries out his removals that came due. When the store
	// refuses that, the administrator's own keys were still read: the answer is
	// the store failing, not "no such passkey".
	t.Run("the account's keys cannot be read", func(t *testing.T) {
		e := newActionsEnv(t)
		cred := passkeyKey(e.keyOf("alice", yubikeyBio).ID)
		id := keyOfAuth(e.keyOf("dave", yubikeyBio))
		due := keyOfAuth(e.keyOf("dave", yubikeyBio))
		list, err := e.s.passkeys.passkeys("dave")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			if r.key()[:16] == due {
				r.RemoveAt = e.s.now().Add(-time.Hour)
				if err := e.s.passkeys.savePasskey(r); err != nil {
					t.Fatal(err)
				}
			}
		}
		e.sqlExec(`CREATE TRIGGER nodelete BEFORE DELETE ON bridge_state WHEN OLD.kind = '` + kindPasskey + `' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
		_, aerr := runRemovePasskey(e.s, &gatedAction{Admin: "alice", Action: "remove-passkey", Credential: cred, Params: map[string]string{"login": "dave", "key": id}})
		if aerr == nil || aerr.status != http.StatusInternalServerError || aerr.msg != "the passkeys could not be read" {
			t.Fatalf("%+v", aerr)
		}
		if out := e.log(); !strings.Contains(out, "account: admin passkeys: reading the passkeys of dave: ") {
			t.Errorf("the log does not say what failed:\n%s", out)
		}
	})
	t.Run("a delete the store refuses", func(t *testing.T) {
		e := newActionsEnv(t)
		id := keyOfAuth(e.keyOf("dave", yubikeyBio))
		e.sqlExec(`CREATE TRIGGER nodelete BEFORE DELETE ON bridge_state WHEN OLD.kind = '` + kindPasskey + `' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
		st0 := e.state()
		st, body, _ := e.act("remove-passkey", "", map[string]string{"login": "dave", "key": id})
		if st != http.StatusInternalServerError {
			t.Fatalf("%d %s", st, body)
		}
		if !e.holds("dave", id) {
			t.Fatal("the key is gone")
		}
		if got := e.state(); got != st0 {
			t.Fatalf("state moved: %+v -> %+v", st0, got)
		}
		if out := e.log(); !strings.Contains(out, "account: admin passkeys: removing "+id+" of dave: ") {
			t.Errorf("the log does not say what failed:\n%s", out)
		}
	})
}
