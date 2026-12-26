// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"
)

// The administrator's view of the local accounts' passkeys, and the action that
// removes one: the web equivalent of `local-account passkeys <login>` and
// `local-account remove-passkey <login> <id>`. The action goes through the same
// gate as every other action of the portal (a fresh assertion with user
// verification, from an attested administrator key, CSRF, the hourly limit and
// the audit chain), and removes through the same store function as the CLI.

// adminKeyRow is one passkey on the page.
type adminKeyRow struct {
	Key      string // the first sixteen characters, as the account page shows it
	Created  string
	LastUsed string // "" when never used
	Model    string // the MDS name of the model, or its AAGUID when the metadata has no name
	Unproven bool   // no attestation was kept: the model was never proved
	Backup   bool
	Pending  bool // a removal is already scheduled
	// Blocked is set on the signed-in administrator's last standing key: the
	// page offers no button for it (the action would refuse anyway).
	Blocked bool
}

// adminAccountRow is one account with passkeys.
type adminAccountRow struct {
	Login string
	Keys  []adminKeyRow
}

// accountsWithPasskeys is every login that holds a passkey, sorted, and its
// keys oldest first. It is ONE scan of the table, grouped by login, each group
// then going through reap as passkeys() does, so that the removals that came due
// are carried out: reading each account through passkeys() would scan the whole
// table once per account.
func (s *passkeyStore) accountsWithPasskeys() (map[string][]*passkeyRecord, []string, error) {
	by := map[string][]*passkeyRecord{}
	var bad error
	err := s.each(kindPasskey, func(_ string, raw []byte) {
		var r passkeyRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			bad = err
			return
		}
		if r.Login != "" {
			by[r.Login] = append(by[r.Login], &r)
		}
	})
	if err == nil {
		err = bad
	}
	if err != nil {
		return nil, nil, err
	}
	logins := make([]string, 0, len(by))
	for l, list := range by {
		slices.SortFunc(list, func(a, b *passkeyRecord) int { return a.Created.Compare(b.Created) })
		kept, err := s.reap(list)
		if err != nil {
			return nil, nil, err
		}
		if len(kept) == 0 {
			delete(by, l)
			continue
		}
		by[l] = kept
		logins = append(logins, l)
	}
	slices.Sort(logins)
	return by, logins, nil
}

// gateStanding is how many keys of list, other than target and not already
// being removed, the per-action gate would still take from their holder: attested,
// of an allowed model, which the metadata still trusts (as the gate's finish
// checks: a model revoked since opens nothing). Counting every standing key, as
// standing() does for the account page, would let an administrator whose other
// keys were never proved remove the one key that opens the portal.
func (s *server) gateStanding(list []*passkeyRecord, target *passkeyRecord) int {
	n := 0
	for _, r := range list {
		if r.key() != target.key() && !r.pending() && r.AttestedAAGUID != "" && s.cfg.Local.aaguidSet[r.AttestedAAGUID] &&
			s.attest.stillTrusted(r.AttestedAAGUID) == nil {
			n++
		}
	}
	return n
}

// modelOf is the name of the authenticator model a key was proved to be, and
// false when it never was.
func (s *server) modelOf(rec *passkeyRecord) (string, bool) {
	if rec.AttestedAAGUID == "" {
		return "", false
	}
	if s.attest != nil {
		if e, err := s.attest.entry(rec.AttestedAAGUID); err == nil {
			if d := e.Description(); d != "" {
				return d, true
			}
		}
	}
	return rec.AttestedAAGUID, true
}

// accountAdminPasskeys is /account/clients/passkeys: the passkeys of every local
// account, each with a "remove" action. The forms do nothing by themselves; the
// gate script asks for the administrator's key and finishes.
func (s *server) accountAdminPasskeys(w http.ResponseWriter, r *http.Request) {
	csrf, ok := s.clientsEntry(w, r)
	if !ok {
		return
	}
	_, sess, _ := s.session(r)
	admin := sess.who.username
	by, logins, err := s.passkeys.accountsWithPasskeys()
	if err != nil {
		s.logf("account: admin passkeys: reading the passkeys: %v", err)
		s.page(w, http.StatusInternalServerError, "The passkeys could not be read.")
		return
	}
	var rows []adminAccountRow
	for _, l := range logins {
		row := adminAccountRow{Login: l}
		for _, p := range by[l] {
			k := adminKeyRow{Key: p.key()[:16], Created: p.Created.UTC().Format(accountTimeLayout), Backup: p.BackupEligible, Pending: p.pending()}
			if !p.LastUsed.IsZero() {
				k.LastUsed = p.LastUsed.UTC().Format(accountTimeLayout)
			}
			if m, proved := s.modelOf(p); proved {
				k.Model = m
			} else {
				k.Unproven = true
			}
			k.Blocked = l == admin && s.gateStanding(by[l], p) < 1
			row.Keys = append(row.Keys, k)
		}
		rows = append(rows, row)
	}
	pageHeadersScript(w, "'self'")
	w.WriteHeader(http.StatusOK)
	s.show(w, "adminpasskeys", map[string]any{"CSRF": csrf, "Accounts": rows})
}

// runRemovePasskey is the action "remove-passkey": login and key (the ID the
// page and `local-account passkeys` show, at least eight characters). It removes
// at once, as the command does: the page is for an administrator who is dealing
// with a lost or stolen key, and a delay would defeat that. The one thing the
// command does not refuse, and this does, is removing the administrator's own
// last standing key: the command is run on the host by an operator, who is the
// recovery path; the page is run by the administrator, who would be locking
// themselves out of the portal.
func runRemovePasskey(s *server, in *gatedAction) (any, *actionError) {
	login, key := in.Params["login"], in.Params["key"]
	if login == "" || key == "" {
		return nil, &actionError{http.StatusBadRequest, "login and key are required"}
	}
	s.accountMu.Lock()
	defer s.accountMu.Unlock()
	// The key that asserted was proved present at touchPasskey, outside this
	// lock: another administrator may have removed it since. A key removed is
	// cut off, so it must not remove anybody else's either.
	own, err := s.passkeys.passkeys(in.Admin)
	if err != nil {
		s.logf("account: admin passkeys: reading the passkeys of %s: %v", in.Admin, err)
		return nil, &actionError{http.StatusInternalServerError, "the passkeys could not be read"}
	}
	if !slices.ContainsFunc(own, func(r *passkeyRecord) bool { return r.key() == in.Credential }) {
		return nil, &actionError{http.StatusConflict, "the passkey that signed this action was removed meanwhile"}
	}
	list, err := s.passkeys.passkeys(login)
	if err != nil {
		s.logf("account: admin passkeys: reading the passkeys of %s: %v", login, err)
		return nil, &actionError{http.StatusInternalServerError, "the passkeys could not be read"}
	}
	// Looked up in the list just read, not in the store again: a second read that
	// failed would be answered as a missing key.
	target, err := pickPasskey(list, login, key)
	if err != nil {
		return nil, &actionError{http.StatusNotFound, "no such account or passkey"}
	}
	if login == in.Admin && s.gateStanding(list, target) < 1 {
		return nil, &actionError{http.StatusConflict, "this is your own last passkey that opens the portal: add another before removing it"}
	}
	rec, err := s.passkeys.removePasskey(login, target.key())
	if err != nil {
		// The key was in the list read a moment ago, under the same lock: this is
		// the store failing, not a missing key.
		s.logf("account: admin passkeys: removing %s of %s: %v", target.key()[:16], login, err)
		return nil, &actionError{http.StatusInternalServerError, "the passkey could not be removed"}
	}
	s.logf("account: audit: admin %s removed passkey %s of %s from %s", in.Admin, rec.key()[:16], login, in.Addr)
	// The audit row has no client; its name carries the target instead, so the
	// row and the mail to the other administrators say what was done to whom.
	in.preName = login + "/" + rec.key()[:16]
	s.keyEventBy("removal.done", login, rec, time.Time{}, in.Addr, in.Admin)
	if s.noticeTo(login) == "" {
		in.warnings = append(in.warnings, fmt.Sprintf("%s has no mail address on record: nobody was told", login))
	} else {
		s.noticeEnqueue(login, mailEvent{Kind: "removed-by-admin", At: s.now(), FullKey: rec.key(), Key: rec.key()[:16], Created: rec.Created, By: in.Admin, Addr: textField(in.Addr)})
	}
	return map[string]any{"removed": rec.key()[:16], "login": login}, nil
}
