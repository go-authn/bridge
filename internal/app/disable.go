// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-authn/oidc"
)

// Disabling: the people and the institutions this provider refuses.
//
// This provider has no users of its own to create or delete, and no groups:
// people exist because their institution vouches for them, and their groups
// are what it asserts (Dex, the closest provider to this one, is the same:
// its groups come from the connector and its API has no call to change
// them). What it CAN do is refuse -- one person, or everybody an
// institution vouches for -- which is what an operator needs when an
// account is compromised, or an institution's IdP is.
//
// Disabling is enforced where anything is handed out: at the end of a
// login (acs), and in issue(), which every grant goes through (code,
// refresh, device). What was handed out before is revoked at the same time,
// so the bearer paths (/userinfo, SSH certificates, Kerberos tickets),
// which all ask s.issued, refuse too.
//
// ⛔ Kept in a file, and not without one: a person disabled until the
// next restart is let back in at the next deployment, with the
// operator believing otherwise. A file that cannot be read stops the
// provider from starting, for the same reason.

// disabledEntry is one person or institution disabled.
type disabledEntry struct {
	Reason string    `json:"reason,omitempty"`
	By     string    `json:"by,omitempty"`
	Since  time.Time `json:"since"`
	// Until is when it lapses; zero is never.
	Until time.Time `json:"until,omitzero"`
	// Subjects are the stable identities (IdP!identifier) of the people a
	// person entry covers, found when it was made: an IdP may send another
	// eppn for the same person -- another case, a rename -- and the sub a
	// relying party knows them by stays the same.
	Subjects []string `json:"subjects,omitempty"`
	// Sub is the name as typed when it is not an address: perhaps the sub a
	// relying party knows the person by, which is case-sensitive and matches
	// them whether or not anything of theirs is live here (refused computes
	// their public and pairwise subs).
	Sub string `json:"sub,omitempty"`
	// Mode is how far the entry reaches for what the record cannot link to
	// the person (guardStrict, guardLinkedOnly); empty, as in an entry made
	// before the field, is linked-only (guardMode): what such an entry did
	// when it was made, and never a lockout on upgrade. Start-up alerts on
	// each one (warnUnlinkedEntries). A file written before this
	// field may hold "idps": it is ignored (it narrowed the guard by an
	// unscoped username match, which a homonym could steer).
	Mode string `json:"mode,omitempty"`
}

// The two modes of a person entry. Both refuse every login the record links to
// the person, under any of their usernames, identifiers or subs.
//
//   - guardStrict is fail-closed. A login is also refused, at every
//     institution, while the record cannot link it to a username released by
//     its own institution: an identifier never seen cannot be shown NOT to be
//     the disabled person's, whose IdP releases another at the next login.
//     The price is that nobody new, nobody the record has forgotten (a
//     restart with no state block), and nobody an IdP knows only by an
//     opaque identifier gets in while the entry lasts.
//   - guardLinkedOnly refuses only what the record links to the person and
//     never anybody else. The limit is inherent: a second row the record
//     never tied to the first (two identifiers never seen together, an
//     identifier released for the first time after the disable) cannot be
//     refused, so a person who changes identifier gets back in.
const (
	guardStrict     = "strict"
	guardLinkedOnly = "linked-only"
	// defaultGuardMode is the mode a NEW entry made without one is given, and
	// stored explicitly. One line to change the default of a deployment. An
	// entry that holds no mode (written before the field) is not this one: it
	// is linked-only.
	defaultGuardMode = guardStrict
)

// guardMode is the entry's mode: linked-only when it holds none (an entry
// from before the field).
func (e disabledEntry) guardMode() string {
	if e.Mode == "" {
		return guardLinkedOnly
	}
	return e.Mode
}

func validGuardMode(m string) bool { return m == guardStrict || m == guardLinkedOnly }

func (e disabledEntry) inForce(now time.Time) bool {
	return e.Until.IsZero() || now.Before(e.Until)
}

// disabledList is the file's content: people by preferred_username, IdPs by
// entity ID.
type disabledList struct {
	mu     sync.Mutex
	path   string
	People map[string]disabledEntry `json:"people"`
	IdPs   map[string]disabledEntry `json:"idps"`
}

var errNoDisabledFile = errors.New("disabling needs disabled_file in the configuration: without it, a restart would forget who is disabled")

// loadDisabled reads path, which need not exist yet. An empty path is a
// provider that cannot disable anybody.
func loadDisabled(path string) (*disabledList, error) {
	s := &disabledList{path: path, People: map[string]disabledEntry{}, IdPs: map[string]disabledEntry{}}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.People == nil {
		s.People = map[string]disabledEntry{}
	}
	if s.IdPs == nil {
		s.IdPs = map[string]disabledEntry{}
	}
	// Usernames compare without case (normUsername); a file written before
	// that kept them as typed.
	people := map[string]disabledEntry{}
	for k, e := range s.People {
		k = oidc.ASCIILower(k)
		if o, ok := people[k]; ok {
			// One person twice: never-ending wins, else the later end.
			e.Subjects = append(e.Subjects, o.Subjects...)
			if o.guardMode() == guardStrict || e.guardMode() == guardStrict {
				e.Mode = guardStrict // the stricter wins
			}
			if o.Until.IsZero() || (!e.Until.IsZero() && o.Until.After(e.Until)) {
				e.Until = o.Until
			}
		}
		people[k] = e
	}
	s.People = people
	return s, nil
}

// saveLocked writes the file whole, through a temporary file in the same
// directory, synced and renamed: a crash leaves the old list or the new one,
// never half of either. Lapsed entries are dropped on the way.
func (s *disabledList) saveLocked(now time.Time) error {
	if s.path == "" {
		return errNoDisabledFile
	}
	for k, e := range s.People {
		if !e.inForce(now) {
			delete(s.People, k)
		}
	}
	for k, e := range s.IdPs {
		if !e.inForce(now) {
			delete(s.IdPs, k)
		}
	}
	return writeJSONFile(s.path, s)
}

// writeJSONFile writes v to path whole, through a temporary file in the same
// directory, synced and renamed, mode 0600: a crash leaves the old content
// or the new, never half of either.
func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// set records (or replaces) an entry, and saves. On a failed save the
// list in memory is left as it was: what is in force is what is on disk.
func (s *disabledList) set(idp bool, key string, e disabledEntry, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.People
	if idp {
		m = s.IdPs
	}
	old, had := m[key]
	m[key] = e
	if err := s.saveLocked(now); err != nil {
		if had {
			m[key] = old
		} else {
			delete(m, key)
		}
		return err
	}
	return nil
}

// setPerson records a person entry as one locked step, and returns what was
// stored. An entry made without a mode keeps the mode of the entry in force
// for the same person (disabling again must not turn a linked-only entry
// strict, nor the reverse); with none in force it is given defaultGuardMode,
// stored explicitly, so that the file says what it does.
func (s *disabledList) setPerson(key string, e disabledEntry, now time.Time) (disabledEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.People[key]
	if e.Mode == "" {
		if had && old.inForce(now) {
			// As stored, not as read: an entry from before the field stays one
			// (it still acts linked-only, and start-up still says to switch it).
			e.Mode = old.Mode
		} else {
			e.Mode = defaultGuardMode
		}
	}
	s.People[key] = e
	if err := s.saveLocked(now); err != nil {
		if had {
			s.People[key] = old
		} else {
			delete(s.People, key)
		}
		return disabledEntry{}, err
	}
	return e, nil
}

// setMode changes the mode of the person entry in force, as one locked step
// (an EnablePerson racing it cannot be undone by it). It says whether one was
// in force, and gives the entry as it was before.
func (s *disabledList) setMode(key, mode string, now time.Time) (disabledEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.People[key]
	if !ok || !e.inForce(now) {
		return disabledEntry{}, false, nil
	}
	old := e
	e.Mode = mode
	s.People[key] = e
	if err := s.saveLocked(now); err != nil {
		s.People[key] = old
		return disabledEntry{}, false, err
	}
	return old, true, nil
}

// lift removes an entry and saves; it says whether one was in force.
func (s *disabledList) lift(idp bool, key string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.People
	if idp {
		m = s.IdPs
	}
	old, had := m[key]
	if !had {
		return false, nil
	}
	delete(m, key)
	if err := s.saveLocked(now); err != nil {
		m[key] = old
		return false, err
	}
	return old.inForce(now), nil
}

func (s *disabledList) idp(entityID string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.IdPs[entityID]
	return ok && e.inForce(now)
}

// namedDisabled is an entry with its key, for listing.
type namedDisabled struct {
	key string
	disabledEntry
}

// list is what is in force, sorted by key.
func (s *disabledList) list(now time.Time) (people, idps []namedDisabled) {
	s.mu.Lock()
	defer s.mu.Unlock()
	collect := func(m map[string]disabledEntry) []namedDisabled {
		var out []namedDisabled
		for k, e := range m {
			if e.inForce(now) {
				out = append(out, namedDisabled{k, e})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
		return out
	}
	return collect(s.People), collect(s.IdPs)
}

// errBadDisable is a request that names nobody, or ends in the past.
var errBadDisable = errors.New("nothing to disable")

// errDisabled is issue() refusing: the person, or their institution, is
// disabled here.
var errDisabled = errors.New("disabled")

// refused says why who may not have anything from this provider, or "".
func (s *server) refused(who *person) string {
	now := s.now()
	switch {
	case s.disabled.idp(who.idp, now):
		return "institution disabled"
	case !configuredIdP(s.cfg, who.idp):
		// Grants outlive a restart and a configuration change: a refresh
		// token, a Kerberos ticket or an SSH certificate bought through an IdP
		// that was since removed from saml { idps } is held to the
		// configuration now, as a new login is (acs.go).
		return "institution not configured"
	case !s.isLocal(who) && s.nestedInFederation(who.idp):
		// An IdP the federation holds beside another it is nested with is not
		// one a new login may use (allowedIdP); what it bought before is held to
		// the same rule, or it would outlive the refusal of the person's account.
		return "institution nested with another"
	case s.localAccountGone(who):
		// A local account is held to the file as a federated person is to the
		// configuration: delete it there and what it bought stops with it.
		return "account removed"
	case s.disabledPerson(who, now):
		return "person disabled"
	case s.disabled.strict(now) && !s.isLocal(who) && !s.identities.namedAt(who, who.idp):
		// A strict entry reaches grants already issued as it reaches a new
		// login: a row the record does not tie to a username at its own
		// institution cannot be shown NOT to be the disabled person's. Nothing
		// is logged or counted here (refused is asked at every use of a grant):
		// loginRefused does, at a login.
		return refusalUnlinked
	}
	return ""
}

// grantRefused is refused for a grant that is RENEWED or ISSUED from a person
// (refresh token, ticket, certificate, token): what an administrator bought
// before the rule, or with a key the metadata has since condemned, is held to
// the rule now (adminhw.go). An account-page session is judged by its own
// handlers, which name the precise reason.
func (s *server) grantRefused(who *person) string {
	if why := s.refused(who); why != "" {
		return why
	}
	if r := s.adminGrantRefusal(who); r != nil {
		if r.outage {
			return refusalAdminOutage
		}
		return refusalAdminKey
	}
	return ""
}

// disabledPerson says whether who is a person disabled, under any username
// or identifier recorded for them (identities.go), or under a sub any of those
// is known by.
func (s *server) disabledPerson(who *person, now time.Time) bool {
	if !s.disabled.anyPerson(now) {
		return false
	}
	names, ids := s.identities.closure(who)
	return s.disabled.personAny(names, ids, now) || s.disabledBySub(ids, now)
}

// loginRefused is refused at the end of a login, in this order:
//
//  1. the disabled list, under every identifier recorded with the login's. A
//     refused login records nothing: it must not tie a person to anybody.
//  2. the guard, while an entry in guardStrict mode is in force. What a record
//     holds is identifiers seen together; an identifier it has never seen
//     cannot be shown NOT to be a disabled person's. So a login is let in only
//     when the record ties it to a username released by its own institution
//     (identities.namedAt): known under an opaque identifier alone is not
//     enough, as the IdP may release the disabled person's next eptid in a
//     row that holds no username. This is the same at every institution: a
//     homonym recorded elsewhere does not narrow it.
//  3. the record. It cannot be written (full, too many identifiers, an
//     institution at its quota): under a strict entry that login is refused
//     rather than let in unrecorded; under linked-only entries it is let in,
//     and the alert says so.
//
// A refusal of 2 or 3 is not "person disabled": the person is not known to be
// the disabled one, and the operator needs to tell the two apart (log, metric).
// Local accounts (isLocal) and the admin socket are not guarded.
func (s *server) loginRefused(who *person) string {
	if why := s.refused(who); why == refusalUnlinked {
		return s.guardRefusal(who, refusalUnlinked, nil)
	} else if why != "" || s.isLocal(who) {
		return why
	}
	strict := s.disabled.strict(s.now())
	if err := s.identities.observe(who); err != nil {
		// The institution at its share is not always the one that logs in: a
		// merge charges the rows of the others.
		full := fullIdP(err)
		if full == "" {
			full = who.idp
		}
		s.logf("identities: ALERT: cannot record the identifiers of a login via %s: %v (institution: %s)", who.idp, err, full)
		if strict {
			return s.guardRefusal(who, refusalUnrecorded, err)
		}
	}
	return ""
}

// What a guard refuses a login for: not a disabled person, but a person the
// record cannot vouch for while a strict entry is in force.
const (
	refusalUnlinked   = "not linked to a known person"
	refusalUnrecorded = "cannot be recorded"

	// An administrator's grant whose key the administrator rule now refuses, or
	// whose key cannot be judged because the FIDO metadata is not current.
	refusalAdminKey    = "administrator key no longer allowed"
	refusalAdminOutage = "administrator key cannot be checked"
)

// guardRefusal logs and counts a guard refusal, and returns its reason.
func (s *server) guardRefusal(who *person, reason string, err error) string {
	metric := "unlinked"
	if reason == refusalUnrecorded {
		metric = "unrecorded"
	}
	s.counters.inc("bridge_guard_refusals_total", metric)
	if !s.guardLogDue(who.idp + "\x00" + reason) {
		return reason
	}
	if err != nil {
		s.logf("guard: refused a login via %s: %s while a strict disable is in force: %v (further ones in the next %s are only counted)", who.idp, reason, err, guardLogWindow)
	} else {
		s.logf("guard: refused a login via %s: %s while a strict disable is in force (further ones in the next %s are only counted)", who.idp, reason, guardLogWindow)
	}
	return reason
}

// refusalLogDue says whether the line that says a login (site: "login" or
// "account") was refused is to be written. A refusal by the guard is one a
// whole campus can meet at once, and guardRefusal has said it: its second line,
// at the login that ends it, is written once per window as the first is. A
// person who is disabled is logged every time, as before.
func (s *server) refusalLogDue(site string, who *person, why string) bool {
	if why != refusalUnlinked && why != refusalUnrecorded {
		return true
	}
	return s.guardLogDue(site + "\x00" + who.idp + "\x00" + why)
}

// guardLogWindow is the least time between two log lines for the same IdP and
// reason; guardLogKeys bounds the keys held (a hostile IdP cannot grow them).
const (
	guardLogWindow = time.Minute
	guardLogKeys   = 256
)

// guardLogDue says whether a guard refusal under key is to be logged now, and
// notes it. The counter counts every refusal whatever this says.
func (s *server) guardLogDue(key string) bool {
	now := s.now()
	s.guardLogMu.Lock()
	defer s.guardLogMu.Unlock()
	if last, ok := s.guardLogged[key]; ok && now.Sub(last) < guardLogWindow {
		return false
	}
	if s.guardLogged == nil {
		s.guardLogged = map[string]time.Time{}
	}
	if len(s.guardLogged) >= guardLogKeys {
		for k, t := range s.guardLogged {
			if now.Sub(t) >= guardLogWindow {
				delete(s.guardLogged, k)
			}
		}
		if len(s.guardLogged) >= guardLogKeys {
			return false
		}
	}
	s.guardLogged[key] = now
	return true
}

// disablePerson records the entry, then revokes. In that order: a
// grant racing the revocation meets the entry in issue().
func (s *server) disablePerson(username, reason, by string, until time.Time) (disabledEntry, revoked, error) {
	return s.disablePersonAs(username, reason, by, until, "")
}

// disablePersonAs is disablePerson in a mode (guardStrict, guardLinkedOnly;
// "" is defaultGuardMode).
func (s *server) disablePersonAs(username, reason, by string, until time.Time, mode string) (disabledEntry, revoked, error) {
	if mode != "" && !validGuardMode(mode) {
		return disabledEntry{}, revoked{}, fmt.Errorf("%w: guard must be %q or %q", errBadDisable, guardStrict, guardLinkedOnly)
	}
	name := username // as typed: a sub is case-sensitive
	username = s.normUsername(username)
	now := s.now()
	if username == "" {
		return disabledEntry{}, revoked{}, fmt.Errorf("%w: a username is required", errBadDisable)
	}
	if !until.IsZero() && !until.After(now) {
		return disabledEntry{}, revoked{}, fmt.Errorf("%w: it would already have ended", errBadDisable)
	}
	e := disabledEntry{Reason: reason, By: by, Since: now, Until: until, Subjects: s.entrySubjects(name), Mode: mode}
	if !strings.Contains(name, "@") {
		e.Sub = name
	}
	e, err := s.disabled.setPerson(username, e, now)
	if err != nil {
		return disabledEntry{}, revoked{}, err
	}
	s.logf("disabled %s (%d known identities, guard %s) by %s until %s: %s", username, len(e.Subjects), e.guardMode(), by, untilText(until), reason)
	if w := e.unlinkedWarning(username); w != "" {
		s.logf("disabled %s: WARNING: %s", username, w)
	}
	r, err := s.revokePerson(username, e.Subjects...)
	if e.guardMode() == guardStrict {
		// After the revocation: what is counted is what the guard cuts that the
		// entry did not name (a session bought before the record held anything).
		r.cut = s.strictCut()
		if r.cut > 0 {
			s.logf("disabled %s: WARNING: %s", username, strictCutWarning(r.cut))
		}
	}
	return e, r, err
}

// strictCut counts the live grants a strict entry refuses: the refresh and
// access tokens held for a row the record does not tie to a username at its
// own institution. A refresh token among them is kept (refresh.go decides the
// guard before it takes the token), and works again if the entry is lifted or
// set linked-only.
func (s *server) strictCut() int {
	// The stores are walked under their own locks: only the holders are copied
	// out there, and the record is asked after they are released.
	var held []*person
	s.refresh.each(func(_ string, g *refreshGrant) {
		held = append(held, g.who)
	})
	s.issued.each(func(_ string, it issuedToken) {
		if it.idp != "" {
			held = append(held, it.who())
		}
	})
	n := 0
	for _, who := range held {
		if !s.isLocal(who) && !s.identities.namedAt(who, who.idp) {
			n++
		}
	}
	return n
}

// strictCutWarning is what the operator is told when a strict entry cuts live
// grants of people it does not name.
func strictCutWarning(n int) string {
	return fmt.Sprintf("being strict, this entry refuses %d live grants (refresh and access tokens) of people the record does not tie to a username at their own institution, whom it does not name; they work again when the entry ends, or is set linked-only with SetGuard", n)
}

// unlinkedWarning says what an entry that links nothing does not do, or "".
// Said in the log and in the answer to the operator: an entry that lists no
// identifier is found only by the username (or sub) typed.
func (e disabledEntry) unlinkedWarning(username string) string {
	if len(e.Subjects) > 0 {
		return ""
	}
	if e.guardMode() == guardStrict {
		return fmt.Sprintf("nothing is recorded for %q: the entry matches that username (or sub) only, and, being strict, refuses every login the record cannot link to a username at its own institution", username)
	}
	return fmt.Sprintf("nothing is recorded for %q: the entry matches that username (or sub) only, and, being linked-only, refuses nobody else: another identifier of the same person is let in", username)
}

// setGuard changes the mode of the person entry in force, an entry made before
// the field included. It says whether one was found and, when the mode is
// strict, how many live grants that refuses (strictCut), in the log and to the
// caller as DisablePerson does.
//
// The cut is reported when the entry BECOMES strict: an entry that was strict
// already refuses what it refused, and counting it again would say it had just
// done so. An entry set linked-only is told what it no longer refuses.
func (s *server) setGuard(username, mode, by string) (guardChange, error) {
	if !validGuardMode(mode) {
		return guardChange{}, fmt.Errorf("%w: guard must be %q or %q", errBadDisable, guardStrict, guardLinkedOnly)
	}
	username = s.normUsername(username)
	was, ok, err := s.disabled.setMode(username, mode, s.now())
	if err != nil || !ok {
		return guardChange{}, err
	}
	c := guardChange{found: true}
	// An entry from before the field loads as linked-only but holds no mode:
	// setting it is a change, it records the mode and ends the start-up alert.
	if was.Mode == mode {
		c.warnings = append(c.warnings, fmt.Sprintf("the entry for %q is already %s: nothing changed", username, mode))
		return c, nil
	}
	s.logf("disabled %s: guard set to %s by %s", username, mode, by)
	switch mode {
	case guardStrict:
		c.cut = s.strictCut()
		if c.cut > 0 {
			s.logf("disabled %s: WARNING: %s", username, strictCutWarning(c.cut))
			c.warnings = append(c.warnings, strictCutWarning(c.cut))
		}
	case guardLinkedOnly:
		w := was
		w.Mode = mode
		msg := w.unlinkedWarning(username)
		if msg == "" {
			msg = fmt.Sprintf("the entry for %q is now linked-only: it refuses what the record links to the person, and nobody else", username)
		}
		s.logf("disabled %s: WARNING: %s", username, msg)
		c.warnings = append(c.warnings, msg)
	}
	return c, nil
}

// A guardChange is what setGuard did: whether an entry was found, how many
// live grants it now cuts, and what the operator has to read.
type guardChange struct {
	found    bool
	cut      int
	warnings []string
}

// warnUnlinkedEntries logs, at start-up, what the operator has to decide:
//   - an entry from before the field (no mode) loaded as linked-only, never
//     strict, so an upgrade locks nobody out; the ALERT names it and says how
//     to switch it to strict once the identifier record is populated;
//   - a strict entry that lists no identifier.
func (s *server) warnUnlinkedEntries() {
	people, _ := s.disabled.list(s.now())
	for _, p := range people {
		if p.Mode == "" {
			s.logf("disabled %s: ALERT: this entry was made before disabling had a guard mode and is linked-only (it refuses what the record links to the person, nobody else): another identifier of the same person is let in. Once the identifier record is populated (the person has logged in since the upgrade, or you know the identifiers), switch it with SetGuard to strict (guard %q) to refuse every login the record cannot link to a username at its own institution", p.key, guardStrict)
			continue
		}
		if len(p.Subjects) == 0 && p.guardMode() == guardStrict {
			s.logf("disabled %s: WARNING: strict, with no identifier recorded: every login the record cannot link to a username at its institution is refused until it ends; set it linked-only to refuse only what is linked", p.key)
		}
	}
}

func (s *server) enablePerson(username, by string) (bool, error) {
	username = s.normUsername(username)
	was, err := s.disabled.lift(false, username, s.now())
	if err == nil && was {
		s.logf("enabled %s by %s", username, by)
	}
	return was, err
}

func (s *server) disableIdP(entityID, reason, by string, until time.Time) (disabledEntry, revoked, error) {
	// Who this provider knows of there, before revoking erases the traces.
	people := s.peopleOf(entityID)
	now := s.now()
	if entityID == "" {
		return disabledEntry{}, revoked{}, fmt.Errorf("%w: an entity ID is required", errBadDisable)
	}
	if !until.IsZero() && !until.After(now) {
		return disabledEntry{}, revoked{}, fmt.Errorf("%w: it would already have ended", errBadDisable)
	}
	e := disabledEntry{Reason: reason, By: by, Since: now, Until: until}
	if err := s.disabled.set(true, entityID, e, now); err != nil {
		return disabledEntry{}, revoked{}, err
	}
	s.logf("disabled IdP %s by %s until %s: %s", entityID, by, untilText(until), reason)
	r, err := s.revokeIdP(entityID)
	for _, u := range people {
		s.broadcast(s.personSubjects(u, s.subjectsOf(u)), now, reason, nil)
	}
	// And everybody in its scopes, whom this provider has no trace of.
	var scopes []string
	if md := s.fed.Metadata(); md != nil {
		if i, ok := md.IdPs[entityID]; ok {
			scopes = i.Scopes
		}
	}
	if len(scopes) > 0 {
		s.broadcast(only(map[string]any{"tenant": map[string]any{"format": "opaque", "id": entityID}}), now, reason, map[string]any{"scopes": scopes})
	}
	return e, r, err
}

func (s *server) enableIdP(entityID, by string) (bool, error) {
	was, err := s.disabled.lift(true, entityID, s.now())
	if err == nil && was {
		s.logf("enabled IdP %s by %s", entityID, by)
	}
	return was, err
}

// normUsername is a username as disabling compares it: without case. Every
// attribute a username comes from compares so -- subject-id (SAML V2.0
// Subject Identifier Attributes 3.3.1), and eduPersonPrincipalName, uid and
// mail, whose schemas declare caseIgnoreMatch -- so "Alice@univ.example" is the
// person disabled as "alice@univ.example", whatever case their IdP sends today.
// normUsername is the one fold of a username: ASCII only, as go-authn/oidc
// returns scoped names (a Kelvin sign U+212A is not a "k": strings.ToLower
// would merge two accounts of an IdP).
func (s *server) normUsername(u string) string { return oidc.ASCIILower(u) }

// subjectsOf are the stable identities of the people known here by name:
// their username, without case, or the sub a relying party knows them by
// (public or pairwise, for any client) -- which is how a person whose IdP
// releases no username can be named at all.
func (s *server) subjectsOf(name string) []string {
	if name == "" {
		return nil
	}
	seen := map[string]bool{}
	s.eachRefresh(func(_ string, g *refreshGrant) { // a grant being rotated names its person too
		if g.who.subject == "" || seen[g.who.subject] {
			return
		}
		if g.who.username != "" && oidc.EqualASCIIFold(g.who.username, name) {
			seen[g.who.subject] = true
			return
		}
		for i := range s.cfg.Clients {
			if g.who.sub(s.cfg.salt, &s.cfg.Clients[i]) == name {
				seen[g.who.subject] = true
				return
			}
		}
	})
	// And from the access tokens still live: a client without refresh tokens
	// leaves nothing else, and the token's sub is the one its client knows.
	s.issued.each(func(_ string, it issuedToken) {
		if it.subject == "" {
			return
		}
		if (it.username != "" && oidc.EqualASCIIFold(it.username, name)) || it.info["sub"] == name {
			seen[it.subject] = true
		}
	})
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// entrySubjects are what a disabled entry lists: subjectsOf (what is live here)
// and every identifier ever recorded for the person (identities.go), as what
// the IdP releases next is not what it released when the grants were made.
// Revocation keeps to subjectsOf: nothing is live under the others.
func (s *server) entrySubjects(name string) []string {
	out := s.subjectsOf(name)
	var subsOf func(id string) []string
	if !strings.Contains(name, "@") { // an address is not a sub
		subsOf = func(id string) []string {
			subs := []string{(&person{subject: id}).sub(s.cfg.salt, &clientBlock{Subject: "public"})}
			for i := range s.cfg.Clients {
				if c := &s.cfg.Clients[i]; c.Subject == "pairwise" {
					subs = append(subs, (&person{subject: id}).sub(s.cfg.salt, c))
				}
			}
			return subs
		}
	}
	recorded := s.identities.subjectsFor(name, subsOf)
	for _, id := range recorded {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func untilText(t time.Time) string {
	if t.IsZero() {
		return "enabled again"
	}
	return t.UTC().Format(time.RFC3339)
}

// disabledBySub says whether who is disabled under a sub a relying party
// knows them by: their public sub, or their pairwise sub for any client.
// Computed, not looked up, so that it matches a person nothing of whom is
// live here -- the case disabling by sub exists for, a person whose IdP
// releases no username.
func (s *server) disabledBySub(ids []string, now time.Time) bool {
	subs := s.disabled.subs(now)
	if len(subs) == 0 {
		return false
	}
	for _, id := range ids {
		who := &person{subject: id}
		if id == "" {
			continue
		}
		if slices.Contains(subs, who.sub(s.cfg.salt, &clientBlock{Subject: "public"})) {
			return true
		}
		for i := range s.cfg.Clients {
			if c := &s.cfg.Clients[i]; c.Subject == "pairwise" && slices.Contains(subs, who.sub(s.cfg.salt, c)) {
				return true
			}
		}
	}
	return false
}

// strict says whether a person entry in guardStrict mode is in force.
func (s *disabledList) strict(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.People {
		if e.inForce(now) && e.guardMode() == guardStrict {
			return true
		}
	}
	return false
}

// get is the person entry in force under username (folded).
func (s *disabledList) get(username string, now time.Time) (disabledEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.People[oidc.ASCIILower(username)]
	if !ok || !e.inForce(now) {
		return disabledEntry{}, false
	}
	return e, true
}

// anyPerson says whether any person entry is in force.
func (s *disabledList) anyPerson(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.People {
		if e.inForce(now) {
			return true
		}
	}
	return false
}

// personAny says whether an entry in force is under any of these usernames
// (folded) or lists any of these identifiers.
func (s *disabledList) personAny(names, ids []string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		if e, ok := s.People[oidc.ASCIILower(n)]; ok && e.inForce(now) {
			return true
		}
	}
	for _, e := range s.People {
		if !e.inForce(now) {
			continue
		}
		for _, id := range ids {
			if slices.Contains(e.Subjects, id) {
				return true
			}
		}
	}
	return false
}

// subs are the subs of the person entries in force.
func (s *disabledList) subs(now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, e := range s.People {
		if e.Sub != "" && e.inForce(now) {
			out = append(out, e.Sub)
		}
	}
	return out
}
