// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The administrators' view of the clients (design 6.1): what is registered,
// read only. A change goes through the gate of clientgate.go, which this page
// does not use. Everything shown comes from a configuration file or from a
// database row, so it is bounded here and escaped by the template.

const (
	portalTextMax = 200 // runes of a name, a URI or a reason on a page
	portalListMax = 64  // URIs or scopes of one client on a page
)

// portalText bounds a text for a page: at most max runes, and a rune that is
// not printable becomes U+FFFD, so that a control or a bidirectional override
// cannot reshape the page. The template escapes the result.
func portalText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			b.WriteString("…")
			break
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			r = '�'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func portalTexts(in []string, max int) []string {
	out := make([]string, 0, min(len(in), portalListMax))
	for i, v := range in {
		if i == portalListMax {
			out = append(out, "…")
			break
		}
		out = append(out, portalText(v, max))
	}
	return out
}

func portalTime(unix int64) string {
	if unix <= 0 {
		return ""
	}
	return time.Unix(unix, 0).UTC().Format(accountTimeLayout)
}

// clientView is one client as the page shows it.
type clientView struct {
	ID, Name, Source, Status    string
	Href                        string // the ID as one escaped path segment
	Configured                  bool
	WithinCeiling               bool
	CreatedBy                   string
	Requester, Expires          string // of a pending client: who asked, and when the request ends
	CanApprove                  bool   // pending, and the viewer may approve it
	Created, LastUsed, Review   string
	Auth                        string
	Redirects, Scopes, Accounts []string
}

func configuredPortalClient(c *clientBlock) clientView {
	auth := "client_secret_basic"
	if c.public() {
		auth = "none"
	}
	return clientView{
		ID: portalText(c.ID, clientIDMax), Href: url.PathEscape(c.ID), Name: portalText(c.Name, portalTextMax), Configured: true, Status: clientActive, WithinCeiling: true,
		Auth: auth, Redirects: portalTexts(c.RedirectURIs, portalTextMax), Scopes: portalTexts(c.Scopes, 64), Accounts: portalTexts(c.Accounts, 16),
	}
}

func storedPortalClient(rc *regClient) clientView {
	row := rc.row
	pc := clientView{
		ID: row.ID, Href: url.PathEscape(row.ID), Name: portalText(row.Name, portalTextMax), Source: portalText(row.Source, 16), Status: rc.status,
		WithinCeiling: row.WithinCeiling, CreatedBy: portalText(row.CreatedBy, 64),
		Created: portalTime(row.CreatedAt), LastUsed: portalTime(row.LastUsed), Review: portalTime(row.ReviewAt),
		Auth: portalText(row.Auth, 32),
	}
	if rc.status == clientPending {
		pc.Requester = portalText(row.requester(), 64)
		pc.Expires = portalTime(row.requestedAt().Unix() + int64(pendingLifetime/time.Second))
	}
	if rc.block != nil {
		pc.Redirects = portalTexts(rc.block.RedirectURIs, portalTextMax)
		pc.Scopes = portalTexts(rc.block.Scopes, 64)
		pc.Accounts = portalTexts(rc.block.Accounts, 16)
	} else {
		pc.Redirects = portalTexts(row.RedirectURIs, portalTextMax)
		pc.Scopes = portalTexts(row.Scopes, 64)
		pc.Accounts = portalTexts(row.Accounts, 16)
	}
	return pc
}

// clientsEntry is what the two GET pages share: the portal is on, the request
// is a GET, a session of an administrator whose step-up is recent. It answers
// the request itself when any of that is not so.
func (s *server) clientsEntry(w http.ResponseWriter, r *http.Request) (csrf string, ok bool) {
	if !s.clientPortalOn() || r.Method != http.MethodGet {
		http.NotFound(w, r)
		return "", false
	}
	addr := s.clientAddr(r)
	if s.accountThrottled(w, addr) {
		return "", false
	}
	k, sess, found := s.session(r)
	if !found {
		http.Redirect(w, r, s.cfg.Issuer+"/account", http.StatusFound)
		return "", false
	}
	if why := s.adminRefusal(sess); why != "" {
		s.logf("account: audit: client list refused for %s from %s: %s", orUnnamed(sess.who.username), addr, why)
		s.counters.inc("bridge_logins_total", "client_portal_refused")
		msg := "You may not see the clients."
		if sess.credential != "" && s.isAdmin(sess.who) && strings.Contains(why, "older") {
			msg = "Confirm again with your key, then open this page within three minutes."
		}
		s.page(w, http.StatusForbidden, msg)
		return "", false
	}
	return s.accountCSRF(k), true
}

func (s *server) accountClients(w http.ResponseWriter, r *http.Request) {
	csrf, ok := s.clientsEntry(w, r)
	if !ok {
		return
	}
	var configured, stored []clientView
	for i := range s.cfg.Clients {
		configured = append(configured, configuredPortalClient(&s.cfg.Clients[i]))
	}
	for _, rc := range s.clients.list() {
		if rc.status == clientDeleted || rc.row == nil {
			continue
		}
		stored = append(stored, storedPortalClient(rc))
	}
	sort.Slice(stored, func(i, j int) bool {
		if stored[i].Name != stored[j].Name {
			return stored[i].Name < stored[j].Name
		}
		return stored[i].ID < stored[j].ID
	})
	sn := s.clients.snap.Load()
	var quarantined []string
	for k, why := range sn.quarantined {
		quarantined = append(quarantined, portalText(k, 80)+": "+portalText(why, portalTextMax))
	}
	sort.Strings(quarantined)
	if len(quarantined) > maxQuarantineReported {
		quarantined = quarantined[:maxQuarantineReported]
	}
	// Policy warnings of the load (design 5.2): clients that no longer meet a
	// rule, kept and served. Bounded and escaped like the quarantine.
	var warnings []string
	sorted := append([]string(nil), sn.warnings...)
	sort.Strings(sorted)
	for _, w := range sorted {
		if len(warnings) == maxQuarantineReported {
			break
		}
		warnings = append(warnings, portalText(w, portalTextMax))
	}
	// With two administrators or more, the changes the other ones made since this
	// one last looked are said first (design 6.5); the count is then reset.
	banner, chainBroken := 0, false
	if sess, _, found := s.sessionOf(r); found && len(s.cfg.Local.adminSet) >= 2 {
		n, last, broke, err := s.clients.audit.unseen(sess)
		if err != nil {
			s.logf("account: audit: client list: reading the audit log for %s: %v", sess, err)
			// Nothing is not "no changes": say that the count is unknown.
			warnings = append([]string{"changes by other administrators could not be checked: the audit log could not be read"}, warnings...)
		} else {
			banner, chainBroken = n, broke
			// A chain with anything wrong does not move the mark: its numbers are
			// not to be trusted with it.
			if last > 0 && !broke {
				if err := s.clients.audit.markSeen(sess, last); err != nil {
					s.logf("account: audit: client list: remembering what %s saw: %v", sess, err)
				}
			}
		}
	} else if ok, err := s.clients.audit.intact(); err != nil {
		s.logf("account: audit: client list: reading the audit log: %v", err)
		// An unreadable log is not an intact one.
		warnings = append([]string{"the audit chain could not be checked: the audit log could not be read"}, warnings...)
	} else {
		chainBroken = !ok
	}
	s.render(w, http.StatusOK, "clients", map[string]any{
		"CSRF": csrf, "Configured": configured, "Stored": stored, "Quarantined": quarantined, "Warnings": warnings,
		"Degraded": portalText(s.clients.degraded(), portalTextMax), "Banner": banner, "ChainBroken": chainBroken,
	})
}

// sessionOf is the login of the administrator whose session carries r.
func (s *server) sessionOf(r *http.Request) (string, *accountSession, bool) {
	_, sess, found := s.session(r)
	who := ""
	if sess != nil {
		who = sess.who.username
	}
	return who, sess, found
}

// auditView is one line of a client's history on its page.
type auditView struct {
	When, Admin, Action, Broken string
}

// clientHistory is the newest rows of the audit chain that concern client id, and
// whether the chain is broken anywhere (a break is shown as such, not hidden).
func (s *server) clientHistory(id string) (rows []auditView, broken bool) {
	es, err := s.clients.audit.entries()
	if err != nil {
		return []auditView{{Broken: portalText(err.Error(), portalTextMax)}}, true
	}
	for i := len(es) - 1; i >= 0; i-- {
		e := es[i]
		if e.Broken != "" {
			broken = true
		}
		if e.Client != id && e.Broken == "" {
			continue
		}
		if len(rows) < maxAuditShown {
			when := ""
			if e.At != 0 {
				when = time.Unix(e.At, 0).UTC().Format("2006-01-02 15:04 MST")
			}
			rows = append(rows, auditView{When: when,
				Admin: portalText(e.Admin, 64), Action: portalText(e.Action, 64), Broken: portalText(e.Broken, portalTextMax)})
		}
	}
	return rows, broken
}

// accountClientDetail is /account/clients/{id}.
func (s *server) accountClientDetail(w http.ResponseWriter, r *http.Request) {
	// The ID is ONE escaped path segment (clientView.Href): "/", "?" and "#" in
	// an ID travel as %2F, %3F and %23, so the segment is cut from the escaped
	// path and decoded last. A raw "/" is a path inside an ID, and refused.
	seg := strings.TrimPrefix(r.URL.EscapedPath(), "/account/clients/")
	id, err := url.PathUnescape(seg)
	if err != nil || id == "" || len(id) > clientIDMax || strings.Contains(seg, "/") {
		http.NotFound(w, r)
		return
	}
	csrf, ok := s.clientsEntry(w, r)
	if !ok {
		return
	}
	var pc clientView
	if b, ok := s.cfg.client(id); ok {
		pc = configuredPortalClient(b)
	} else if rc, ok := s.clients.snap.Load().clients[id]; ok && rc.status != clientDeleted && rc.row != nil {
		pc = storedPortalClient(rc)
		// The approval is offered to whom the gate would let approve, by the same
		// rule (the key is only known at the gate, which checks it as well).
		if who, _, found := s.sessionOf(r); found && rc.status == clientPending && checkOtherThanRequester(rc.row, who, "") == nil {
			pc.CanApprove = true
		}
	} else {
		http.NotFound(w, r)
		return
	}
	hist, broken := s.clientHistory(id)
	// The page runs the gate script (same origin), so it may fetch from it.
	pageHeadersScript(w, "'self'")
	w.WriteHeader(http.StatusOK)
	s.show(w, "clientdetail", map[string]any{"CSRF": csrf, "C": pc, "History": hist, "ChainBroken": broken})
}

// accountClientNew is /account/clients/new: the form of the create action. The
// form itself does nothing; the gate script asks for the key and finishes.
func (s *server) accountClientNew(w http.ResponseWriter, r *http.Request) {
	csrf, ok := s.clientsEntry(w, r)
	if !ok {
		return
	}
	pageHeadersScript(w, "'self'")
	w.WriteHeader(http.StatusOK)
	s.show(w, "clientnew", map[string]any{"CSRF": csrf, "MaxName": maxClientNameBytes, "Auths": storedAuths})
}
