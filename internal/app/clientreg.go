package app

// Client registration, slice 1 (docs/design/client-registration.md, §5.7 and
// §5.6): the configuration side of registering clients from the web portal.
// What is here is the foundation and nothing a person can reach yet: the
// `client_registration { }` block, which is the CEILING a web session can never
// raise, the per-client `scopes` list, and the reservation of the `bc-` prefix
// of server-generated client IDs. The stored rows are in clientrow.go and the
// redirect URI rules in clientredirect.go.

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	// storedClientPrefix starts every client ID the provider generates. A
	// configured client may not use it, so that "configured clients win every
	// lookup" holds by construction (design 4.1).
	storedClientPrefix = "bc-"

	defaultMaxClients  = 500
	maxMaxClients      = 100000
	defaultReviewAfter = 8760 * time.Hour // a year
	maxNotifyTo        = 16
	maxReservedNames   = 256
	maxReservedNameLen = 64
)

// registrableScopes are the scopes a client registered from the web may hold,
// and so the only ones the ceiling may list. The scopes that open the bridge's
// own services (ssh, nfs, kerberos, wireguard, ssf) stay configuration-only.
var registrableScopes = []string{"openid", "profile", "email", "eduperson", "groups"}

// The ceiling of what a client registered from the web portal may be. A web
// session cannot change the configuration file, so the ceiling holds even when
// an administrator's key or session is stolen. Absent, the feature is off.
//
// This slice only reads and validates the block; nothing registers a client
// yet.
type clientRegistrationBlock struct {
	// RedirectHosts are the hosts a registered redirect URI may have: exact
	// names, or ".suffix" entries that match on a label boundary. A suffix that
	// is a public suffix (".github.io", ".org") is refused at load.
	RedirectHosts []string `hcl:"redirect_hosts"`

	// Scopes are the scopes a registered client may hold: openid by default,
	// and any of openid, profile, email, eduperson and groups.
	Scopes []string `hcl:"scopes,optional"`

	// Accounts are the kinds of account a registered client may take: "local",
	// "federated", or both (the default).
	Accounts []string `hcl:"accounts,optional"`

	// ReservedNames are display names no registered client may take, so that an
	// administrator cannot register "IT Security" or the institution's own
	// brand. The issuer's host and the IdPs' names are added by the portal.
	ReservedNames []string `hcl:"reserved_names,optional"`

	// MaxClients bounds the stored clients, active, disabled and pending: 500
	// by default.
	MaxClients int `hcl:"max_clients,optional"`

	// ReviewAfter is how long a registered client lives before an administrator
	// must confirm it again: "8760h" (a year) by default.
	ReviewAfter string `hcl:"review_after,optional"`

	// NotifyTo are the mail addresses told of every change to a stored client
	// (request, approval, rotation, disabling, enabling, deletion), in addition
	// to the administrators: the people who answer for the registry and who are
	// not necessarily its administrators. Required.
	NotifyTo []string `hcl:"notify_to,optional"`

	// SingleAdminWithinCeiling is the explicit opt-in to the old shortcut: a
	// client inside the ceiling is active at its creation, with one
	// administrator. Absent (false), every creation waits for a different
	// administrator to approve it, and the provider needs two administrators.
	SingleAdminWithinCeiling bool `hcl:"single_admin_within_ceiling,optional"`

	hosts       hostCeiling
	reviewAfter time.Duration
}

// check validates the block. c is the whole configuration, whose local block
// has been checked already (so that its admins are known).
func (b *clientRegistrationBlock) check(c *config) error {
	// Refused without the state block, as SSF is: a registered client is a row
	// of the database, and without one it would be forgotten at every restart.
	if c.State == nil {
		return errors.New("needs a state block: a registered client is kept in the state database")
	}
	if c.Local == nil || len(c.Local.adminSet) == 0 {
		return errors.New("needs local { admins }: clients are registered by an administrator, from the web portal")
	}
	// A notification sink (design 6.5): a silent registration by one key is
	// what the second pair of eyes is for. With mail, every other administrator
	// is told; with two administrators, the other sees it at the next step-up.
	// Always two administrators: a creation or a widening waits for a different
	// one, unless single_admin_within_ceiling is set explicitly.
	if len(c.Local.adminSet) < 2 && !b.SingleAdminWithinCeiling {
		return errors.New("needs at least two admins: a client is approved by an administrator other than the one who asked (single_admin_within_ceiling = true keeps the old shortcut for requests inside the ceiling)")
	}
	// notify_to: addresses told of every change besides the administrators.
	if len(b.NotifyTo) == 0 {
		return errors.New("notify_to is required: at least one address told of every client change, besides the administrators")
	}
	if c.Mail == nil {
		return errors.New("notify_to needs a mail block to send the notices")
	}
	if len(b.NotifyTo) > maxNotifyTo {
		return fmt.Errorf("notify_to: %d addresses, at most %d", len(b.NotifyTo), maxNotifyTo)
	}
	seenTo := map[string]bool{}
	for i, a := range b.NotifyTo {
		m, err := mailAddr(a)
		if err != nil || m != a {
			return fmt.Errorf("notify_to[%d]: %q is not a bare mail address", i, a)
		}
		k := strings.ToLower(a)
		if seenTo[k] {
			return fmt.Errorf("notify_to: %q is listed twice", a)
		}
		seenTo[k] = true
	}
	var err error
	if b.hosts, err = newHostCeiling(b.RedirectHosts); err != nil {
		return fmt.Errorf("redirect_hosts: %w", err)
	}
	if b.Scopes == nil {
		b.Scopes = []string{"openid"}
	}
	if err := checkScopeList(b.Scopes); err != nil {
		return fmt.Errorf("scopes: %w", err)
	}
	for _, s := range b.Scopes {
		if !slices.Contains(registrableScopes, s) {
			return fmt.Errorf("scopes: %q cannot be registered from the web; only %s", s, strings.Join(registrableScopes, ", "))
		}
	}
	if err := (&clientBlock{Accounts: b.Accounts}).checkAccounts(c.Local != nil); err != nil {
		return err
	}
	if b.Accounts == nil {
		b.Accounts = []string{accountsLocal, accountsFederated}
	}
	if len(b.ReservedNames) > maxReservedNames {
		return fmt.Errorf("reserved_names: %d names; at most %d", len(b.ReservedNames), maxReservedNames)
	}
	for _, n := range b.ReservedNames {
		if n == "" || len([]rune(n)) > maxReservedNameLen {
			return fmt.Errorf("reserved_names: %q is empty or longer than %d characters", n, maxReservedNameLen)
		}
	}
	switch {
	case b.MaxClients == 0:
		b.MaxClients = defaultMaxClients
	case b.MaxClients < 0 || b.MaxClients > maxMaxClients:
		return fmt.Errorf("max_clients = %d: between 1 and %d", b.MaxClients, maxMaxClients)
	}
	b.reviewAfter = defaultReviewAfter
	if b.ReviewAfter != "" {
		d, err := time.ParseDuration(b.ReviewAfter)
		if err != nil || d <= 0 {
			return fmt.Errorf("review_after = %q: a positive duration like \"8760h\"", b.ReviewAfter)
		}
		b.reviewAfter = d
	}
	return nil
}

// withinCeiling says whether a client's redirect URIs, scopes and accounts are
// all inside the ceiling. A client that is not needs a second administrator
// (design 6.3).
func (b *clientRegistrationBlock) withinCeiling(redirects []redirectURI, scopes, accounts []string) bool {
	for _, r := range redirects {
		if !b.hosts.allows(r.Host) {
			return false
		}
	}
	for _, s := range scopes {
		if !slices.Contains(b.Scopes, s) {
			return false
		}
	}
	if len(accounts) == 0 {
		return false
	}
	for _, a := range accounts {
		if !slices.Contains(b.Accounts, a) {
			return false
		}
	}
	return true
}

// hostCeiling is the redirect_hosts list: exact hosts, and suffixes that match
// on a label boundary.
type hostCeiling struct {
	exact    map[string]bool
	suffixes []string // ".apps.example.org"
}

func newHostCeiling(entries []string) (hostCeiling, error) {
	h := hostCeiling{exact: map[string]bool{}}
	if len(entries) == 0 {
		return h, errors.New("empty: the hosts a registered client may redirect to")
	}
	if len(entries) > 256 {
		return h, fmt.Errorf("%d entries; at most 256", len(entries))
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if seen[e] {
			return h, fmt.Errorf("%q twice", e)
		}
		seen[e] = true
		if suffix, ok := strings.CutPrefix(e, "."); ok {
			if err := checkRedirectHost(suffix); err != nil {
				return h, fmt.Errorf("%q: %w", e, err)
			}
			// A suffix that is somebody's registry (".org", ".co.uk",
			// ".github.io") would put every host below it inside the ceiling.
			// An unlisted single label ("example") is its own public suffix
			// under the PSL's default rule, so it is refused too.
			if ps, _ := publicsuffix.PublicSuffix(suffix); ps == suffix {
				return h, fmt.Errorf("%q: %q is a public suffix; name a host under it", e, suffix)
			}
			h.suffixes = append(h.suffixes, e)
			continue
		}
		if err := checkRedirectHost(e); err != nil {
			return h, fmt.Errorf("%q: %w", e, err)
		}
		h.exact[e] = true
	}
	return h, nil
}

// allows says whether host (canonical, lower case) is in the list.
func (h hostCeiling) allows(host string) bool {
	if h.exact[host] {
		return true
	}
	for _, s := range h.suffixes {
		// On a label boundary: ".example.org" holds "a.example.org", never
		// "evilexample.org" and never "example.org" itself.
		if strings.HasSuffix(host, s) && len(host) > len(s) {
			return true
		}
	}
	return false
}

// checkScopeList validates a list of scopes: non-empty, each a scope token (RFC
// 6749 3.3), no duplicates, and openid among them, since every login asks it.
func checkScopeList(scopes []string) error {
	if len(scopes) > 32 {
		return fmt.Errorf("%d scopes; at most 32", len(scopes))
	}
	seen := map[string]bool{}
	for _, s := range scopes {
		if !validScopeToken(s) {
			return fmt.Errorf("%q is not a scope (RFC 6749 3.3)", s)
		}
		if seen[s] {
			return fmt.Errorf("%q twice", s)
		}
		seen[s] = true
	}
	if !seen["openid"] {
		return errors.New(`"openid" is missing: every login asks for it`)
	}
	return nil
}

// validScopeToken is RFC 6749 3.3's scope-token: one or more of
// %x21 / %x23-5B / %x5D-7E, at most 128 of them.
func validScopeToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0x21 || (b >= 0x23 && b <= 0x5B) || (b >= 0x5D && b <= 0x7E) {
			continue
		}
		return false
	}
	return true
}

// scopeRefused is the first of scopes that this client's `scopes` list does not
// hold, "" when none or when the client has no list. No list is today's
// behaviour: every scope the bridge offers, gated only by the client's own
// flags (ssh_certificates and the like). With one, a login asks for nothing
// outside it.
func (c *clientBlock) scopeRefused(scopes []string) string {
	if len(c.Scopes) == 0 {
		return ""
	}
	for _, s := range scopes {
		if !slices.Contains(c.Scopes, s) {
			return s
		}
	}
	return ""
}

// clipScopes is the scopes of a grant this client may still have: all of them
// when it has no list, else those the list holds, in the grant's order. It never
// adds one.
func (c *clientBlock) clipScopes(granted []string) []string {
	if len(c.Scopes) == 0 {
		return granted
	}
	var out []string
	for _, s := range granted {
		if slices.Contains(c.Scopes, s) {
			out = append(out, s)
		}
	}
	return out
}

// checkReservedID refuses a configured client ID that could be taken for a
// generated one. Case-insensitive, so that "BC-..." is no look-alike either.
//
// It also refuses the IDs the portal cannot link to: "." and ".." (a browser
// folds them out of the path) and one longer than clientIDMax, which the detail
// page answers 404.
func checkReservedID(id string) error {
	if id == "." || id == ".." {
		return fmt.Errorf("%q cannot be the segment of a URL: give another ID", id)
	}
	if len(id) > clientIDMax {
		return fmt.Errorf("an ID of %d bytes: at most %d", len(id), clientIDMax)
	}
	if len(id) >= len(storedClientPrefix) && strings.EqualFold(id[:len(storedClientPrefix)], storedClientPrefix) {
		return fmt.Errorf("the prefix %q is reserved for the clients registered from the web portal; give it another ID", storedClientPrefix)
	}
	return nil
}
