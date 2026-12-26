// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The actions of the client portal (design 6.1, 6.6): create, rotate, disable,
// enable and delete. Each is a clientActionSpec that the per-action gate
// (clientgate.go) runs ONCE, after a WebAuthn assertion over the digest of
// exactly these parameters. The gate has already refused a stranger, counted the
// change against the hourly limit and checked that the client is still the row
// the administrator saw (ClientFP); what is left here is the action itself, and
// each one writes through changeIf with that same fingerprint, so that the check
// and the write are one step under the registry's lock.
//
// Edit is not here: design 6.1 has no edit route. Approve and reject are: a
// create or an enable that leaves a client outside the ceiling makes it pending
// (design 6.3, 6.6), and a second administrator, who is not the one who asked,
// approves or rejects it. With a single administrator such a request is refused
// outright (403): there is nobody to approve it.

// createParams are the parameters of "create" and their longest values, in bytes.
// The gate refuses any other name and any longer value before an assertion is
// asked for.
var createParams = map[string]int{
	"name":             maxClientNameBytes,
	"auth":             32,
	"redirect_uris":    maxRedirectURIs * (maxRedirectURILen + 2),
	"scopes":           512,
	"accounts":         64,
	"jwks":             maxClientJWKSLen,
	"refresh_lifetime": 16,
}

// rotateOverlaps are the overlaps design 6.6 allows, by the value the form posts.
var rotateOverlaps = map[string]time.Duration{
	"0":   0,
	"1h":  time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// defaultClientActions is the actions the portal offers.
func defaultClientActions() map[string]*clientActionSpec {
	return map[string]*clientActionSpec{
		"create":  {Params: createParams, Run: runCreateClient},
		"rotate":  {Client: true, Params: map[string]int{"overlap": 8, "revoke": 2}, Run: runRotateClient},
		"disable": {Client: true, Run: runDisableClient},
		"enable":  {Client: true, Params: map[string]int{"rotate": 2}, Run: runEnableClient},
		"delete":  {Client: true, Run: runDeleteClient},
		"approve": {Client: true, Run: runApproveClient},
		"reject":  {Client: true, Run: runRejectClient},
		// Not about a client: it removes a passkey of a local account.
		"remove-passkey": {Params: map[string]int{"login": 64, "key": 64}, Run: runRemovePasskey},
	}
}

// parseCreateParams reads the parameters of "create" into what the registry
// takes. It decides nothing about the ceiling, the name or the redirect URIs;
// those are checked by the callers that know the configuration. Every value is
// bounded already by the gate, and again here, since the fuzz target calls this
// on its own.
func parseCreateParams(p map[string]string) (newClientIn, error) {
	var in newClientIn
	for k, max := range createParams {
		if len(p[k]) > max || !utf8.ValidString(p[k]) || strings.ContainsRune(p[k], 0) {
			return in, fmt.Errorf("%s: too long, or not text", k)
		}
	}
	for k := range p {
		if _, ok := createParams[k]; !ok {
			return in, fmt.Errorf("%s: not a parameter of create", k)
		}
	}
	in.Name = p["name"]
	if in.Name == "" {
		return in, errors.New("name: required")
	}
	// No default: the form always sends one, and a request that omits it is not
	// the form's.
	in.Auth = p["auth"]
	if !slices.Contains(storedAuths, in.Auth) {
		return in, errors.New("auth: client_secret_basic, client_secret_post, private_key_jwt or none")
	}
	for _, line := range strings.Split(p["redirect_uris"], "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(in.RedirectURIs) >= maxRedirectURIs {
			return in, fmt.Errorf("redirect_uris: at most %d", maxRedirectURIs)
		}
		in.RedirectURIs = append(in.RedirectURIs, line)
	}
	if len(in.RedirectURIs) == 0 {
		return in, errors.New("redirect_uris: at least one")
	}
	in.Scopes = strings.Fields(strings.ReplaceAll(p["scopes"], ",", " "))
	if len(in.Scopes) == 0 {
		in.Scopes = []string{"openid"}
	}
	in.Accounts = strings.Fields(strings.ReplaceAll(p["accounts"], ",", " "))
	if len(in.Accounts) == 0 {
		return in, errors.New("accounts: local, federated or both")
	}
	switch {
	case in.Auth == "private_key_jwt" && p["jwks"] == "":
		return in, errors.New("jwks: private_key_jwt needs the public keys")
	case in.Auth != "private_key_jwt" && p["jwks"] != "":
		return in, errors.New("jwks: only private_key_jwt takes keys")
	}
	in.JWKS = []byte(p["jwks"])
	if in.Auth != "private_key_jwt" {
		in.JWKS = nil
	}
	if rl := p["refresh_lifetime"]; rl != "" {
		d, err := time.ParseDuration(rl)
		if err != nil || d <= 0 || d > maxStoredRefresh {
			return in, errors.New("refresh_lifetime: a duration up to 720h")
		}
		in.RefreshLifetime = rl
	}
	return in, nil
}

// storedAnyway turns "the change is stored, only the registry file was not
// written" into success with a warning: the change stands and is served, so the
// action must go on to its epilogue (revocation, the secret in the answer, the
// audit row and the notices). Any other error comes back unchanged.
func (in *gatedAction) storedAnyway(err error) error {
	if err == nil || errors.Is(err, errRegistryFileNotWritten) || errors.Is(err, errRegistryReadBack) {
		in.stored = true
	}
	if errors.Is(err, errRegistryFileNotWritten) {
		in.warnings = append(in.warnings, "the change was made, but the registry file could not be written; it is rewritten at the next start")
		return nil
	}
	return err
}

// registryFailure maps a registry refusal to the status that says it.
func registryFailure(err error) *actionError {
	switch {
	case errors.Is(err, errClientChanged):
		return &actionError{http.StatusConflict, "the client changed since you started; look again"}
	case errors.Is(err, errClientUnknown):
		return &actionError{http.StatusNotFound, "no such client"}
	case errors.Is(err, errRegistryReadOnly):
		return &actionError{http.StatusServiceUnavailable, "this process does not hold the registry"}
	case errors.Is(err, errSelfApproval), errors.Is(err, errNeedsSecondAdmin), errors.Is(err, errCreatorMustAsk), errors.Is(err, errRequestExpired):
		return &actionError{http.StatusForbidden, err.Error()}
	}
	return &actionError{http.StatusUnprocessableEntity, err.Error()}
}

// configuredClientNames are the display names of the clients in the file, which
// no stored client may take (the stored ones are checked under the registry's
// lock, by create).
func (s *server) configuredClientNames() []string {
	var out []string
	for _, c := range s.cfg.Clients {
		out = append(out, c.ID)
		if c.Name != "" {
			out = append(out, c.Name)
		}
	}
	return out
}

func runCreateClient(s *server, in *gatedAction) (any, *actionError) {
	r := s.clients
	if r == nil || r.ceiling == nil {
		return nil, &actionError{http.StatusServiceUnavailable, "client registration is not configured"}
	}
	c, err := parseCreateParams(in.Params)
	if err != nil {
		return nil, &actionError{http.StatusBadRequest, err.Error()}
	}
	reserved := append(slices.Clone(r.ceiling.ReservedNames), r.issuerHost)
	if c.Name, err = checkClientName(c.Name, reserved, s.configuredClientNames()); err != nil {
		return nil, &actionError{http.StatusUnprocessableEntity, err.Error()}
	}
	if err := checkScopeList(c.Scopes); err != nil {
		return nil, &actionError{http.StatusUnprocessableEntity, "scopes: " + err.Error()}
	}
	for _, sc := range c.Scopes {
		if !slices.Contains(registrableScopes, sc) {
			return nil, &actionError{http.StatusUnprocessableEntity, fmt.Sprintf("scopes: %q cannot be registered from the web", sc)}
		}
	}
	if err := (&clientBlock{Accounts: c.Accounts}).checkAccounts(true); err != nil {
		return nil, &actionError{http.StatusUnprocessableEntity, err.Error()}
	}
	if _, err := checkRedirectURIs(c.RedirectURIs, r.issuerHost); err != nil {
		return nil, &actionError{http.StatusUnprocessableEntity, err.Error()}
	}
	c.CreatedBy, c.Credential, c.AAGUID = in.Admin, in.Credential, in.AAGUID
	// Always two administrators, with no opt-out: every creation is pending
	// until a different administrator approves it. With one administrator
	// nobody can: refused.
	if !s.hasOtherAdmin(in.Admin) {
		return nil, registryFailure(errNeedsSecondAdmin)
	}
	c.Status = clientPending
	row, secret, err := r.create(c)
	if err = in.storedAnyway(err); err != nil {
		return nil, registryFailure(err)
	}
	in.Client = row.ID
	out := map[string]string{"id": row.ID, "name": row.Name, "status": row.Status}
	if secret != "" {
		out["secret"] = secret
	}
	return out, nil
}

// rotate gives c a new secret. During the overlap the old one still answers; with
// none it stops at once. The new secret is returned to be shown once.
func (s *server) rotateSecret(c *storedClient, now time.Time, overlap time.Duration) (string, error) {
	if c.Auth != "client_secret_basic" && c.Auth != "client_secret_post" {
		return "", errors.New("only a client with a secret has one to rotate; replacing keys is not offered yet")
	}
	secret, err := newClientSecret()
	if err != nil {
		return "", err
	}
	if overlap > 0 {
		c.SecretHashPrev, c.SecretPrevUntil = c.SecretHash, now.Add(overlap).Unix()
	} else {
		c.SecretHashPrev, c.SecretPrevUntil = "", 0
	}
	c.SecretAlg, c.SecretHash = secretAlgV1, hashClientSecret(s.clients.sk, c.ID, secret)
	return secret, nil
}

func runRotateClient(s *server, in *gatedAction) (any, *actionError) {
	overlap, ok := rotateOverlaps[cmp0(in.Params["overlap"], "0")]
	if !ok {
		return nil, &actionError{http.StatusBadRequest, "overlap: 0, 1h, 24h or 7d"}
	}
	revoke := false
	switch in.Params["revoke"] {
	case "", "0":
	case "1":
		// Rotate and revoke is for a suspected leak: no overlap, and the grants go.
		revoke, overlap = true, 0
	default:
		return nil, &actionError{http.StatusBadRequest, "revoke: 0 or 1"}
	}
	var secret string
	forcedNoOverlap := false
	err := s.clients.changeIf(in.Client, in.Admin, in.ClientFP, func(c *storedClient, now time.Time) (err error) {
		if c.Status != clientActive && c.Status != clientDisabled {
			return errors.New("only an active or disabled client can be rotated")
		}
		if c.Status != clientActive {
			// A disabled client is disabled because its secret is in doubt: the
			// secret it had must not answer again as an "overlap".
			overlap, forcedNoOverlap = 0, true
		}
		secret, err = s.rotateSecret(c, now, overlap)
		return err
	})
	if err = in.storedAnyway(err); err != nil {
		return nil, registryFailure(err)
	}
	out := map[string]any{"id": in.Client, "secret": secret, "overlap": cmp0(in.Params["overlap"], "0")}
	if revoke || forcedNoOverlap {
		out["overlap"] = "0"
	}
	if revoke {
		out["revoked"] = s.revokeClient(in.Client).view()
	}
	return out, nil
}

func cmp0(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func runDisableClient(s *server, in *gatedAction) (any, *actionError) {
	err := s.clients.changeIf(in.Client, in.Admin, in.ClientFP, func(c *storedClient, _ time.Time) error {
		// A pending client leaves pending by approval, rejection or expiry only:
		// disable then enable would be a way out with no approval.
		if c.Status != clientActive {
			return errors.New("only an active client can be disabled")
		}
		// The previous secret goes with it: it was kept for a rollover that is over.
		c.Status, c.SecretHashPrev, c.SecretPrevUntil = clientDisabled, "", 0
		return nil
	})
	if err = in.storedAnyway(err); err != nil {
		return nil, registryFailure(err)
	}
	return map[string]any{"id": in.Client, "status": clientDisabled, "revoked": s.revokeClient(in.Client).view()}, nil
}

func runEnableClient(s *server, in *gatedAction) (any, *actionError) {
	rot := false
	switch in.Params["rotate"] {
	case "", "0":
	case "1":
		rot = true
	default:
		return nil, &actionError{http.StatusBadRequest, "rotate: 0 or 1"}
	}
	var secret string
	pending := false
	err := s.clients.changeIf(in.Client, in.Admin, in.ClientFP, func(c *storedClient, now time.Time) (err error) {
		if c.Status != clientDisabled {
			return errors.New("only a disabled client can be enabled")
		}
		// Enable restores an approval, it never stands in for one. A client no
		// second administrator approved (a disabled pending row, a rejected or
		// expired request) becomes pending, and so does one the ceiling no longer
		// holds (design 6.6); with one administrator it is refused.
		rs, err := checkRedirectURIs(c.RedirectURIs, s.clients.issuerHost)
		if err != nil {
			return err
		}
		within := s.clients.ceiling.withinCeiling(rs, c.Scopes, c.Accounts)
		never := !c.approvedByAnother()
		if !within || never {
			if !s.hasOtherAdmin(in.Admin) {
				return errNeedsSecondAdmin
			}
			// A never-approved client keeps its creator bound: with only the creator
			// and the requester, nobody could approve or reject the request.
			if never && !s.hasAdminOtherThan(in.Admin, c.CreatedBy) {
				return errCreatorMustAsk
			}
			// Revived: ending the request disables the row, never tombstones it.
			// NeverApproved: the creator still may not approve it.
			c.Status, c.ApprovedBy, c.WithinCeiling, c.Revived, c.NeverApproved = clientPending, nil, within, true, never
			c.markRequested(in.Admin, in.Credential, now)
			pending = true
			return nil
		}
		c.Status = clientActive
		// Defence in depth: whatever disabled it, no previous secret comes back.
		c.SecretHashPrev, c.SecretPrevUntil = "", 0
		if rot {
			secret, err = s.rotateSecret(c, now, 0)
		}
		return err
	})
	if err = in.storedAnyway(err); err != nil {
		return nil, registryFailure(err)
	}
	out := map[string]any{"id": in.Client, "status": clientActive}
	if pending {
		out["status"] = clientPending
	}
	if secret != "" {
		out["secret"] = secret
	}
	return out, nil
}

func runDeleteClient(s *server, in *gatedAction) (any, *actionError) {
	if err := in.storedAnyway(s.clients.removeIf(in.Client, in.Admin, in.ClientFP)); err != nil {
		return nil, registryFailure(err)
	}
	return map[string]any{"id": in.Client, "status": clientDeleted, "revoked": s.revokeClient(in.Client).view()}, nil
}

// hasOtherAdmin is whether the configuration names an administrator other than
// requester: without one nobody can approve the request (design 6.3). A
// requester that is no administrator (the command line) has every one as other.
func (s *server) hasOtherAdmin(requester string) bool {
	if s.cfg.Local == nil {
		return false
	}
	for a := range s.cfg.Local.adminSet {
		if a != requester {
			return true
		}
	}
	return false
}

// hasApprover is whether the configuration names an administrator the approval
// of c would accept: neither its requester nor, while c is creator bound, its
// creator.
func (s *server) hasApprover(c *storedClient) bool {
	if s.cfg.Local == nil {
		return false
	}
	for a := range s.cfg.Local.adminSet {
		if checkOtherThanRequester(c, a, "") == nil {
			return true
		}
	}
	return false
}

// hasAdminOtherThan is whether the configuration names an administrator that is
// neither a nor b.
func (s *server) hasAdminOtherThan(a, b string) bool {
	if s.cfg.Local == nil {
		return false
	}
	for x := range s.cfg.Local.adminSet {
		if x != a && x != b {
			return true
		}
	}
	return false
}

// runApproveClient is the second administrator's approval of a pending client
// (design 6.1, 6.3). The approver is another account than the one who asked, and
// does not confirm with the key the request was made with.
func runApproveClient(s *server, in *gatedAction) (any, *actionError) {
	err := s.clients.approveIf(in.Client, in.Admin, in.Credential, in.ClientFP)
	if err != nil {
		return nil, registryFailure(err)
	}
	return map[string]any{"id": in.Client, "status": clientActive, "approved_by": in.Admin}, nil
}

// runRejectClient ends a pending request: a request nobody made twice is a
// tombstone, a client that once worked goes back to disabled. Only another
// administrator than the one who asked may reject (stricter than design 6.1,
// which has no reject route: whoever asked uses delete or disable).
func runRejectClient(s *server, in *gatedAction) (any, *actionError) {
	_, err := s.clients.endPending(in.Client, in.Admin, in.Credential, in.ClientFP, true, nil)
	if err != nil {
		return nil, registryFailure(err)
	}
	return map[string]any{"id": in.Client, "rejected": true, "revoked": s.revokeClient(in.Client).view()}, nil
}

// view is what the answer of an action says about what was ended.
func (r revoked) view() map[string]int {
	return map[string]int{"families": r.families, "tokens": r.tokens, "logins": r.logins}
}

// revokeClient ends what a client holds at this provider: its refresh families
// and the access tokens of them, the tokens issued to it, and the codes and
// device grants not yet exchanged. It is what disable and delete do after the
// write (design 6.6); a client that is not active is refused at exchange anyway
// (errClientGone), so this is the tidy-up and the end of the tokens' use at
// /userinfo. It returns what it ended.
func (s *server) revokeClient(id string) revoked {
	var r revoked
	var families, rts []string
	// The families of rotations being served too: their token is in no store,
	// and the rotation finds its family gone and takes back what it made.
	s.eachRefresh(func(rt string, g *refreshGrant) {
		if g.client != nil && g.client.ID == id {
			families = append(families, g.family)
			if rt != "" {
				rts = append(rts, rt)
			}
		}
	})
	for _, rt := range rts {
		s.refresh.take(rt)
	}
	seen := map[string]bool{}
	for _, f := range families {
		if !seen[f] {
			seen[f] = true
			r.tokens += s.revokeFamily(f)
			r.families++
		}
	}
	var jtis []string
	s.issued.each(func(jti string, it issuedToken) {
		if it.client == id {
			jtis = append(jtis, jti)
		}
	})
	for _, j := range jtis {
		if _, ok := s.issued.take(j); ok {
			r.tokens++
		}
	}
	var codes, devices []string
	s.codes.each(func(c string, g *grant) {
		if g.client != nil && g.client.ID == id {
			codes = append(codes, c)
		}
	})
	s.devices.each(func(dc string, g *deviceGrant) {
		if g.client != nil && g.client.ID == id {
			devices = append(devices, dc)
		}
	})
	for _, c := range codes {
		s.codes.take(c)
		r.logins++
	}
	for _, dc := range devices {
		s.devices.take(dc)
		r.logins++
	}
	return r
}
