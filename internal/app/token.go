// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// A code verifier is 43 to 128 unreserved characters (RFC 7636 4.1).
var codeVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// tokenError answers the token endpoint with an OAuth error (RFC 6749 5.2).
func tokenError(w http.ResponseWriter, status int, code, desc string) {
	if code == "invalid_client" {
		w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
	}
	writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	// RFC 6749 5.1: tokens are not to be cached by anybody.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// authenticateClient says which client is asking, from HTTP Basic or the
// form, and checks its secret (OIDC Core 9: client_secret_basic,
// client_secret_post).
//
// A public client sends only its ID, and one that sends a secret anyway is
// refused rather than ignored: it is configured as something it is not.
func (s *server) authenticateClient(r *http.Request) (*clientBlock, bool) {
	// private_key_jwt (clientassertion.go): a signed assertion instead of a
	// secret.
	if r.PostForm.Has("client_assertion") || r.PostForm.Has("client_assertion_type") {
		return s.authenticateAssertion(r)
	}
	id, secret, basic := r.BasicAuth()
	if basic {
		// RFC 6749 2.3.1: the Basic credentials are form-encoded first.
		var err1, err2 error
		id, err1 = urlUnescape(id)
		secret, err2 = urlUnescape(secret)
		if err1 != nil || err2 != nil || r.PostForm.Get("client_secret") != "" {
			return nil, false
		}
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	c, err := s.resolveClient(id)
	if err != nil {
		if !errors.Is(err, errClientUnknown) {
			s.logf("token: client %s refused: %v", id, err)
		}
		return nil, false
	}
	if c.keys != nil {
		// A key-registered client has no secret: an empty one must not
		// compare equal to the empty secret it holds.
		return nil, false
	}
	if c.stored {
		return s.authenticateStored(c, secret, basic)
	}
	if c.public() {
		return c, secret == ""
	}
	return c, subtle.ConstantTimeCompare([]byte(secret), []byte(c.secret)) == 1
}

// authenticateStored checks the secret of a client registered from the portal
// against its keyed hash. The method the client registered is the only one it
// may use (RFC 6749 2.3: one method per request, and the server knows which),
// and a presented secret that is not 43 base64url characters is refused before
// it is hashed.
func (s *server) authenticateStored(c *clientBlock, secret string, basic bool) (*clientBlock, bool) {
	switch c.storedAuth {
	case "client_secret_basic":
		if !basic {
			return nil, false
		}
	case "client_secret_post":
		if basic {
			return nil, false
		}
	default:
		// "none": a PKCE-only client sends no secret. private_key_jwt never gets
		// here (its keys are set, above).
		return c, secret == "" && !basic
	}
	return c, c.matchesSecret(s.clients.sk, secret, s.now())
}

// token is the token endpoint (OIDC Core 3.1.3).
func (s *server) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request", "the request could not be read")
		return
	}
	for k, v := range r.PostForm {
		if len(v) > 1 {
			tokenError(w, http.StatusBadRequest, "invalid_request", k+" appears more than once")
			return
		}
	}
	client, ok := s.authenticateClient(r)
	if !ok {
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	switch gt := r.PostForm.Get("grant_type"); {
	case r.PostForm.Has("resource") && gt != "authorization_code" && gt != "refresh_token":
		// Refused rather than ignored: a client that asked for a token
		// for one resource must not be handed one for another.
		tokenError(w, http.StatusBadRequest, "invalid_target", "resource indicators are taken with the authorization_code and refresh_token grants")
		return
	}
	// A stored client has an allow-list of grants, checked before any grant is
	// looked at: authorization_code and refresh_token, and nothing a portal
	// form could add (a stored client is never a machine identity, RFC 9700
	// 4.15). A configured client's set is implicit in its flags.
	if client.stored && !slices.Contains(client.grants, r.PostForm.Get("grant_type")) {
		tokenError(w, http.StatusBadRequest, "unauthorized_client", "this client may not use this grant type")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		s.exchangeCode(w, r, client)
	case "urn:ietf:params:oauth:grant-type:device_code":
		s.pollDevice(w, r, client)
	case "refresh_token":
		s.rotate(w, r, client)
	case "client_credentials":
		s.clientCredentials(w, r, client)
	default:
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type", "")
	}
}

func (s *server) exchangeCode(w http.ResponseWriter, r *http.Request, client *clientBlock) {
	code := r.PostForm.Get("code")
	g, ok := s.codes.take(code)
	if !ok {
		// ⛔ A code used twice: somebody else has it too. RFC 6749 4.1.2 --
		// deny, and take back the tokens the first use bought, because one
		// of the two users of this code was not the client.
		if jtis, spent := s.spent.take(code); spent {
			for _, j := range jtis {
				// And the refresh family the first use began: otherwise
				// whoever used it first keeps a token that outlives the
				// access token revoked here.
				if family, ok := strings.CutPrefix(j, spentFamily); ok {
					s.revokeFamily(family)
					continue
				}
				s.issued.take(j)
			}
			s.logf("token: a code was used twice by %s; its tokens are revoked", client.ID)
		}
		tokenError(w, http.StatusBadRequest, "invalid_grant", "the code is not valid")
		return
	}
	// The code is bound to the client it was issued to, the redirect URI it
	// was sent to, and the PKCE challenge it was asked with.
	if g.client.ID != client.ID {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "the code was issued to another client")
		return
	}
	if r.PostForm.Get("redirect_uri") != g.redirectURI {
		tokenError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri does not match the authorization request")
		return
	}
	v := r.PostForm.Get("code_verifier")
	if g.challenge == "" {
		// RFC 9700 2.1.1: a code asked for without a code_challenge is not
		// exchanged with a code_verifier -- otherwise whoever stripped the
		// challenge from the request would never be noticed.
		if r.PostForm.Has("code_verifier") {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "a code_verifier for an authorization request that carried no code_challenge")
			return
		}
	} else {
		if !codeVerifier.MatchString(v) {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "code_verifier is missing or malformed")
			return
		}
		sum := sha256.Sum256([]byte(v))
		if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(g.challenge)) != 1 {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "code_verifier does not match code_challenge")
			return
		}
	}
	aud, err := s.targetAudience(client, g.scopes, g.resources, r.PostForm.Get("resource"), r.PostForm.Has("resource"))
	if err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_target", err.Error())
		return
	}
	resp, jti, err := s.issue(client, g.who, g.scopes, g.nonce, aud)
	if err != nil {
		s.logf("token: %v", err)
		if errors.Is(err, errDisabled) {
			tokenError(w, http.StatusBadRequest, "invalid_grant", "access has been disabled")
			return
		}
		if errors.Is(err, errClientGone) {
			tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return
		}
		if errors.Is(err, errKindRefused) {
			tokenError(w, http.StatusBadRequest, "access_denied", "this client does not take this kind of account")
			return
		}
		tokenError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	spent := []string{jti}
	rt, family := s.newRefresh(client, g.who, g.scopes, g.resources, jti)
	// A stored client removed between issue and here: the refresh family is
	// already taken back by newRefresh, and the answer is not a 200 (design 5.1).
	if err := s.stillAnswers(client); err != nil {
		if family != "" {
			s.revokeFamily(family)
		}
		s.logf("token: %v", err)
		tokenError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	// A logout between issue and newRefresh could not see the new family.
	if s.sessionEnded(g.who.sid) {
		if family != "" {
			s.revokeFamily(family)
		}
		s.issued.take(jti)
		tokenError(w, http.StatusBadRequest, "invalid_grant", "the session was ended")
		return
	}
	s.counters.inc("bridge_tokens_issued_total", "authorization_code")
	s.logf("token: authorization_code issued to %s for %s", client.ID, orUnnamed(g.who.username))
	if rt != "" {
		resp["refresh_token"] = rt
		spent = append(spent, spentFamily+family)
	}
	s.spent.put(code, spent, s.now().Add(s.cfg.tokenTTL))
	writeJSON(w, http.StatusOK, resp)
}

// issue makes an access token and an ID token for who, for client.
func (s *server) issue(client *clientBlock, who *person, scopes []string, nonce string, aud any) (map[string]any, string, error) {
	// ⛔ Every token passes here, so a stored client is looked up again here
	// (code exchange, refresh and device poll all come in with the block they
	// authenticated a moment ago), and once more after the token is stored.
	if err := s.stillThere(client); err != nil {
		return nil, "", err
	}
	if why := s.grantRefused(who); why != "" {
		return nil, "", fmt.Errorf("%w: %s (%s via %s)", errDisabled, why, orUnnamed(who.username), who.idp)
	}
	if s.sessionEnded(who.sid) {
		return nil, "", fmt.Errorf("%w: %w", errDisabled, errSessionEnded)
	}
	// ⛔ Every token passes here -- code, refresh, device -- so the kind of
	// account is held at each, and a grant bought before the restriction was
	// written dies with it.
	if why := s.accountsRefused(client, who); why != "" {
		return nil, "", fmt.Errorf("%w: %s (%s via %s for %s)", errKindRefused, why, orUnnamed(who.username), who.idp, client.ID)
	}
	now := s.now()
	sub := who.sub(s.cfg.salt, client)
	jti := token()

	// The access token is for the RESOURCE servers named in the client's
	// audience -- go-fileshare, say -- and says what they need to decide:
	// who (preferred_username), and in which groups. RFC 9068.
	at := map[string]any{
		"iss":       s.cfg.Issuer,
		"sub":       sub,
		"aud":       aud,
		"client_id": client.ID,
		"exp":       now.Add(s.cfg.tokenTTL).Unix(),
		"iat":       now.Unix(),
		"jti":       jti,
		"idp":       who.idp,
		"scope":     strings.Join(scopes, " "),
	}
	// ⛔ No auth_time and no acr here, although RFC 9068 allows both. Nothing
	// reads them from an access token -- not this provider, which looks a
	// token up by its jti, and not go-fileshare -- while the token is pasted
	// as an SSH keyboard-interactive answer, and OpenSSH reads 1023 characters
	// of one. An IdP's acr alone ("urn:oasis:names:tc:SAML:2.0:ac:classes:
	// PasswordProtectedTransport") is about 90 of them. Both stay in the ID
	// token, where OIDC Core puts them.
	if who.username != "" {
		at["preferred_username"] = who.username
	}
	if len(who.groups) > 0 && client.tokenGroups() {
		at["groups"] = who.groups
	}
	// When the IdP said its session ends, the token carries it, so that what
	// is derived from the token -- an SSH certificate -- does not outlive it.
	if !who.sessionEnd.IsZero() {
		at["session_end"] = who.sessionEnd.Unix()
	}
	access, err := s.cfg.accessKey.sign("at+jwt", at)
	if err != nil {
		return nil, "", err
	}

	info := who.claimsFor(scopes)
	info["sub"] = sub
	s.issued.put(jti, issuedToken{info: info, username: who.username, idp: who.idp, subject: who.subject, credential: who.credential, client: client.ID, sid: who.sid}, now.Add(s.cfg.tokenTTL))
	// A disable between the check above and this put would not find the
	// token it is revoking: the disable is recorded before it revokes, so
	// looking again after the put closes the window.
	if why := s.grantRefused(who); why != "" {
		s.issued.take(jti)
		return nil, "", fmt.Errorf("%w: %s (%s via %s)", errDisabled, why, orUnnamed(who.username), who.idp)
	}
	// The same for a logout: it records the sid before it revokes (endSession).
	if s.sessionEnded(who.sid) {
		s.issued.take(jti)
		return nil, "", fmt.Errorf("%w: %w", errDisabled, errSessionEnded)
	}
	// The same for the client: a disable or delete of a stored client between
	// the lookup and the put. A token held to its client (userinfo) would also
	// be refused there, but one that is never handed out is better.
	if err := s.stillThere(client); err != nil {
		s.issued.take(jti)
		return nil, "", err
	}

	// The ID token is for the CLIENT: aud is its ID, and it carries the
	// nonce back (OIDC Core 2, 3.1.3.6).
	id := map[string]any{
		"iss":       s.cfg.Issuer,
		"sub":       sub,
		"aud":       client.ID,
		"exp":       now.Add(s.cfg.idTokenTTL).Unix(),
		"iat":       now.Unix(),
		"auth_time": who.authTime.Unix(),
		"at_hash":   halfHash(access),
	}
	if nonce != "" {
		id["nonce"] = nonce
	}
	// sid: the session this token belongs to (OIDC Front-Channel Logout 1.0
	// section 3, Back-Channel Logout 1.0 section 2.1), so that a logout can name
	// it and a client can tell its sessions apart.
	if who.sid != "" {
		id["sid"] = who.sid
		s.noteSession(client, who, sub)
	}
	if who.acr != "" {
		id["acr"] = who.acr
	}
	// ⛔ The claims a scope releases -- profile, email, eduperson -- are for
	// /userinfo, not for the ID token: OIDC Core 5.4 puts them in the ID
	// token only when no access token is issued, and here one always is.
	// Copied in, every holder of the ID token held the person's address,
	// including every server an opkssh PK Token logs into. A client whose
	// ID token IS the credential, and who needs them in it, says so.
	if client.IDTokenClaims {
		for k, v := range info {
			id[k] = v
		}
	}
	resp := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(s.cfg.tokenTTL.Seconds()),
		"scope":        strings.Join(scopes, " "),
	}
	// An ID token only for an OpenID Connect request: a device client such
	// as rclone may ask for plain OAuth, and gets an access token alone.
	if slices.Contains(scopes, "openid") {
		if resp["id_token"], err = s.cfg.signingKey.sign("JWT", id); err != nil {
			return nil, "", err
		}
	}
	return resp, jti, nil
}

// halfHash is at_hash: the left half of the SHA-256 of the token, base64url
// (OIDC Core 3.1.3.6).
func halfHash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// userinfo answers with the claims an access token's scopes release (OIDC
// Core 5.3).
func (s *server) userinfo(w http.ResponseWriter, r *http.Request) {
	raw, err := bearerOf(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_request"`)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if raw == "" {
		w.Header().Set("WWW-Authenticate", `Bearer`)
		http.Error(w, "a bearer token is required", http.StatusUnauthorized)
		return
	}
	var ok bool
	claims, err := s.cfg.accessKey.verify("at+jwt", strings.TrimSpace(raw))
	var info map[string]any
	if err == nil {
		jti, _ := claims["jti"].(string)
		var it issuedToken
		it, ok = s.issued.get(jti)
		info = it.info
		if !ok {
			err = errRevoked
		} else if _, machine := s.machineName(claims); !machine && s.grantRefused(it.who()) != "" {
			// Held to the disabled list as every other use of a grant is,
			// strict entries included: revocation only reaches what the record
			// ties to the person (subjectsOf), refused() reaches the rest.
			err = errRevoked
		} else if it.client != "" && storedClientID.MatchString(it.client) {
			// A token of a stored client is held to the client: disabling or
			// deleting it ends what it bought. A token with no client ID (one
			// issued before it was kept) and a configured client's are as
			// they were.
			if _, cerr := s.resolveClient(it.client); cerr != nil {
				err = errClientGone
			}
		}
	}
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "the token is not valid", http.StatusUnauthorized)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// audience is "aud" as a string when there is one, a list otherwise (RFC
// 7519 4.1.3 allows either). One string is what most tokens carry, and
// what some verifiers compare against: mccli, the KIT ssh-oidc client,
// tests `token_audience != audience` as strings (mccli init_utils.py), so
// a one-element list never matches there.
func audience(aud []string) any {
	if len(aud) == 1 {
		return aud[0]
	}
	return aud
}

// spentFamily marks, among what a spent code bought, its refresh family.
const spentFamily = "family:"

// bridgeScopes are the scopes that open an endpoint of this provider's own:
// an SSH certificate, an NFS certificate, a Kerberos ticket, a WireGuard key,
// the list of WireGuard keys.
var bridgeScopes = []string{"ssh", "nfs", "kerberos", "wireguard", "wireguard_peers"}

// appPasswordsGone is what a client asking for the scope "app_password" is
// told: this provider has no passwords of any kind to give (v0.30.0).
const appPasswordsGone = "application passwords no longer exist: this provider issues no password; SMB uses a Kerberos ticket (scope kerberos)"

// accessAudience is who an access token is for (RFC 9068 3: aud names the
// resource). A token carrying a bridge scope is for THIS provider alone:
// addressed to the client's resource servers as well, any of them could
// replay it here -- measured, a token for fileshare reset the person's
// application password (then a thing; since v0.30.0 an SSH certificate or a
// ticket is what one would buy) -- and one a resource server receives never
// names this provider.
func (s *server) accessAudience(client *clientBlock, scopes []string) any {
	for _, sc := range bridgeScopes {
		if slices.Contains(scopes, sc) {
			return s.cfg.Issuer
		}
	}
	return audience(client.Audience)
}

// bearerOf is the access token a /userinfo request carries: in the
// Authorization header (RFC 6750 2.1), or in a form-encoded POST body
// (2.2, which OpenID Connect Core 5.3.1 lets a client use). Never in the
// query (2.3: SHOULD NOT -- it ends up in logs and in Referer headers), and
// never two ways at once (2: "MUST NOT use more than one method"), which
// is refused rather than one of them chosen. "" is no token at all.
func bearerOf(r *http.Request) (string, error) {
	header, hasHeader := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	var body []string
	if r.Method == http.MethodPost {
		if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "application/x-www-form-urlencoded" {
			if err := r.ParseForm(); err != nil {
				return "", errors.New("the request body could not be read")
			}
			body = r.PostForm["access_token"]
		}
	}
	switch {
	case len(body) > 1:
		return "", errors.New("access_token given more than once")
	case hasHeader && len(body) == 1:
		return "", errors.New("the access token was sent two ways: use one (RFC 6750 2)")
	case len(body) == 1:
		return strings.TrimSpace(body[0]), nil
	case hasHeader:
		return strings.TrimSpace(header), nil
	}
	return "", nil
}

// checkResource says whether rs may be asked for by client (RFC 8707 2): an
// absolute URI without a fragment, that the client's audience names. A token
// carrying a bridge scope is for this provider alone, so then only the
// issuer itself may be named.
func (s *server) checkResource(client *clientBlock, scopes []string, rs string) error {
	u, err := url.Parse(rs)
	if err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(rs, "#") {
		return fmt.Errorf("resource %q is not an absolute URI without a fragment", rs)
	}
	if hasBridgeScope(scopes) {
		if rs != s.cfg.Issuer {
			return fmt.Errorf("a token with a scope of this provider's own is for this provider alone")
		}
		return nil
	}
	if !slices.Contains(client.Audience, rs) {
		return fmt.Errorf("resource %q is not one this client may ask a token for", rs)
	}
	return nil
}

// targetAudience is the "aud" of an access token. With a resource asked for
// at the token endpoint, it is that one alone (RFC 8707 2.2: a token for one
// resource server cannot be replayed by it to the others), and it must lie
// within what the grant was for. Without, it is what the grant was for, and
// a grant that named nothing is for the client's whole audience, as before.
func (s *server) targetAudience(client *clientBlock, scopes, granted []string, asked string, has bool) (any, error) {
	if !has {
		if len(granted) > 0 && !hasBridgeScope(scopes) {
			return audience(granted), nil
		}
		return s.accessAudience(client, scopes), nil
	}
	if err := s.checkResource(client, scopes, asked); err != nil {
		return nil, err
	}
	if len(granted) > 0 && !slices.Contains(granted, asked) {
		return nil, fmt.Errorf("resource %q was not part of the authorization", asked)
	}
	return asked, nil
}

func hasBridgeScope(scopes []string) bool {
	for _, sc := range bridgeScopes {
		if slices.Contains(scopes, sc) {
			return true
		}
	}
	return false
}
