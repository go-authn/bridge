// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"unicode/utf8"

	"github.com/go-authn/webauthn"
)

// The gate in front of every change to a stored client (design 6.2).
//
// ⛔ adminRefusal says only that the session's step-up is recent, so one
// assertion would authorise every POST in its window. A change therefore goes
// through a ceremony of its own, purposeClientAction, in two requests:
//
//  1. begin: the action, the client and the parameters are validated and kept
//     in the ceremony. The challenge is SHA-256(nonce || digest) of that action;
//     the nonce is random and the digest is of the canonical JSON of the
//     administrator, the action, the client and the parameters.
//  2. finish: the administrator's key answers that challenge with user
//     verification (WebAuthn level 3, 6.1 and 7.2: UV is a flag of the signed
//     authenticator data, and the relying party that requires it must check it).
//     The ceremony is consumed, and the server performs exactly what it kept.
//     The finish request carries no parameter, so nothing can be changed
//     between the touch and the work.
//
// The key that signs is therefore the proof of THIS action, not only of a
// recent session. It must be one of the administrator's own, proved by a
// verified attestation to be of a model in admin_aaguids, whose metadata is
// still trusted. A handle answers once and only to the session that asked.

const (
	purposeClientAction = "clientaction"

	// clientActionLabel separates the digest from every other hash of this
	// provider.
	clientActionLabel = "go-authn bridge client action v1"

	// Bounds on what a request may carry, checked before anything is kept.
	clientActionMaxParams = 16
	clientActionNameMax   = 32
	clientActionTotalMax  = 32 << 10
	clientIDMax           = 256
)

var actionParamName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// clientActionSpec describes one action the gate may perform.
type clientActionSpec struct {
	// Client says the action names a stored client; without it no client may be
	// named.
	Client bool
	// Params are the parameters the action takes, each with its greatest length
	// in bytes. Any other parameter is refused.
	Params map[string]int
	// Run performs the action, after the assertion and never before. It gets
	// exactly what begin kept.
	Run func(s *server, in *gatedAction) (any, *actionError)
}

// actionError is a refusal with the status that says it.
type actionError struct {
	status int
	msg    string
}

// gatedAction is what one assertion authorises.
type gatedAction struct {
	Admin, Action, Client string
	Params                map[string]string
	// Credential and AAGUID are the key that asserted, and Addr the address it
	// came from; they are set at finish, for the audit.
	Credential, AAGUID, Addr string
}

// pendingAction is a gatedAction waiting for its assertion.
type pendingAction struct {
	gatedAction
	nonce, digest, challenge []byte
}

// clientActionRequest is the begin request.
type clientActionRequest struct {
	CSRF   string            `json:"csrf"`
	Action string            `json:"action"`
	Client string            `json:"client"`
	Params map[string]string `json:"params"`
}

// checkActionParams says why params are not what spec takes, "" when they are.
// Every name must be one the action declares, every value within its bound and
// valid UTF-8 without NUL, and the whole within clientActionTotalMax.
func checkActionParams(spec *clientActionSpec, params map[string]string) string {
	if len(params) > clientActionMaxParams {
		return "too many parameters"
	}
	total := 0
	for k, v := range params {
		max, ok := spec.Params[k]
		if !ok || !actionParamName.MatchString(k) {
			return "a parameter this action does not take"
		}
		if len(v) > max {
			return "a parameter is too long"
		}
		if !utf8.ValidString(v) {
			return "a parameter is not valid UTF-8"
		}
		for i := 0; i < len(v); i++ {
			if v[i] == 0 {
				return "a parameter holds a NUL"
			}
		}
		total += len(k) + len(v)
	}
	if total > clientActionTotalMax {
		return "the parameters are too large"
	}
	return ""
}

// actionDigest is the canonical digest of one action: SHA-256 over the label,
// a zero byte and the JSON of the administrator, action, client and
// parameters. encoding/json writes map keys in sorted order, so the same
// action has one digest whatever order its parameters came in; a nil map is an
// empty one.
func actionDigest(admin, action, client string, params map[string]string) []byte {
	if params == nil {
		params = map[string]string{}
	}
	canon, err := json.Marshal(struct {
		V      int               `json:"v"`
		Admin  string            `json:"admin"`
		Action string            `json:"action"`
		Client string            `json:"client"`
		Params map[string]string `json:"params"`
	}{1, admin, action, client, params})
	if err != nil {
		panic("client action: " + err.Error()) // strings and a map of strings
	}
	h := sha256.New()
	h.Write([]byte(clientActionLabel))
	h.Write([]byte{0})
	h.Write(canon)
	return h.Sum(nil)
}

// actionChallenge is what the key signs: SHA-256(nonce || digest).
func actionChallenge(nonce, digest []byte) []byte {
	h := sha256.New()
	h.Write(nonce)
	h.Write(digest)
	return h.Sum(nil)
}

// clientPortalOn says the portal exists: a local block with administrators, the
// ceiling block and the registry.
func (s *server) clientPortalOn() bool {
	return s.cfg.Local != nil && len(s.cfg.Local.adminSet) > 0 && s.cfg.ClientRegistration != nil && s.clients != nil
}

// checkClientAction validates a begin request against the actions on offer.
func (s *server) checkClientAction(req *clientActionRequest) (*clientActionSpec, *actionError) {
	spec := s.clientActs[req.Action]
	if spec == nil {
		return nil, &actionError{http.StatusBadRequest, "unknown action"}
	}
	if len(req.Client) > clientIDMax {
		return nil, &actionError{http.StatusBadRequest, "the client ID is too long"}
	}
	if !spec.Client {
		if req.Client != "" {
			return nil, &actionError{http.StatusBadRequest, "this action names no client"}
		}
	} else {
		// A client of the configuration file is never changed from the web.
		if _, ok := s.cfg.client(req.Client); ok {
			return nil, &actionError{http.StatusConflict, "configured in the file; edit the configuration"}
		}
		if !storedClientID.MatchString(req.Client) {
			return nil, &actionError{http.StatusBadRequest, "not the ID of a registered client"}
		}
		if !s.clients.exists(req.Client) {
			return nil, &actionError{http.StatusNotFound, "no such client"}
		}
	}
	if why := checkActionParams(spec, req.Params); why != "" {
		return nil, &actionError{http.StatusBadRequest, why}
	}
	return spec, nil
}

// adminKeys are the descriptors of the administrator's own keys that may
// assert: attested, of an allowed model.
func (s *server) adminKeys(login string) []credentialDescriptor {
	out := []credentialDescriptor{}
	have, err := s.passkeys.passkeys(login)
	if err == nil {
		err = s.fault("keys")
	}
	if err != nil {
		return out
	}
	for _, p := range have {
		if p.AttestedAAGUID != "" && s.cfg.Local.aaguidSet[p.AttestedAAGUID] {
			out = append(out, credentialDescriptor{"public-key", b64(p.ID), p.Transports})
		}
	}
	return out
}

// fault runs the test hook of the gate at point; nil in production.
func (s *server) fault(point string) error {
	if s.gateFault == nil {
		return nil
	}
	return s.gateFault(point)
}

// refusedAdmin answers a request an administrator may not make.
func (s *server) refusedAdmin(w http.ResponseWriter, sess *accountSession, addr, what, why string) {
	s.logf("account: audit: client %s refused for %s from %s: %s", what, orUnnamed(sess.who.username), addr, why)
	s.counters.inc("bridge_logins_total", "client_action_refused")
	http.Error(w, "you may not do this", http.StatusForbidden)
}

func (s *server) clientActionBegin(w http.ResponseWriter, r *http.Request) {
	if !s.clientPortalOn() {
		http.NotFound(w, r)
		return
	}
	var req clientActionRequest
	k, sess, ok := s.accountPost(w, r, &req, func() string { return req.CSRF })
	if !ok {
		return
	}
	addr := s.clientAddr(r)
	if why := s.adminRefusal(sess); why != "" {
		s.refusedAdmin(w, sess, addr, "action", why)
		return
	}
	if _, aerr := s.checkClientAction(&req); aerr != nil {
		s.logf("account: audit: client action %q refused for %s from %s: %s", req.Action, sess.who.username, addr, aerr.msg)
		s.counters.inc("bridge_logins_total", "client_action_refused")
		http.Error(w, aerr.msg, aerr.status)
		return
	}
	admin := sess.who.username
	allow := s.adminKeys(admin)
	if len(allow) == 0 {
		s.refusedAdmin(w, sess, addr, "action", "no attested key of an allowed model")
		return
	}
	nonce, err := webauthn.NewChallenge()
	if err == nil {
		err = s.fault("nonce")
	}
	if err != nil {
		http.Error(w, "no challenge", http.StatusInternalServerError)
		return
	}
	digest := actionDigest(admin, req.Action, req.Client, req.Params)
	ch := actionChallenge(nonce, digest)
	params := make(map[string]string, len(req.Params))
	for k, v := range req.Params {
		params[k] = v
	}
	handle, err := s.startCeremony(&ceremony{challenge: ch, purpose: purposeClientAction, login: admin, loginID: k,
		act: &pendingAction{gatedAction: gatedAction{Admin: admin, Action: req.Action, Client: req.Client, Params: params}, nonce: nonce, digest: digest, challenge: ch}})
	if err == nil {
		err = s.fault("ceremony")
	}
	if err != nil {
		http.Error(w, "too many in progress; try again in a minute", http.StatusServiceUnavailable)
		return
	}
	writeJSONNoStore(w, http.StatusOK, map[string]any{
		"handle": handle,
		"publicKey": map[string]any{
			"challenge":        b64(ch),
			"rpId":             s.relyingParty().ID,
			"userVerification": "required",
			"allowCredentials": allow,
			"timeout":          int(ceremonyTTL / 1e6),
		},
	})
}

func (s *server) clientActionFinish(w http.ResponseWriter, r *http.Request) {
	if !s.clientPortalOn() {
		http.NotFound(w, r)
		return
	}
	var req struct {
		CSRF              string `json:"csrf"`
		Handle            string `json:"handle"`
		ID                string `json:"id"`
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	}
	k, sess, ok := s.accountPost(w, r, &req, func() string { return req.CSRF })
	if !ok {
		return
	}
	addr := s.clientAddr(r)
	refuse := func(why string) {
		s.localLimit.failed(addr, "")
		s.logf("account: audit: client action assertion refused for %s from %s: %s", orUnnamed(sess.who.username), addr, why)
		s.counters.inc("bridge_logins_total", "client_action_refused")
		http.Error(w, "Clé d'accès refusée. / Passkey refused.", http.StatusUnauthorized)
	}
	if why := s.adminRefusal(sess); why != "" {
		s.refusedAdmin(w, sess, addr, "assertion", why)
		return
	}
	// Taken first and consumed whatever follows: an assertion is tried once.
	cer, ok := s.takeCeremonyFor(req.Handle, purposeClientAction)
	if !ok || cer.act == nil {
		refuse("unknown, reused or another kind of ceremony")
		return
	}
	admin := sess.who.username
	if cer.login != admin || cer.loginID != k || cer.act.Admin != admin {
		refuse("a ceremony of another administrator or session")
		return
	}
	cd, ok1 := unb64(req.ClientDataJSON, maxFormField)
	ad, ok2 := unb64(req.AuthenticatorData, maxFormField)
	sig, ok3 := unb64(req.Signature, maxFormField)
	credID, ok4 := unb64(req.ID, webauthn.MaxCredentialIDLength)
	handle, ok5 := unb64(req.UserHandle, 64)
	if !(ok1 && ok2 && ok3 && ok4 && ok5) {
		refuse("bad encoding, or no user handle")
		return
	}
	rec, found, err := s.passkeys.passkey(passkeyKey(credID))
	if err == nil {
		err = s.fault("passkey")
	}
	if err != nil {
		s.logf("local: reading a passkey: %v", err)
		http.Error(w, "the passkey could not be checked", http.StatusInternalServerError)
		return
	}
	if !found || rec.Login != admin {
		refuse("a credential that is not the administrator's own")
		return
	}
	if subtle.ConstantTimeCompare(handle, s.userHandle(rec.Login)) != 1 {
		refuse("the user handle is not the credential's account")
		return
	}
	// The same bar as adminRefusal sets for the session's key: AttestedAAGUID,
	// never the authenticator's own word, of an allowed model still trusted.
	if rec.AttestedAAGUID == "" || !s.cfg.Local.aaguidSet[rec.AttestedAAGUID] {
		refuse("the key is not of an allowed model by a verified attestation")
		return
	}
	if err := s.attest.stillTrusted(rec.AttestedAAGUID); err != nil {
		refuse(fmt.Sprintf("the model of the key is no longer trusted: %v", err))
		return
	}
	// The challenge is the one begin derived, kept server side: whatever the
	// client sends is only the answer to it.
	res, err := s.relyingParty().VerifyAssertion(cer.act.challenge, rec.credential(), cd, ad, sig, webauthn.Policy{RequireUV: true})
	if err != nil {
		refuse(fmt.Sprintf("%s: %v", rec.Login, err))
		return
	}
	rec.SignCount, rec.BackupState, rec.LastUsed = res.SignCount, res.BackupState, s.now()
	if err := s.passkeys.savePasskey(rec); err != nil {
		s.logf("local: storing the counter of a passkey of %s: %v", rec.Login, err)
	}
	// Time has passed since begin: the administrator and the action are judged
	// again, with the registry as it is now.
	_ = s.fault("asserted") // a test acts here; there is nothing to refuse
	if why := s.adminRefusal(sess); why != "" {
		s.refusedAdmin(w, sess, addr, "assertion", why)
		return
	}
	spec := s.clientActs[cer.act.Action]
	if spec == nil {
		refuse("the action is no longer offered")
		return
	}
	in := cer.act.gatedAction
	in.Credential, in.AAGUID, in.Addr = rec.key(), rec.AttestedAAGUID, addr
	s.logf("account: audit: client: %s %s %s with credential %s aaguid %s from %s", in.Admin, in.Action, shown(in.Client), in.Credential, in.AAGUID, addr)
	s.counters.inc("bridge_logins_total", "client_action")
	s.localLimit.succeeded("")
	out, aerr := spec.Run(s, &in)
	if aerr != nil {
		http.Error(w, aerr.msg, aerr.status)
		return
	}
	writeJSONNoStore(w, http.StatusOK, map[string]any{"ok": true, "result": out})
}
