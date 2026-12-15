// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"fmt"
	"net/http"
)

// An administrator signs in only with a PROVEN hardware authenticator of an
// allowed model, never a synced passkey. Enrolment enforces it (attest.go,
// verifyEnrolment); this file enforces it again at EVERY sign-in, because what
// was true when the key was stored may not be now: a key stored before the rule
// existed, a model removed from admin_aaguids, a model the FIDO metadata has
// since reported compromised.

// adminRefusal is the refusal of an administrator's assertion. reason is the
// precise cause, for the log; the person is told a fixed message.
type adminKeyRefusal struct {
	reason error
	// outage is true when the cause is the service's (no current FIDO metadata):
	// the answer is 503, it does not count as a failed attempt, and trying again
	// later can work.
	outage bool
}

func (r *adminKeyRefusal) Error() string { return r.reason.Error() }

func (r *adminKeyRefusal) status() int {
	if r.outage {
		return http.StatusServiceUnavailable
	}
	return http.StatusForbidden
}

// message is the fixed bilingual text shown to the person: it names no model,
// level or step.
func (r *adminKeyRefusal) message() string {
	if r.outage {
		return "Vérification de la clé impossible pour le moment : réessayez plus tard. / The key cannot be checked right now: try again later."
	}
	return "Un compte administrateur exige une clé de sécurité matérielle d'un modèle approuvé. / An administrator account needs an approved hardware security key."
}

// adminKeyCheck says whether rec, just used to sign in with an assertion whose
// BS flag was backupState, may open an administrator's session. It returns nil
// for a login that is not an administrator's. For an administrator it refuses:
//
//   - a backup-eligible key (BE) or a backed-up assertion (BS): a synced
//     passkey has left the hardware (WebAuthn L3 §4, "Backup Eligible");
//   - a key with no PROVEN model (AttestedAAGUID empty): stored unproven,
//     before attestation was required;
//   - a proven model no longer in admin_aaguids;
//   - a model the FIDO metadata now reports compromised, below
//     admin_min_certification, or no longer lists (MDS 3.1 §3.1.4: REVOKED,
//     USER_VERIFICATION_BYPASS, ATTESTATION_KEY_COMPROMISE,
//     USER_KEY_REMOTE_COMPROMISE, USER_KEY_PHYSICAL_COMPROMISE).
//
// When there is no current metadata (missing, or past its nextUpdate) the
// check FAILS CLOSED with 503, like an administrator's enrolment: every
// administrator is refused until the blob is refreshed (the service retries on
// its own); other accounts are unaffected.
func (s *server) adminKeyCheck(rec *passkeyRecord, backupState bool) *adminKeyRefusal {
	if !s.isAdminLogin(rec.Login) {
		return nil
	}
	refuse := func(outage bool, format string, a ...any) *adminKeyRefusal {
		return &adminKeyRefusal{reason: fmt.Errorf("administrator %s, key %s: "+format, append([]any{rec.Login, shortKeyID(rec)}, a...)...), outage: outage}
	}
	switch {
	case rec.BackupEligible || backupState:
		return refuse(false, "the passkey is backup eligible or backed up (BE/BS): a synced passkey is not a hardware-only key")
	case rec.AttestedAAGUID == "":
		return refuse(false, "the passkey has no proven model (stored without attestation)")
	case !s.cfg.Local.aaguidSet[rec.AttestedAAGUID]:
		return refuse(false, "model %s is not in admin_aaguids", rec.AttestedAAGUID)
	}
	if err := s.attest.stillTrusted(rec.AttestedAAGUID); err != nil {
		return refuse(errors.Is(err, errMetadataUnavailable), "%v", err)
	}
	return nil
}

// shortKeyID is the first characters of the key's stored id, enough to find it
// in `local-account passkeys` and not enough to be a secret.
func shortKeyID(rec *passkeyRecord) string {
	k := rec.key()
	if len(k) > 8 {
		k = k[:8]
	}
	return k
}

// auditAdminRefusal logs the refusal (precise reason) and counts it.
func (s *server) auditAdminRefusal(r *adminKeyRefusal, addr string) {
	s.logf("local: audit: admin sign-in REFUSED from %s: %v", addr, r)
	s.counters.inc("bridge_logins_total", "local_admin_refused")
}
