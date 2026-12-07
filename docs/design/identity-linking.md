# Design proposal: one person, several identities (identity linking)

Status: proposal, not for merge. Baseline: tag `v0.51.0` (`6bdcab6`). Nothing
here is implemented. Every code reference is `file:line` at that baseline;
every standard is cited from the copy that was opened (section 13 lists what
was and was not read).

## 1. Verdict in one paragraph

Give every person ONE primary identifier `<UUIDv4>@<scope>`, where the scope
is configuration, and attach to it any number of *identities*: a RENATER/eduGAIN
IdP's subject (entityID + subject-id, pairwise-id, eppn, ...) or a local
passkey account. Store persons and identities in two dedicated tables with
database-enforced uniqueness, plus an append-only audit table. A link is
proven only by authenticating with BOTH identities inside one bound session,
then confirming with a WebAuthn assertion with user verification; it is never
inferred from a matching email, eppn or name. Relying parties see the person
only when their client block opts in (`identity = "person"`); every existing
client (Forgejo, turnd, the SSH/Kerberos/X.509/WireGuard issuers) keeps
today's per-identity `sub`, `preferred_username` and principals byte for byte
until an operator changes it. In person mode `sub` is derived from an
*anchor* chosen so that a person who never links sees the same `sub` as
today, and `voperson_id` becomes the primary identifier as AARC-G026 intends.
The scope is an open decision for the user (section 11): it can never change
once the first identifier is issued.

## 2. What exists today

### 2.1 How a person is keyed

- A federated person's internal subject is `IdP.EntityID + "!" + id`
  (`internal/app/claims.go:115`), where `id` is `Assertion.Subject()` from
  `go-saml` v0.9.0 (`assertion.go:97-114`). Its priority is: subject-id
  (lowercased), pairwise-id (lowercased), eppn (as sent), eduPersonTargetedID,
  persistent NameID (`NameQualifier!SPNameQualifier!Value`).
  **Consequence:** an IdP that starts releasing subject-id for a person it
  used to identify by eppn changes that person's key, and today that silently
  yields a new `sub`. Linking has to handle this case (section 5.5).
- A local account's subject is `"local:" + login` (`local.go:309`); its eppn is
  `login@<Local.Scope>` (`local.go:317`).
- `sub` is `base64url(HMAC-SHA256(salt, "public\0" | "pairwise\0"+client+"\0",
  subject))` (`claims.go:202`); the salt comes from `subject_salt_file`,
  at least 32 bytes, and must never change (`config.go:729`).

### 2.2 Claims

- `preferred_username` is the attribute named by `claims { username }`
  (`claims.go:164`, `config.go:345`; default eppn, else subject_id, uid, mail).
- `email` is the SAML mail; there is deliberately no `email_verified`
  (`claims.go:170`).
- `voperson_id` is the IdP's subject-id, lowercased (`claims.go:190`). That is
  NOT what voPerson and AARC-G026 define it as (a platform identifier assigned
  by the proxy, section 13), and it is used as the SSH principal by the EFP
  profile (`ssh_principal_claim`, `config.go:436`; README "EuroHPC" section).
  Changing it is therefore a breaking change and must be opt-in.

### 2.3 Who keys on what

- `preferred_username` names the principal in Kerberos (`kerberos.go:191-198`,
  `:239`), SSH (`sshca.go:211`), X.509 (`x509ca.go:219`), WireGuard
  (`wireguard.go:70`) and the token endpoint (`token.go:306`).
- The disable list matches by username without case or by any `sub`
  (`disable.go:64`, `:281`, `subjectsOf` at `:376-394`).
- A client's `accounts` option admits local and/or federated logins
  (`config.go:396`).
- A federated name inside the local scope is refused (`claims.go:72`
  `errLocalScopeName`, `localScopeClash`), issue #121.

### 2.4 Building blocks already present

- `/account` (`account.go:20-51`) with step-up: a passkey with UV for local
  accounts; SAML `ForceAuthn` plus an `AuthnInstant` check for federated
  persons; freshness at most 5 minutes; `__Host-` cookie; CSRF token; an audit
  line per change. `sameWho` (`account.go:296`) compares idp+subject.
- `mail.go` can send notifications.
- State: one key-value table `bridge_state(kind, k, v, expires, PK(kind,k))`
  (`state.go:70`) on sqlite, postgres or mysql (`state.go:57`), written
  through but **read whole at start and served from memory by ONE process**
  (`state.go:23-36`).

## 3. Identifiers

### 3.1 The primary identifier

`<uuid>@<scope>`, the UUID a random version 4, lowercase, hyphenated (36
characters, within the 1-127 characters of `[A-Za-z0-9=-]` that the OASIS
subject-id profile §3.3.1 allows, so the value is also a valid `subject-id`
if the bridge ever acts as an IdP). Properties, matching AARC-G026 §3:
unique within the bridge, never reassigned, permanent, persistent, opaque.
It is never derived from an attribute (voPerson "platform identifier":
assigned randomly or sequentially, not from attributes).

### 3.2 The scope (OPEN DECISION 1)

The user's example is `mesocentre.plateau-de-saclay.org`; the deployment uses a
`.net` domain for the issuer and a `.eu` domain for mail. The identifier lives
as long as the person, so the scope must be a domain the institution will hold
for decades and that is not a service hostname. It is `identity { scope = "..." }`
in configuration and the bridge refuses to start if it changes while persons
exist (the scope is stored with the first person and compared at start).

Recommended: a dedicated organisational domain (the `.org` example fits),
not the issuer hostname (it moves with the service) and not the mail domain
(people read it as an address and try to write to it).

### 3.3 Scope hygiene (security, not optional)

- The primary scope joins the local scope in the `localScopeClash` refusal:
  any federated value (eppn, subject-id) in the primary scope is refused, or an
  IdP whose `shibmd:Scope` covers it could assert `<uuid>@scope` and be read as
  someone's primary identifier. OASIS §3.5.2 makes scope matching
  case-sensitive; the refusal compares without case (stricter is safe).
- The primary scope and the local scope must differ, or a local login that is
  a UUID must be refused at creation. Recommended: refuse configuration with
  equal scopes.

## 4. Data model and storage

### 4.1 Tables (OPEN DECISION 2: dedicated tables, recommended)

```
bridge_person(
  uuid        CHAR(36)     PRIMARY KEY,
  anchor      VARCHAR(255) NOT NULL UNIQUE,   -- input of person-mode sub, section 6.2
  state       VARCHAR(16)  NOT NULL,          -- active | disabled
  created     BIGINT       NOT NULL,
  prior       TEXT                            -- absorbed UUIDs, JSON list (voPerson "prior")
)
bridge_identity(
  key         CHAR(43)     PRIMARY KEY,       -- base64url HMAC(salt, "identity\0" + subject)
  person      CHAR(36)     NOT NULL REFERENCES bridge_person(uuid),
  idp         VARCHAR(255) NOT NULL,          -- entityID, or the local entity
  source      VARCHAR(32)  NOT NULL,          -- subject-id | pairwise-id | eppn | ... | local
  subject     TEXT         NOT NULL,          -- full internal subject, for admin display
  eppn        VARCHAR(255),                   -- eppn seen at link time (reassignment check)
  linked_at   BIGINT       NOT NULL,
  linked_by   VARCHAR(16)  NOT NULL           -- founding | self | admin | migration
)
bridge_identity_audit(
  id          BIGINT       PRIMARY KEY,       -- autoincrement / sequence
  at          BIGINT       NOT NULL,
  actor       TEXT         NOT NULL,          -- identity key or admin name
  action      VARCHAR(16)  NOT NULL,          -- create | link | unlink | merge | split | disable | recover
  person      CHAR(36)     NOT NULL,
  detail      TEXT         NOT NULL           -- JSON: identities, reason, prior state
)
```

The identity key is a keyed hash because `entityID!value` can exceed the
128 characters a `bridge_state.k` holds and so that an index holds no
plaintext identifier (NIST 800-63C §3.4 forbids plaintext PII in the
federated identifier at FAL2; this is the same spirit for storage). The
plaintext `subject` column is still needed for admin display and is the
only PII; it can be dropped later if admins look identities up by hash.

Why not `bridge_state` kinds: one identity must belong to exactly one person,
and a merge must move N rows atomically. With dedicated tables the database
enforces the first (PRIMARY KEY on `key`) and a transaction gives the second;
with key-value rows both become application code that HA would have to
re-prove (section 9). The audit table is append-only by convention and by
grant (the bridge's DB role gets INSERT and SELECT only on it, where the
driver supports grants).

### 4.2 Resolution at login

1. Authenticate as today; compute the internal subject and the identity key.
2. `SELECT person FROM bridge_identity WHERE key = ?`.
3. Not found: create the person and its founding identity in ONE transaction
   (`INSERT ... ON CONFLICT DO NOTHING` on the identity, then `SELECT` again,
   so two nodes racing create one person, section 9).
4. Found: load the person; a `disabled` person refuses the login (section 8.3).

Resolution happens only when `identity {}` is configured; without it the code
path is not taken (section 10, phase 0).

## 5. Proving a link

### 5.1 Principle

A link joins two identities only when the SAME human proves control of BOTH,
in one session, now. Never by email, eppn, name or any other attribute: OIDC
Core §5.7 says `email`, `preferred_username` and `name` "MUST NOT be used as
unique identifiers"; NIST 800-63C §4.9 says the RP "SHALL NOT treat subject
identifiers as inherently globally unique across IdPs"; Keycloak's own guide
calls automatic linking "a potential security hole" and AutoLink "dangerous in
a generic environment". There is no `email_verified` here (`claims.go:170`),
which is one more reason.

### 5.2 Ceremony

New endpoints under `/account` (reusing its cookie, CSRF and audit):

1. `POST /account/link/begin` from a logged-in, step-up-fresh session
   (identity A, person P). The bridge creates a *link ceremony*: random id,
   person P, identity A, created-at, 10 minutes lifetime, bound to the
   `__Host-` session cookie (SameSite=Strict). The ceremony id is never in a
   URL the user could be tricked into opening elsewhere.
2. The user picks the second IdP or "local passkey account" and authenticates
   with `ForceAuthn` (federated) or a passkey with UV (local). The SAML
   `RelayState` / local login form carries the ceremony id; the ACS accepts it
   only if the SAME session cookie is presented and the ceremony is open. This
   is what stops login-CSRF: an attacker cannot make the victim's browser
   finish the attacker's ceremony, because the ceremony is bound to the
   attacker's own cookie, and vice versa.
3. The ACS does NOT link. It stores identity B in the ceremony and redirects
   to `GET /account/link/confirm`, which shows both identities (IdP display
   name, eppn or login, the person's primary identifier) and what will happen.
4. `POST /account/link/finish` requires a WebAuthn assertion with UV from a
   passkey registered to person P (OPEN DECISION 3), then commits in one
   transaction (section 5.4) and writes the audit row.
5. Mail is sent to every address known for P and for B's identity (section
   8.1), whether or not the user asked.

MyAccessID and ACCESS-CI use the same order (log in with the primary first,
then authenticate with the secondary's IdP from inside that session); NIST
800-63C §3.8.1 requires "an authenticated session with the subscriber account
for all linking functions" and recommends authenticating with an existing
federated identifier.

### 5.3 Why WebAuthn on top of two logins (OPEN DECISION 3)

Two fresh federated logins prove control of two IdP accounts at one moment,
but a federated login is only as strong as the weakest IdP in eduGAIN, and a
compromised IdP (section 7) could otherwise attach itself to any person whose
session it can ride. A phishing-resistant assertion bound to the bridge's
origin closes that: the attacker must also hold P's passkey. Federated-only
persons have no passkey today; this proposal adds *person-level passkeys*
(registered from `/account`, stored per person). Recommended: always require
it; the alternative (only when P already has one) leaves federated-only
persons linkable with two IdP logins.

### 5.4 Which person survives (OPEN DECISION 4)

- B unknown: B joins P.
- B belongs to person Q with ONLY identity B (a singleton): Q is absorbed; its
  UUID is appended to P's `prior`; Q's row is marked absorbed (kept for the
  audit, never reused). This is the common case: someone used two IdPs before
  linking existed.
- B belongs to a person Q with two or more identities: refused in self-service;
  an admin merge is required (section 8.2). Otherwise one stolen identity could
  drag a whole person into the attacker's.
- B already belongs to P: nothing to do.

Recommended: the person that STARTED the ceremony survives; the absorbed
UUID survives as `prior`, the voPerson option "Denotes prior unique identifier
(perhaps deprecated as a result of a record merge), no longer current".

### 5.5 Identifier drift inside one IdP (OPEN DECISION 9)

When an IdP starts releasing subject-id for someone it used to send only as
eppn, the internal subject changes (section 2.1) and step 3 of 4.2 would
create a new person. The bridge can see that the eppn equals the `eppn` column
of an existing identity of the same IdP, but eppn may be reassigned (OASIS §2.2
calls eppn "successful but deeply flawed"; its reassignment is exactly the
risk). Recommended: never auto-link; create the new person, flag the pair in
an admin review queue, and let the user link it themselves with the ceremony.

## 6. What relying parties see

### 6.1 Per-client opt-in (OPEN DECISION 5)

A new client option `identity = "identity" | "person"`, default `"identity"`.
In `"identity"` mode nothing changes, byte for byte: `sub`, `voperson_id`,
`preferred_username`, principals, pairwise values.

In `"person"` mode:

| claim | value |
|---|---|
| `sub` | HMAC as today (`claims.go:202`, public or pairwise) over the person's `anchor` instead of the identity's subject |
| `voperson_id` | the primary identifier `<uuid>@<scope>` (AARC-G026 §4.2: present in the ID Token AND UserInfo) |
| `preferred_username` | unchanged (the authenticating identity's), unless a second option `username = "primary"` is set |
| `eduperson_principal_name`, `email`, `name` | the authenticating identity's |
| `idp` | the authenticating IdP (the RP may still need it) |

`preferred_username` stays per identity by default because the principals
(Kerberos, SSH, X.509, WireGuard, section 2.3) and the disable list key on it.

### 6.2 The anchor: why existing `sub`s survive

At migration (section 10) the anchor of a person is the internal subject of
its founding identity. So the person-mode `sub` of someone who never links is
EXACTLY today's `sub`: switching a client to person mode is invisible to
everyone except linked persons. A linked person's `sub` is the founding
identity's: an RP that knew them under the second identity sees a new `sub`
(one account seen by that RP, the founding one, keeps its data; the other
becomes stale - the RP has to merge on its side, which is why it is opt-in).
A person created after enablement gets anchor `"person:" + uuid`; an identity
split off by an admin (section 8.2) gets a new person with anchor
`"person:" + uuid` too, never the old subject, so no two persons ever share an
anchor (UNIQUE in the table).

OIDC Core §2 requires `sub` "locally unique and never reassigned"; the anchor
rule keeps that: an anchor is never moved to another person.

### 6.3 Pairwise clients

Pairwise derivation is unchanged in shape (per client id, `claims.go:202`;
OIDC Core §8.1: not reversible, deterministic). In person mode a pairwise RP
sees one value per person. `voperson_id` is a correlatable global identifier:
AARC-G026 §3 says it "MUST be shared" but lets the proxy withhold it for
privacy; recommended: a pairwise client in person mode receives `voperson_id`
only if it also sets `voperson_id = true`.

### 6.4 `accounts` stays judged on the authenticating identity

A Forgejo client with `accounts = ["local"]` must still refuse a federated
login of a linked person: the option admits a way of authenticating, not a
person. Linking must not widen what a client accepts.

### 6.5 Principals (OPEN DECISION 6)

Phase 1: Kerberos, SSH, X.509 and WireGuard principals stay per identity
(they key on `preferred_username`, section 2.3). Phase 2, per CA, an opt-in
`principal = "primary"` names the principal from the primary identifier,
which gives one Unix account per person on HPC front-ends; it needs a decision
per site because existing home directories are named after today's principals.
The EFP SSH profile (`ssh_principal_claim = voperson_id`) changes as soon as
the client is in person mode: the docs must say so loudly.

### 6.6 Named consumers (inferred, not opened)

- **Forgejo, turnd**: stay in identity mode; nothing changes. Their keying was
  not opened here.
- **JupyterHub** (the Polytechnique case that triggered this): put the client
  in person mode and set its username claim to `voperson_id`, display `name`.
  Its configuration was NOT opened; verify before promising it.

## 7. Threat model

| # | threat | mitigation |
|---|---|---|
| T1 | Login-CSRF / session confusion: the attacker gets the victim's browser to finish a ceremony, attaching the victim's identity to the attacker's person (then reads the victim's data at every person-mode RP) | ceremony bound to the `__Host-` SameSite=Strict cookie (5.2 step 2); confirm page shows both identities; WebAuthn UV of the surviving person; mail to both sides |
| T2 | Takeover by linking: an attacker who controls one identity attaches it to a person with history, or absorbs the victim | the starter survives; only singletons are absorbed in self-service (5.4); WebAuthn of the surviving person; cooling period (T6) |
| T3 | IdP compromise: one rogue IdP in eduGAIN asserts anyone at its own scopes; linking would widen the blast radius from "its users" to "every person linked to its users" | WebAuthn on link (5.3); per-IdP policy `linkable = false` (or an assurance minimum) for IdPs the operator does not trust; admin "unlink every identity of IdP X" bulk action, audited |
| T4 | eppn reassignment: the eppn of a departed user is given to someone new, who then inherits a link | never link on eppn (5.1, 5.5); store eppn at link time and alert when the same IdP sends that eppn with a different subject-id/pairwise-id |
| T5 | Forgery in the primary scope: an IdP asserts `<uuid>@primary-scope` | scope refusal extended (3.3) |
| T6 | A newly linked (possibly stolen) identity removes the older ones to lock the owner out | cooling period: for 7 days a linked identity cannot unlink older ones (OPEN DECISION 10); notification on every link and unlink |
| T7 | Recovery abuse: "I lost everything, give me the person" | admin-only, out-of-band verification, audited (8.4); NIST 800-63A-4 §3.1 item 11 asks re-verification on recovery |
| T8 | Correlation: `voperson_id` lets RPs join their records | opt-in per client (6.1); withheld from pairwise clients by default (6.3); NIST 800-63C §4.8: shared signals must not reveal the linked IdPs, so `idp` stays the authenticating one only |
| T9 | Race between two nodes creating two persons for one identity | DB uniqueness + `ON CONFLICT` (4.2, 9) |
| T10 | Revocation gap: an unlinked identity keeps working through existing tokens or certificates | unlink revokes that identity's refresh tokens and certificates and adds them to the KRL immediately; NIST 800-63C §3.8.1 "SHALL disallow access ... from the removed federated identifier" |

## 8. Lifecycle

### 8.1 Notifications

Every link, unlink, merge, split, disable and recovery mails every address
known for the affected identities (NIST 800-63C §3.8: notify the subscriber
when an identifier is added or removed). The mail names the identities and
the time, never a link to click.

### 8.2 Unlink, admin merge and split

- **Self unlink** (`/account/unlink`): never the last identity; requires a
  fresh step-up by an identity that REMAINS (not the one removed); respects
  the cooling period; the removed identity becomes a new singleton person with
  anchor `"person:"+uuid` (it can log in again, as someone new) or is refused,
  per configuration; its tokens and certificates are revoked (T10).
- **Admin merge P+Q** (CLI and gRPC, as other admin verbs): requires a
  `--reason`; moves every identity of Q to P in one transaction; Q's UUID into
  P's `prior`; P keeps its anchor; audit row with the full before-state.
- **Admin split**: moves named identities of P to a new person; same audit.
  Neither verb reuses a UUID or an anchor.

### 8.3 Disable (OPEN DECISION 7)

Today the disable list is by username or `sub` (`disable.go`). Recommended:
disabling a PERSON (by primary identifier, or by any of its identities with
`--person`) blocks every identity of it; disabling an identity blocks only
that identity, as today. The existing list keeps its meaning.

### 8.4 Recovery (OPEN DECISION 8)

A person who loses every identity (left the institution, IdP gone, passkey
lost) cannot link a new one alone, by design. Recovery is an admin merge of
the new singleton into the old person after out-of-band verification. NIST
800-63C §3.8.3 discusses alternative authenticators; NIST 800-63A-4 §3.1 item
11 asks re-verification. The verification policy (who may vouch, with what
evidence) is the user's decision. A person left with zero identities
is disabled (NIST 800-63C §3.8: SHOULD be disabled or terminated).

## 9. High availability

Today state is read whole at start and served from memory by one process
(`state.go:23-36`). With HA option A of PR #152 (PostgreSQL across Saclay,
Gennevilliers, Lognes, RPO 0), person resolution must read through to the
database, not to a node's memory, or two nodes create two persons for one
identity (T9) and a merge on one node is invisible to the other.

- Resolution: one indexed `SELECT` per login (4.2); creation with
  `INSERT ... ON CONFLICT DO NOTHING` then `SELECT`.
- Link, unlink, merge, split: one transaction each, at SERIALIZABLE or with
  `SELECT ... FOR UPDATE` on the persons involved.
- Cost: one extra round-trip per login, cross-site when the writer is remote.
  PR #152 states the inter-site RTTs were not measured; measure before
  committing to a number.
- Revocation is per node today (#152 table); T10 depends on revocation
  reaching every node, so it follows the HA revocation work.
- A single-node deployment (sqlite) keeps working unchanged: the same SQL,
  one writer.

## 10. Migration

- **Phase 0 (default):** no `identity {}` block; no table is created; nothing
  changes. This is the state after the code lands.
- **Phase 1 (enable):** the operator adds `identity { scope = "..." }`. At
  start the bridge creates the tables and backfills one person per local
  account and per distinct subject found in the state DB (refresh grants,
  consents), each with `linked_by = migration` and anchor = that subject. Any
  subject not seen yet gets its person lazily at first login (4.2). Backfill
  is idempotent (`ON CONFLICT DO NOTHING`).
- **Phase 2:** clients switch to `identity = "person"` one by one; nothing
  changes for unlinked persons (6.2). The users link.
- **Phase 3 (optional):** principals per CA (6.5).

Rollback: remove the client option (identity mode returns the old values,
which never stopped being computable); remove the block (tables are left in
place, unused).

## 11. Decisions the user must take (recommendation first)

1. **Scope** of the primary identifier: a long-lived organisational domain,
   not the issuer host (.net) nor the mail domain (.eu). Immutable once used.
2. **Storage:** dedicated tables (recommended) or `bridge_state` kinds.
3. **WebAuthn at link time:** always (recommended; adds person-level
   passkeys for federated persons) or only when the person has one.
4. **Survivor of a self-service link:** the starter; only singletons absorbed;
   other merges admin-only; absorbed UUID kept as `prior`.
5. **Claims in person mode:** `sub` from the anchor, `voperson_id` = primary,
   `preferred_username` unchanged unless a second opt-in; default identity
   mode for every existing client.
6. **Principals:** per identity in phase 1; per-CA opt-in later.
7. **Disable:** person-level disable blocks all identities; identity-level
   blocks one.
8. **Recovery:** admin-only after out-of-band verification; the verification
   policy is yours to define.
9. **Same-IdP identifier drift:** no auto-link; admin review queue.
10. **Cooling period** of 7 days and mail on every change.
11. **JupyterHub:** person mode + `voperson_id` as username; to verify against
    its real configuration.
12. **Pairwise clients:** `voperson_id` withheld unless the client asks.

## 12. Out of scope

Linking with non-SAML upstreams (none exist today); exposing the identity list
to RPs; the bridge acting as an IdP; automatic attribute aggregation across
linked identities.

## 13. Bibliography

Opened and cited:

- **voPerson v2.0.0**, github.com/voperson/voperson `voPerson.md`:
  voPersonID (OID 1.3.6.1.4.1.25178.4.1.6), "platform or enterprise
  identifier", multi-valued, caseIgnoreMatch; the `prior` option; platform
  identifiers assigned randomly or sequentially, permanent, not reassigned.
  No OIDC claim name is defined there.
- **AARC-G026** (2021-06-14, DOI 10.5281/zenodo.5504407): §2 opaque, e.g. a
  UUID v4; §3 unique, not reassigned, permanent (SHOULD), persistent, shared
  (proxy may withhold), opaque; §4.1 SAML via voPersonID; §4.2 `voperson_id`
  MUST be in ID Token and UserInfo; §5 proxies SHOULD forward it.
- **OASIS SAML V2.0 Subject Identifier Attributes Profile v1.0 cs01**: §2.2
  (eppn), §3.3.1-3.3.2 (syntax; never assigned to more than one subject),
  §3.4.2 (pairwise), §3.5.2 (shibmd:Scope, case-sensitive).
- **OpenID Connect Core 1.0**: §2 (`sub`), §5.7 (claim stability), §8 and
  §8.1 (pairwise).
- **NIST SP 800-63C-4**: §3.4, §3.8, §3.8.1, §3.8.3, §4.8, §4.9.
- **NIST SP 800-63A-4**: §2.1, §3.1 item 11 (nothing on linking by email).
- **Keycloak Server Administration Guide**, "First login flow" (AutoLink,
  Confirm Link Existing Account, Verify by Email / Re-authentication, Trust
  Email).
- **Puhuri user guide, MyAccessID account linking**
  (puhuri.neic.no/user_guides/myaccessid_account_linking).
- **ACCESS-CI**, operations.access-ci.org/identity/id-linking.
- Code: this repository at `v0.51.0`; `go-saml` v0.9.0 `assertion.go`,
  `metadata.go:97` (`inScope`), `sp.go:540` (scoped values outside the IdP's
  scopes are dropped: read from the comment, the filtering code itself not
  re-verified); PR #152 `docs/design/ha.md`; issues #53, #54, #96, #121.

Not read (do not rely on them through this document):

- refeds.org/specifications/voperson (HTTP 403).
- The GÉANT wiki pages for MyAccessID and eduTEAMS (browser interstitial).
- Forgejo, turnd and JupyterHub source or configuration (section 6.6 is
  inference).
