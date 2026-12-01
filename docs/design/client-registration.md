# Design: registering OIDC clients from the web portal

Status: **design proposal, not implemented.** Nothing here changes the
bridge until a follow-up pull request implements it. Line references are to
`main` at `de4baee`.

## 1. Goal and scope

Today every relying party is a `client { }` block in the configuration file
(`config.go:363-502`), and the provider never reloads its configuration
(`hangup.go:13-27`, README "the provider never reloads"). Adding a client
means editing the file and restarting.

Phase 1 (this design, in full): an **admin** — a local account in `admins`
whose passkey passes the existing admin gate (in production a YubiKey Bio,
certification level L2 or better) — registers, disables, rotates and deletes
OIDC clients from the web portal. Those clients live in `state` beside the
configured ones and take effect without a restart.

Phase 2 (outline only, section 9): an RFC 7591 / RFC 7592 registration
endpoint protected by initial access tokens that an admin mints in the
portal.

Out of scope in both phases: changing configured clients from the web,
`jwks_uri`, `client_secret_jwt`, and stored clients that use the device,
`client_credentials`, SSH, X.509, Kerberos, WireGuard or SSF features.

## 2. Prior art and what is reused

`priorart --repo go-authn/bridge "client registration"` and
`"dynamic registration"` found related merged work (pull requests #103
private_key_jwt, #135 accounts, #136 web invite, #137 attested AAGUID,
#138 admin_min_certification) and no branch or issue that implements client
registration.

Reused **inside the bridge**, not invented:

| Need | Existing pattern |
|---|---|
| Admin authentication | `adminRefusal` (`admininvite.go:81-103`): admin account, assertion at most `adminStepUpMax` = 3 min old, the admin's own passkey, attested AAGUID in `admin_aaguids`, metadata still trusted, minimum certification (#138). |
| Form hygiene | `accountInvite` (`admininvite.go:122-188`): `MaxBytesReader`, `sameOrigin`, `accountThrottled`, CSRF token compared in constant time, `account: audit:` log lines, per-admin rate limit. |
| Persistence | the `bridge_state` table (`state.go:47-76`), write-through, read whole at start. |
| Secret at rest | refresh tokens are stored as SHA-256 of a 256-bit random value (`state.go:37-41`, `hashToken` at `state.go:390`). |
| Key derivation | HKDF from the 32-byte `subject_salt_file` with a label (`local.go:170`, `loginseal.go:64`, `passkeys.go:479`). |
| JWK validation | `loadClientKeys` (`clientassertion.go:52`), the same rules as a configured `jwks`. |
| Revocation | `revokeMatching` (`operate.go:161`), `revokeFamily` (`refresh.go:142`). |
| Admin API | `ListClients` in `proto/bridge/admin/v1/admin.proto:24`, served by `admin.go:172-182`. |

**Other org repositories.** No claimward work on admin approval was found:
`priorart` could not read claimward's tracker or branches (HTTP 422 and
"could not resolve"), so that is an unread surface, not a proven absence.
go-fileshare has an admin console design (go-fileshare/fileshare#75,
`docs/ui.md`), and its open #163 gates admin OIDC with `at+jwt` access
tokens. That is a different trust model: fileshare is a relying party
whose admins come through OIDC, while the bridge *is* the provider and
already has a stronger local gate in hardware-key step-up. So the bridge's own `admininvite` gate is reused
and fileshare's is not. I read only those two titles, not the documents.

## 3. Blockers in the current code

Phase 1 cannot be implemented without these changes. Each one is part of the
phase 1 work.

1. **Admins require a mail block.** `checkAdmins` refuses `admins` without
   `mail { }` (`local.go:428-430`), and `isAdmin` requires `s.cfg.Mail != nil`
   (`admininvite.go:76-79`). So today, **no: an admin cannot exist without
   `mail`.** Proposal: move the mail requirement from `admins` to the
   `/account/invite` route. Without `mail`, the invite page says it is
   unavailable. Client management never needs mail; when mail exists, it is
   used for notifications only (§6.6).
2. **Any key-authenticated client gets `client_credentials`.**
   `clientCredentials` (`ssf.go:551-576`) gives the `machine` scope to every
   client with `keys != nil`. The grant dispatch (`token.go:102-113`) has no
   per-client grant check. A stored `private_key_jwt` client would silently
   become a machine identity whose `sub` is its client ID (RFC 9700 §4.15).
   Proposal: add a per-client grant allow-list that the token endpoint
   checks before dispatch. Configured clients keep today's implicit set, so
   nothing changes for them. Stored clients get exactly `authorization_code`
   and `refresh_token`.
3. **The client table is a static slice, and grants hold pointers into it.**
   `config.client(id)` is a linear scan that returns `&c.Clients[i]`
   (`config.go:1045-1052`). It is called from about fifteen sites
   (authorize, token, client assertion, Kerberos, login seal, SSF, SSH CA,
   state, WireGuard, X.509 CA), and `disable.go:389,434` and `admin.go:174`
   range over `cfg.Clients` directly. Configuration is immutable and has no
   lock. Proposal: a client **registry** (§5.1) that every one of these
   sites goes through, and every grant resolves its client again by ID at
   each use instead of keeping a pointer.
4. **State load would erase stored clients' grants.** At load,
   `state.go:476-479` deletes refresh rows whose client is unknown
   (`errUnknownClient`), and `state.go:339-346` deletes any row that fails
   to decode. If stored clients load after `persistStores`
   (`state.go:461`), every refresh family of every stored client is wiped
   at each start. A client row that fails to decode would also be dropped
   silently. Proposal: §5.2.
5. **The secret is compared in plaintext.** `token.go:75` compares the
   presented secret with `c.secret` using `subtle.ConstantTimeCompare`.
   Stored clients carry only a hash (§5.4), so verification must go
   through a hash compare.
6. **`loopbackHost` accepts `localhost`** (`config.go:1073`). RFC 8252
   §8.3 says `localhost` is NOT RECOMMENDED. Stored clients accept only
   `127.0.0.1` and `[::1]`. Configured clients are unchanged.

## 4. The stored client record

Kind `client` in `bridge_state`, with key = client ID and value = JSON:

```json
{
  "v": 1,
  "id": "bc-5n3q7k2m9x4w8r6t1v0y3z5a7c",
  "name": "Lab wiki",
  "status": "active",
  "source": "portal",
  "auth": "client_secret_basic",
  "secret_hash": "<base64 HMAC>",
  "secret_hash_prev": null,
  "secret_prev_until": 0,
  "jwks": null,
  "redirect_uris": ["https://wiki.example.org/oidc/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "pkce": "required",
  "accounts": "local",
  "subject": "pairwise",
  "refresh_lifetime": "720h",
  "created_by": "alice",
  "created_at": 1764600000,
  "created_with": {"credential": "<id>", "aaguid": "<aaguid>"},
  "updated_by": "alice",
  "updated_at": 1764600000,
  "iat_policy": null
}
```

`status` (`active` / `disabled` / `pending` / `deleted`), `source`
(`portal` / `dcr`) and `iat_policy` exist now so that phase 2 needs no
migration. Phase 1 writes only `active`, `disabled`, `deleted` and `portal`.

### 4.1 Client ID

The server generates the ID: `bc-` followed by 26 base32 characters (128
random bits). The admin never chooses it. The reasons:

- RFC 7591 §3.2.1: a client ID SHOULD NOT be currently valid for any other
  registered client. RFC 9700 §4.15.1: a client must not be able to choose
  a `client_id` that could be confused with a resource owner's `sub`. The
  bridge makes this concrete in two places. A `client_credentials` `sub` is
  the client ID (`ssf.go`), and a Kerberos machine principal is
  `<client id>@<issuer host>`, which #108 already guards against
  (`config.go:1016-1026`).
- Pairwise subjects are HMAC(salt, `"pairwise\x00" + client ID + …`)
  (`claims.go:197-206`). If an ID were reused, a new client would receive
  the subjects of a deleted one. **IDs are therefore never reused.**
  Deletion keeps a `deleted` tombstone row (no secret, no URIs) for as long
  as the state store lives.

Configuration load refuses a configured client ID that starts with `bc-`.
This is a **breaking change**: below v1 it ships as a MINOR release, with
a release note.

### 4.2 Name

`client_name` is untrusted text (RFC 7591 §5, OIDC Registration §9.1).
Rules:

- Plain text, 1 to 100 characters after NFC normalisation. Control
  characters, bidirectional overrides and zero-width characters are
  refused. It is always HTML-escaped by `html/template`.
- It must be unique across configured and stored clients after Unicode
  case folding and confusable folding (UTS #39 skeleton), so that
  "Lab Wiki" and "Lab Wіki" (Cyrillic і) cannot both exist. A collision is
  refused at create time.
- A collision can still appear at start: a configured client may have
  gained the same name since. The provider then logs it, marks the stored
  client on the admin page, and **still starts**, because refusing to start
  over a display name would turn a cosmetic clash into an outage. The
  account page always shows `Name (ID)` (`account.go:262-263`), which makes
  the clash visible.

`logo_uri`, `policy_uri`, `tos_uri` and `client_uri` are **not accepted in
phase 1**. The bridge has no consent page for the code flow. The only places
a client name appears are the device confirmation page (`device.go:271`;
stored clients have no device grant) and the account's application list.
So a logo would only add a fetchable, spoofable URL (OIDC Registration
§9.1). If a later version adds them, their host must equal a redirect URI
host, as §9.1 and RFC 7591 §5 recommend.

## 5. Mechanisms

### 5.1 Registry

A `clientRegistry` holds an immutable snapshot, `map[string]*client`, built
from the configured clients plus the stored clients whose status is
`active` or `disabled`. It is published through `atomic.Pointer`. Every
mutation:

1. takes a single writer mutex;
2. writes the row to `bridge_state` **synchronously** and returns the error
   to the admin if the write fails. This is unlike the queued retry used for
   grants (`state.go:354-381`): an admin must never see a secret for a
   client that was not persisted;
3. builds a new snapshot and swaps the pointer.

Readers never lock. `config.client(id)` becomes `registry.lookup(id)`. Code
paths that keep a client across requests (authorization codes, refresh
families, device grants, login seals) store the **ID** and look it up again
at each use. A disabled or deleted client therefore fails at authorize, at
the token endpoint, at refresh and at `/userinfo` on the very next request.

Configured clients win every lookup: a stored row whose ID is a configured
ID cannot exist, because of the `bc-` prefix rule (§4.1).

### 5.2 Load order and fail-closed decode

At start:

1. Configuration loads and is validated, as today.
2. **Client rows load first**, through a dedicated loader:
   - `expires` is written as `math.MaxInt64`, so the expiry sweep at
     `state.go:302-305` never removes a client row;
   - a row that does not decode, or does not validate against the same
     rules as creation, **stops the start** with an error naming the row.
     The generic "drop what does not decode" path (`state.go:339-346`)
     exists for transient grants, and dropping a client silently would
     orphan every user grant it has.
3. The registry is built.
4. `persistStores` (`state.go:461`) restores refresh families, which now
   resolve stored client IDs through the registry. A family whose client is
   `deleted` is dropped, which is the intended result. A family whose client
   is `disabled` is kept but refused at use, so re-enabling a client brings
   its sessions back only if the admin chooses "enable without revoking"
   (§6.5).

The single-process rule of `state` (`state.go:34`) applies unchanged. Two
bridge processes sharing a database would each hold their own snapshot, and
one would not see the other's new clients until restart. `state` is already
documented as single-process (`state.go:34`). The client registry inherits
that limit and does not try to fix it.

### 5.3 Authentication methods

| `token_endpoint_auth_method` | Phase 1 | Rules |
|---|---|---|
| `none` (public) | yes | PKCE `S256` required (RFC 9700 §2.1.1, RFC 8252 §8.1). `or_nonce` is refused, as for configured public clients (`config.go:981-991`). |
| `client_secret_basic` | yes | §5.4. |
| `client_secret_post` | yes | §5.4. Offered for compatibility; the form recommends basic. |
| `private_key_jwt` | yes | `jwks` pasted inline, at most 16 KiB, validated by `loadClientKeys` (`clientassertion.go:52`) exactly as a configured `jwks`. That function bounds the number of keys but not the raw size, so the form bounds the size. RFC 9700 §2.5 recommends asymmetric client authentication; the form presents it first for confidential clients. |
| `client_secret_jwt` | **no** | OIDC Core §9: the client signs with HMAC keyed by the secret itself, so the server must hold the plaintext secret to verify. The user rule "never store a secret in plaintext" excludes it. RFC 9700 §2.5 also discourages storing symmetric keys. |
| `jwks_uri` | no | It would make the bridge fetch an admin-supplied URL at token time (SSRF and availability coupling). That is deferred to a later design. |

Public clients for native apps follow RFC 8252 §8.5: no static secret is
ever issued to a native app. The form asks "native or browser app with no
backend?" and then forces `none`.

### 5.4 Client secret: generation, storage, verification

- **Generation.** The secret is 32 bytes from `crypto/rand`, base64url,
  43 characters. It is shown once on a page sent with
  `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and never
  logged. `client_secret_expires_at` is 0, meaning it does not expire
  (RFC 7591 §3.2.1 requires the field when a secret is issued; that matters
  in phase 2).
- **Storage.** Only `secret_hash` is stored:

  ```text
  K   = HKDF-SHA-256(ikm = subject salt, info = "go-authn bridge client secret v1")
  tag = HMAC-SHA-256(K, client_id || 0x00 || secret)
  ```

- **Verification** for `client_secret_basic` (after the `urlUnescape`
  that `token.go` already does) and `client_secret_post`: compute `tag'`
  from the presented secret and the authenticated `client_id`, then
  `subtle.ConstantTimeCompare(tag', secret_hash)`. During a rotation
  overlap (§6.5), the previous hash is checked too while
  `now < secret_prev_until`. Configured clients keep the plaintext compare
  at `token.go:75` because their secret is already a file on disk.
- **Why HMAC-SHA-256 and not a slow KDF** (argon2id, scrypt, bcrypt):
  - Slow KDFs exist to make guessing *low-entropy, human-chosen* secrets
    expensive. This secret has 256 bits of entropy and the server chooses
    it (RFC 7592 §2.2: a client MUST NOT choose its own secret), so there
    is no dictionary to resist. One SHA-256 is already enough, which is the
    reasoning the bridge applies to refresh tokens (`state.go:37-41`).
  - A slow KDF runs on **every** token request. At argon2id's recommended
    cost, the unauthenticated token endpoint becomes a CPU and memory
    amplifier, which a remote attacker can trigger with nothing more than
    a client ID.
  - The HMAC key (pepper) comes from the subject salt file, which is not
    in the database. A stolen `bridge_state` dump therefore cannot even
    test a guessed secret. Binding the client ID stops someone with write
    access to the database from copying one client's hash onto another
    client.
  - Rotating the subject salt already changes every pairwise `sub`
    (`claims.go:197-206`). It would now also invalidate every stored
    secret, and the README must say so wherever the salt file is
    described. The `v1` label lets a future version change the
    construction.

### 5.5 Redirect URIs

They are validated at creation and matched at authorize time by the
existing `redirectAllowed` (`authorize.go:196-217`): an exact string match,
plus the loopback any-port rule. That matching already follows RFC 9700
§2.1 and §4.1.3 (simple string comparison, RFC 3986 §6.2.1).

Creation rules for stored clients, stricter than configuration:

- At least 1 and at most 10 URIs, each at most 512 bytes, and no duplicates.
- Absolute, with no fragment (OIDC Registration §2), no userinfo and no
  `*` anywhere. There are no wildcards and no pattern syntax.
- The scheme must be `https`, **or** `http` with host exactly `127.0.0.1`
  or `[::1]` (RFC 8252 §7.3). The port is ignored at match time, and a
  port given at registration is kept but not required (§7.3, §8.4).
  `localhost` is refused (RFC 8252 §8.3).
- Private-use schemes (RFC 8252 §7.1) are accepted only in reverse-domain
  form, which must contain a `.` (RFC 8252 §8.4: schemes without a period
  SHOULD be rejected), and only for `none` clients. *Open question 3.*
- The host must not be the bridge's own issuer host. That prevents chaining
  through the bridge's own pages.

Errors raised before the client and redirect URI are validated are shown
on the bridge, never redirected (RFC 9700 §4.11.2 on abusing registered
redirects).

### 5.6 Other client properties

| Property | Stored-client rule |
|---|---|
| `grant_types` | exactly `authorization_code`, `refresh_token`, enforced by the allow-list (blocker 2). The response type is `code` only (RFC 7591 §2.1 consistency). |
| `accounts` | `local`, `federated` or both, validated by the existing `checkAccounts` (`config.go:950`). |
| `subject` | `pairwise` by default, `public` allowed. *Open question 4.* |
| `audience` | fixed to `[client ID]`, as the configured default. *Open question 5.* |
| `refresh_lifetime` | bounded by a cap (proposed 30 days); empty means the same default a configured client gets. |
| device, `client_credentials`, `ssh`, `x509`, `kerberos`, `wireguard`, `ssf` | configuration only. |

## 6. The portal

### 6.1 Routes

They go beside the existing account routes (`account.go:86-103`):

| Route | Method | Action |
|---|---|---|
| `/account/clients` | GET | list configured clients (read-only, "from configuration") and stored clients (status, created by, created at). |
| `/account/clients/new` | GET, POST | create; the response page shows the client ID and, once, the secret. |
| `/account/clients/{id}` | GET | details. |
| `/account/clients/{id}/rotate` | POST | new secret, with an optional overlap. |
| `/account/clients/{id}/disable` | POST | disable and revoke. |
| `/account/clients/{id}/enable` | POST | re-enable. |
| `/account/clients/{id}/delete` | POST | tombstone and revoke. |

A configured client ID in any POST path is refused with "configured in the
file; edit the configuration".

### 6.2 Gate

Every request, GET included, passes `adminRefusal` (`admininvite.go:81-103`).
On top of that:

- POSTs go through `sameOrigin`, a `MaxBytesReader` of 32 KiB (the `jwks`
  field needs more room than the invite form), a CSRF token from
  `accountCSRF(k)` compared in constant time, and `accountThrottled`;
- **every** POST requires an assertion at most `adminStepUpMax` (3 min)
  old. Each create, rotate, disable or delete asks for the hardware key
  again when that window has passed. A stolen session cookie alone can
  therefore not change a client;
- the session's credential must still be an attested key in
  `admin_aaguids` that is still trusted, so a key whose metadata was
  revoked loses access immediately (#137, #138).

### 6.3 Limits (DoS)

- At most 20 client mutations per admin per hour, on the same mechanism as
  `adminInviteMax`.
- A global cap on active plus disabled stored clients, 500 by default and
  configurable. Tombstones are small and do not count.
- Every field has a length bound (§4.2, §5.5, §5.3).

### 6.4 Audit

Every mutation logs one line in the existing format:

```text
account: audit: client: <admin> <action> <client_id> name=<quoted> with credential <credential id> aaguid <aaguid> from <remote addr>
```

The secret and its hash never appear in the line. When `mail { }` exists,
the other admins receive a notification naming the admin, the action, the
client ID and the key. That way a compromised admin key cannot add a client
unnoticed.

### 6.5 Disable, enable, rotate, delete

- **Disable**: status becomes `disabled` in the same synchronous write.
  Then the bridge revokes, by client ID, every refresh family
  (`revokeMatching` keyed on `g.client.ID`, a new `revokeClient` beside
  `revokePerson` at `operate.go:111`), pending authorization codes, device
  grants, and login seals. `/userinfo` and every other path refuse the
  client because they resolve it by ID through the registry (§5.1).
  Access tokens already handed to resource servers stay valid until they
  expire, the same limit `operate.go:104-110` documents for
  `RevokePerson`.
- **Enable** brings a client back with no sessions. That is the default;
  restoring sessions would need families to survive the disable, which
  this design does not keep.
- **Rotate** generates a new secret and shows it once. The admin chooses
  an overlap of 0 (default), 1 h, 24 h or 7 days. During the overlap,
  `secret_hash_prev` still verifies. Rotation does not revoke refresh
  families, because secrets authenticate the client, not the user. A
  "rotate and revoke" checkbox covers a suspected leak.
- **Delete**: disable, then rewrite the row as a tombstone (ID, name,
  `status=deleted`, who and when). The ID is never reissued (§4.1).

### 6.6 Admin API (gRPC)

`ListClients` (`admin.go:172-182`) also returns stored clients, with a new
`source` field (`config` / `portal`) and `status`. Create, rotate, disable
and delete stay **web-only** in phase 1, because the gRPC admin API has no
per-person hardware-key step-up to tie the audit line to. *Open question 6.*

### 6.7 Documentation

The README section "Inviting a local account from the web: `admins`"
(README.md:493-532) gains a sibling section on registering clients. The
admin API section (README.md:1553) documents the new fields. The docs
site and landing page are updated in the implementation pull requests.

## 7. Threat model

| Threat | Mitigation |
|---|---|
| **Spoofed name (phishing)**: a client called "University Mail" lures users. | Only admins with an attested hardware key create clients. Names are unique after case and confusable folding (§4.2). There is no logo. The only user-facing surface is the account list, which shows `Name (ID)`. Stored clients get no device grant, so the device confirmation page, the one page where a name alone asks the user to approve something, never shows a stored client. Audit lines and mail notifications. |
| **Open redirect** (RFC 9700 §2.1, §4.11.2) | Exact match, no wildcard, https or loopback IP only, no fragment, no `localhost`, no issuer host. Errors before redirect validation are not redirected. |
| **Admin session theft** | Step-up at most 3 min on every POST, attested AAGUID that is still trusted, min certification L2, CSRF, `sameOrigin`, the existing session cookie flags. A thief within the 3-minute window can act once; audit and mail make it visible. |
| **Secret leakage** | Shown once with `no-store`; HMAC with a pepper kept outside the database; never logged; overlap rotation; asymmetric `private_key_jwt` offered first (RFC 9700 §2.5). `client_secret_jwt` refused. |
| **Stolen database** | A hash alone cannot authenticate, and without the salt file guesses cannot even be checked. Tombstones hold no secret. |
| **DoS by registrations** | Per-admin rate limit, global cap, field bounds, request size bounds. The HMAC is cheap, so the token endpoint does no extra work per guess. |
| **DoS on the token endpoint** | Verification costs one HMAC, the same order as today's compare; no slow KDF (§5.4). |
| **Config and stored-client races** | There is no reload: the provider never rereads its configuration (`hangup.go:13-27`), so the only "race" is at restart. The `bc-` prefix makes ID collisions impossible. A name collision is logged and does not block start (§4.2). Clients load before grants (§5.2). An undecodable client row fails start instead of being dropped. Writes are serialised by one mutex, and readers see whole snapshots. |
| **Grant confusion** (RFC 9700 §4.15) | Per-client grant allow-list (blocker 2); server-chosen IDs that cannot match a `sub` or a Kerberos principal. |
| **ID reuse leaking pairwise subjects** | IDs are never reused; tombstones. |
| **Several bridge processes on one database** | Unsupported, as for all `state` (`state.go:34`); documented. |

## 8. Implementation order (each step a pull request)

1. Registry with re-resolution by ID, no behaviour change (blocker 3).
2. Per-client grant allow-list (blocker 2).
3. Admins without `mail` (blocker 1).
4. Stored-client loader, load order, hash verification, `bc-` reservation
   (blockers 4, 5, 6); MINOR release.
5. Portal routes, gate, audit, revocation; README and docs.
6. `ListClients` fields.

Every step gets tests. The new loader and the redirect URI and `jwks`
form parsers get fuzz targets with a committed corpus.

## 9. Phase 2 outline: RFC 7591 / RFC 7592

Outline only; it needs its own design pass.

- **Endpoint.** `POST /register` (RFC 7591 §3), JSON, TLS (§5). The
  endpoint is **closed** unless it receives an initial access token (IAT),
  which §3 allows ("MAY be protected"), departing from §3's SHOULD on open
  registration. Unknown metadata is ignored (§2). `client_id` is always
  server-chosen (§3.2.1).
- **Initial access tokens.** An admin mints them in the portal under the
  same gate as §6.2. Each one is single-use, lives at most 1 hour, has 256
  random bits, and is stored as its SHA-256 the way refresh tokens are.
  Each carries a **policy**: allowed redirect hosts, allowed auth methods,
  the `accounts` value, and the activation mode. It is consumed in the same
  synchronous write that creates the client.
- **Activation.**
  - *Trusted-domain*: if every redirect URI host is in the IAT policy's
    domain list (an exact host or a `.suffix` set by the admin), the
    client is `active` at once.
  - *Pending*: otherwise the client is stored as `pending`. It is invisible
    to authorize and token until an admin approves it in the portal (gate
    and audit as §6). Pending clients count towards the global cap and
    expire after 7 days unless approved.
- **Registration access tokens** (RFC 7592 §1.3, §2). 256 bits, issued
  once, stored as HMAC under a separate HKDF label, and sent as Bearer.
  Following §5 they do not expire, rotate on each successful update, and
  are invalidated on delete. After delete the endpoint answers 401 (§2.1).
  In an update request, a `client_secret` the client sends must match the
  current one, which works against the hash (§2.2), and the client can
  never set its own secret.
- **Validation** is the same function as phase 1 (§5.5, §5.6, §4.2). A
  `logo_uri` would be refused unless its host equals a redirect host (OIDC
  Registration §9.1, RFC 7591 §5).
- RFC 7592 is Experimental. The bridge would implement read, update and
  delete only if a relying party needs them.

## 10. Open questions for the maintainer

1. Approve moving the `mail` requirement from `admins` to `/account/invite`
   (blocker 1)?
2. Is reserving the `bc-` prefix for configured IDs acceptable as a
   MINOR-release break, or should the reservation be a configurable prefix?
3. Private-use URI schemes for stored public clients: allow them in
   reverse-domain form, or keep native apps configuration-only in phase 1?
4. Default `subject` for stored clients: `pairwise` (proposed) or `public`?
5. Should a stored client be able to name extra audiences, or only itself?
6. Should create, rotate and delete also exist on the gRPC admin API, and
   with what step-up?
7. Global cap default (500) and per-admin rate (20/h)?
8. Phase 2: is a closed-by-default endpoint (IAT mandatory) acceptable?
