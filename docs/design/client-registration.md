# Design: registering OIDC clients from the web portal

Status: **design proposal, not implemented.** Nothing here changes the
bridge until a follow-up pull request implements it. Line references are to
`main` at `de4baee`. Revision 2 folds in the adversarial security review of
revision 1 (PR #142, review comment of 2026-12-01). Section 11 maps each
finding to the change it caused.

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

The configuration file, which a web session cannot change, sets a
**ceiling** on what such clients may do (§5.7). Anything beyond the ceiling
needs a **second** admin's approval (§6.3). People see an interstitial page
the first time they sign in to such a client (§5.8).

The feature is **off** unless three things hold:

- the configuration has a `client_registration { }` block;
- the configuration has a `state { }` block, which the feature is refused
  without (as SSF is);
- a notification sink exists (§6.5).

Phase 2 (outline only, section 9): an RFC 7591 / RFC 7592 registration
endpoint protected by initial access tokens that an admin mints in the
portal.

Out of scope in both phases: changing configured clients from the web,
`jwks_uri`, `client_secret_jwt`, and stored clients that use the device,
`client_credentials`, SSH, X.509, Kerberos, WireGuard or SSF features. Native
apps (loopback and private-use redirect URIs) stay configuration-only in
phase 1 (§5.5).

## 2. Prior art and what is reused

`priorart --repo go-authn/bridge "client registration"` and
`"dynamic registration"` found related merged work (pull requests #103
private_key_jwt, #135 accounts, #136 web invite, #137 attested AAGUID,
#138 admin_min_certification) and no branch or issue that implements client
registration.

Reused **inside the bridge**, not invented:

| Need | Existing pattern |
|---|---|
| Admin authentication | `adminRefusal` (`admininvite.go:81-103`): admin account, the admin's own passkey, attested AAGUID in `admin_aaguids`, metadata still trusted, minimum certification (#138). Its 3-minute step-up *window* is **not** enough on its own here; §6.2 adds a per-action assertion. |
| Form hygiene | `accountInvite` (`admininvite.go:122-188`): `MaxBytesReader`, `sameOrigin`, `accountThrottled`, CSRF token compared in constant time, `account: audit:` log lines. |
| Persistence | the `bridge_state` table (`state.go:47-76`), write-through, read whole at start. |
| Secret at rest | refresh tokens are stored as SHA-256 of a 256-bit random value (`state.go:37-41`, `hashToken` at `state.go:390`). |
| Key derivation | HKDF from the 32-byte `subject_salt_file` with a label (`local.go:170`, `loginseal.go:64`, `passkeys.go:479`). |
| JWK validation | `loadClientKeys` (`clientassertion.go:52`), the same rules as a configured `jwks`. |
| Revocation | `revokeMatching` (`operate.go:161`), `revokeFamily` (`refresh.go:142`). |
| "Never" expiry | the `never` timestamp (year 9999) already used in `ssf.go`. |
| Admin API | `ListClients` in `proto/bridge/admin/v1/admin.proto:24`, served by `admin.go:172-182`. |

**Other org repositories.** No claimward work on admin approval was found:
`priorart` could not read claimward's tracker or branches (HTTP 422 and
"could not resolve"), so that is an unread surface, not a proven absence.
go-fileshare has an admin console design (go-fileshare/fileshare#75,
`docs/ui.md`), and its open #163 gates admin OIDC with `at+jwt` access
tokens. That is a different trust model: fileshare is a relying party
whose admins come through OIDC, while the bridge *is* the provider and
already has a stronger local gate in hardware-key step-up. So the bridge's
own `admininvite` gate is reused and fileshare's is not. I read only those
two titles, not the documents.

## 3. Blockers in the current code

Phase 1 cannot be implemented without these changes. Each one is part of the
phase 1 work.

1. **Admins require a mail block.** `checkAdmins` refuses `admins` without
   `mail { }` (`local.go:428-430`), and `isAdmin` requires `s.cfg.Mail != nil`
   (`admininvite.go:76-79`). So today, **no: an admin cannot exist without
   `mail`.** Proposal: move the mail requirement from `admins` to the
   `/account/invite` route. Client registration has its own requirement: a
   notification sink (§6.5), which is mail, or a second admin.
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
   at each start. Proposal: §5.2.
5. **The secret is compared in plaintext.** `token.go:75` compares the
   presented secret with `c.secret` using `subtle.ConstantTimeCompare`.
   Stored clients carry only a hash (§5.4), so verification must go
   through a hash compare.
6. **`loopbackHost` accepts `localhost`** (`config.go:1073`). RFC 8252
   §8.3 says `localhost` is NOT RECOMMENDED. This matters only when native
   apps leave configuration (open question 3); configured clients are
   unchanged.
7. **Issued access tokens do not name their client.** `issuedToken` and
   `storedIssued` (`state.go`, the `/userinfo` path in `token.go`) hold no
   client ID, so `/userinfo` cannot refuse the tokens of a disabled client.
   Proposal: add the field; tokens issued before the upgrade have no client
   ID, and the rule for them is "unknown client: accepted until expiry",
   which is the lifetime of one access token after the upgrade.
8. **`client == nil` means "account page".** A login of kind `account` has
   no client, and code tests for nil at `authorize.go:250`, `acs.go:102` and
   `loginseal.go:80`. With re-resolution by ID, a client that is gone must
   never turn into that nil. Proposal: a distinct `errClientGone`, the way
   `openLogin` already returns an error today.

## 4. The stored client record

Kind `client` in `bridge_state`, with key = client ID and value = JSON:

```json
{
  "v": 1,
  "id": "bc-5n3q7k2mzx4wqr6tavby3z5a7c",
  "name": "Lab wiki",
  "status": "active",
  "source": "portal",
  "auth": "client_secret_basic",
  "secret_alg": "hmac-sha256-v1",
  "secret_hash": "<base64 HMAC>",
  "secret_hash_prev": null,
  "secret_prev_until": 0,
  "jwks": null,
  "redirect_uris": ["https://wiki.example.org/oidc/callback"],
  "scopes": ["openid"],
  "grant_types": ["authorization_code", "refresh_token"],
  "pkce": "required",
  "accounts": "local",
  "subject": "pairwise",
  "refresh_lifetime": "720h",
  "within_ceiling": true,
  "approved_by": null,
  "created_by": "alice",
  "created_at": 1764600000,
  "created_with": {"credential": "<id>", "aaguid": "<aaguid>"},
  "updated_by": "alice",
  "updated_at": 1764600000,
  "last_used": 1764600000,
  "review_at": 1796136000,
  "iat_policy": null,
  "mac": "<base64 HMAC over the canonical row, §5.9>"
}
```

`status` takes the values `active`, `disabled`, `pending` and `deleted`.
`source` takes `portal` or `dcr`. Together with `iat_policy`, these fields
exist now so that phase 2 needs no migration.

### 4.1 Client ID

The server generates the ID: `bc-` followed by 26 lower-case base32
characters (128 random bits), matching `^bc-[a-z2-7]{26}$`. The admin never
chooses it. The reasons:

- RFC 7591 §3.2.1: a client ID SHOULD NOT be currently valid for any other
  registered client. RFC 9700 §4.15.1: a client must not be able to choose
  a `client_id` that could be confused with a resource owner's `sub`. The
  bridge makes this concrete in two places. A `client_credentials` `sub` is
  the client ID (`ssf.go`), and a Kerberos machine principal is
  `<client id>@<issuer host>`, which #108 already guards against
  (`config.go:1016-1026`).
- Pairwise subjects are HMAC(salt, `"pairwise\x00" + client ID + …`)
  (`claims.go:197-206`). If an ID were reused, a new client would receive
  the subjects of a deleted one. With 128 random bits a collision is not a
  practical risk, and creation still checks for an existing row.

Configuration load refuses a configured client ID that starts with `bc-`.
The stored-client loader refuses a row whose key is not its `id`, or whose
`id` does not match the pattern (§5.2). Together these keep "configured
clients win every lookup" true. This is a **breaking change**: below v1 it
ships as a MINOR release, with a release note.

**Tombstones.** Deleting a client rewrites it as a tombstone: ID, name,
`status=deleted`, who deleted it and when, and no secret, keys or URIs.
Random IDs already prevent reuse, so tombstones are **audit records**.
Their name stays reserved (§4.2). They are kept for a configured retention
period (default 2 years) and then purged, so they do not grow without
bound.

### 4.2 Name

`client_name` is untrusted text (RFC 7591 §5, OIDC Registration §9.1).
Rules:

- Plain text, 1 to 64 characters after NFC normalisation, always
  HTML-escaped by `html/template`. A name that NFKC normalisation would
  change is refused. This covers fullwidth `ＡＤＭＩＮ`, modifier `ᴬᴰᴹᴵᴺ` and
  digraph `ǆ`: script tables such as `unicode.Latin` admit these forms, and
  they would otherwise get past the reserved list and the uniqueness check.
- A **restricted profile**: letters from a single script (Latin, Greek or
  Cyrillic; no mixing), digits, space, and `-_.()&'`. Control characters,
  bidirectional overrides and zero-width characters fail by construction.
  There is no UTS #39 skeleton table: `golang.org/x/text` has none, and an
  embedded table would drift between releases. The single-script profile
  stops **mixed-script** spoofing only. A name written entirely in a
  look-alike script still passes: all-Cyrillic `Мооԁӏе` is accepted even
  when `Moodle` is reserved. The same holds for look-alikes within one
  script (`ADMİN` with U+0130 against `Admin`). This residual risk is
  accepted, because a name is never shown alone: the interstitial (§5.8)
  and the portal always show it beside the redirect host and the client ID.
  Second-admin approval (§6.3) covers clients outside the ceiling.
- Unique, after Unicode case folding, across configured clients, stored
  clients and tombstones.
- Not on the **reserved list** in `client_registration { reserved_names }`.
  That list always includes the issuer host and every configured IdP's
  display name, so an admin can stop "IT Security" or the institution's
  own brand from being registered.
- A collision can still appear at start, because a configured client may
  have gained the same name since. The provider then logs it, marks the
  stored client on the admin page, and **still starts**: refusing to start
  over a display name would turn a cosmetic clash into an outage.

The name is never shown alone. The interstitial (§5.8) and the account list
(`account.go:262-263`) always show it beside the redirect host and the
client ID.

`logo_uri`, `policy_uri`, `tos_uri` and `client_uri` are **not accepted in
phase 1**: a logo would only add a fetchable, spoofable URL (OIDC
Registration §9.1). If a later version adds them, their host must equal a
redirect URI host, as §9.1 and RFC 7591 §5 recommend.

## 5. Mechanisms

### 5.1 Registry

A `clientRegistry` holds an immutable snapshot, `map[string]*client`, built
from the configured clients plus the stored clients whose status is
`active` or `disabled`, and records the quarantined IDs (§5.2). It is
published through `atomic.Pointer`. Every mutation:

1. takes a single writer mutex;
2. writes the row to `bridge_state` **synchronously** and returns the error
   to the admin if the write fails. This is unlike the queued retry used for
   grants (`state.go:354-381`): an admin must never see a secret for a
   client that was not persisted;
3. builds a new snapshot and swaps the pointer;
4. bumps the registry **generation** (§5.9).

Readers never lock. `config.client(id)` becomes `registry.lookup(id)`,
which returns either the client or a distinct error: unknown, disabled,
pending, quarantined, gone (blocker 8). Code paths that keep a client across
requests (authorization codes, refresh families, issued tokens, device
grants, login seals) store the **ID** and look it up again at each use.

**Race between a request and a disable.** A token request can resolve the
client just before the snapshot swap and then store a refresh family after
`revokeClient` ran. `issue` already re-checks the person after its put for
this reason. The same applies here: after every put of a code, refresh
family or issued token, the bridge re-reads the client's status from the
current snapshot, and deletes what it just wrote if the client is no longer
`active`.

### 5.2 Load order, integrity and quarantine

At start:

1. Configuration loads and is validated, as today. The feature is refused
   without `state { }`.
2. The provider takes a **start-up lease** row (kind `lease`, key
   `provider`), holding the process ID, host and a heartbeat. A second
   process that finds a live lease refuses to start. That closes the window
   where an old and a new process overlap during a restart and the old one
   keeps honouring a client the new one deleted.
3. **Client rows load first**, through a dedicated loader:
   - `expires` is the existing `never` timestamp (year 9999, `ssf.go`). It
     is **not** `math.MaxInt64`: `time.Unix(math.MaxInt64, 0)` wraps, and
     `.After(time.Now())` is then false, so any path that turns the column
     back into a `time.Time` would treat the row as long expired;
   - the loader checks, in this order: the row MAC (§5.9); that the key
     equals `id`; that `id` matches `^bc-[a-z2-7]{26}$`; that the JSON
     decodes with known fields only;
   - a row that fails any of these is **quarantined**, not dropped and not
     fatal. The row is kept untouched. Its client is refused everywhere,
     but its grants are kept, so a repaired row brings its sessions back.
     `/readyz` reports degraded, a loud log line names the row, and the
     admin page lists it;
   - **policy** rules (redirect URIs inside today's ceiling, `accounts`
     still configured, name still free) are checked at creation and
     approval only. At load, a client that no longer satisfies them gets a
     warning on the admin page and a log line. It is **not** refused: a
     changed issuer host or a removed `local` block must not stop every
     login in the centre. The one exception is the ceiling (§5.7). A client
     now outside it goes to `pending` and needs a second admin's approval
     again.
4. The registry is built, and the generation is compared with the last one
   recorded (§5.9).
5. `persistStores` (`state.go:461`) restores refresh families, which now
   resolve stored client IDs through the registry. A family whose client is
   `deleted` is dropped, which is the intended result. A family whose client
   is `disabled`, `pending` or quarantined is kept and refused at use.

An **offline command**, `authn-bridge clients list|disable|delete|requarantine`,
works on the state database while the provider is stopped. It covers the
case where the portal cannot be reached, for example because the `local`
block that holds the admins is broken. It writes audit records like the
portal does (§6.5), naming the operating-system user.

### 5.3 Authentication methods

| `token_endpoint_auth_method` | Phase 1 | Rules |
|---|---|---|
| `client_secret_basic` | yes | §5.4. |
| `client_secret_post` | yes | §5.4. Offered for compatibility; the form recommends basic. |
| `private_key_jwt` | yes | `jwks` pasted inline, at most 16 KiB, validated by `loadClientKeys` (`clientassertion.go:52`) exactly as a configured `jwks`. That function bounds the number of keys but not the raw size, so the form bounds the size. The implementation must confirm, with a test, that it refuses `oct` keys and any JWK carrying private parts (`d`, `p`, `q`, …), and the form never echoes a refused paste. RFC 9700 §2.5 recommends asymmetric client authentication; the form presents it first. |
| `none` (public) | yes, https only | PKCE `S256` required (RFC 9700 §2.1.1, RFC 8252 §8.1). `or_nonce` is refused, as for configured public clients (`config.go:981-991`). In phase 1 this is a browser app on an https origin. |
| `client_secret_jwt` | **no** | OIDC Core §9: the client signs with HMAC keyed by the secret itself, so the server must hold the plaintext secret to verify. The user rule "never store a secret in plaintext" excludes it. RFC 9700 §2.5 also discourages storing symmetric keys. |
| `jwks_uri` | no | It would make the bridge fetch an admin-supplied URL at token time (SSRF and availability coupling). That is deferred to a later design. |

Native apps (RFC 8252) are configuration-only in phase 1 (§5.5). RFC 8252
§8.5 still governs them: no static secret is ever issued to a native app.

### 5.4 Client secret: generation, storage, verification

- **Generation.** The secret is 32 bytes from `crypto/rand`, base64url,
  43 characters. It is shown once on a page sent with
  `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and never
  logged. `client_secret_expires_at` is 0, meaning it does not expire
  (RFC 7591 §3.2.1 requires the field when a secret is issued; that matters
  in phase 2).
- **Storage.** Only `secret_hash` is stored, with `secret_alg` naming the
  construction, so a later change does not depend on the HKDF label alone:

  ```text
  K   = HKDF-SHA-256(ikm = subject salt, info = "go-authn bridge client secret v1")
  tag = HMAC-SHA-256(K, client_id || 0x00 || secret)
  ```

- **Verification** for `client_secret_basic` (after the `urlUnescape`
  that `token.go` already does) and `client_secret_post`:
  1. refuse at once any presented secret that is not exactly 43 characters
     of the base64url alphabet, before hashing anything;
  2. compute `tag'` from the presented secret and the authenticated
     `client_id`;
  3. compare it with `subtle.ConstantTimeCompare(tag', secret_hash)`.

  During a rotation overlap (§6.6), the previous hash is checked too while
  `now < secret_prev_until`. Configured clients keep the plaintext compare
  at `token.go:75`.
- **Why HMAC-SHA-256 and not a slow KDF** (argon2id, scrypt, bcrypt).
  The review confirmed this choice.
  - Slow KDFs exist to make guessing *low-entropy, human-chosen* secrets
    expensive. This secret has 256 bits of entropy and the server chooses
    it (RFC 7592 §2.2: a client MUST NOT choose its own secret), so there
    is no dictionary to resist. One SHA-256 is already enough, which is the
    reasoning the bridge applies to refresh tokens (`state.go:37-41`).
  - A slow KDF runs on **every** token request. At argon2id's recommended
    cost, the unauthenticated token endpoint becomes a CPU and memory
    amplifier, which a remote attacker can trigger with nothing more than
    a client ID.
  - The pepper (the HKDF key from the salt file) is **not** there because
    a stolen dump could test guesses. At 256 bits, guessing is hopeless
    either way. Its real value is that someone who can write to the
    database cannot set a secret of their choice without the salt. That
    matters only together with the row MAC (§5.9), which closes the other
    ways such a writer could change a client. Binding the client ID stops
    a hash from being copied from one client to another.
- **The salt file becomes a root of trust for six things:** pairwise
  subjects, CSRF tokens, login seals, passkey handles, client secrets and
  the client row MAC. The README must say so wherever the salt file is
  described. Rotating the salt changes every pairwise `sub`
  (`claims.go:197-206`), invalidates every stored secret, and quarantines
  every stored client row until an admin re-signs them with the offline
  command.
- **Follow-up, out of scope here:** configured clients keep a plaintext
  `secret_file`. The rule against storing secrets in plaintext argues for a
  `secret_hash` form for them too, in a separate change.

### 5.5 Redirect URIs

They are matched at authorize time by the existing `redirectAllowed`
(`authorize.go:196-217`): an exact string match, plus the loopback any-port
rule. That matching already follows RFC 9700 §2.1 and §4.1.3 (simple string
comparison, RFC 3986 §6.2.1). Exact matching is only as safe as what was
registered, so creation accepts **canonical input only**:

- At least 1 and at most 10 URIs, each at most 512 bytes, and no duplicates.
- Parsed with `net/url`. `Opaque` must be empty and `Host` non-empty. That
  refuses `https:account/x`, `https:/account/x` and `https:///evil.example/cb`,
  which a browser would resolve against the issuer itself.
- The scheme is exactly `https`, in lower case.
- The host is an ASCII name in lower case: labels of letters, digits and
  hyphens, with no trailing dot and no IP literal. An IDN host is accepted
  only as its A-label (`xn--…`). The admin is shown the decoded form, and
  the A-label is what is stored and matched.
- There is no userinfo, no fragment (OIDC Registration §2), and no `*`.
- The port is absent or explicit and not the default (`https://h:/cb` and
  `https://h:443/cb` are both refused).
- The path has no dot segments, no `//`, no backslash, and no
  percent-encoded `.`, `/` or `\`, in any case. Other percent-encodings
  must use upper-case hex.
- The string must equal its own `url.URL.String()` re-serialisation.
- After that normalisation, the host must not be the issuer host. That
  prevents chaining through the bridge's own pages.
- The host must be inside the ceiling's `redirect_hosts` (§5.7), or the
  client needs a second admin (§6.3).

The rejected forms above, which the review reproduced with `net/url`, go
into the committed fuzz corpus of the validator.

**Loopback and private-use schemes** (RFC 8252 §7.1, §7.3) are
**configuration-only in phase 1**. On a shared login node, any local user
can bind the loopback port (RFC 8252 §8.3). PKCE is then the only
protection, and that is a decision for an operator editing the file, not
for a web form. If a later phase allows them, it is only for `none`
clients, with `127.0.0.1` and `[::1]` only, never `localhost`, and
reverse-domain schemes containing a `.` (RFC 8252 §8.4).

Errors raised before the client and redirect URI are validated are shown
on the bridge, never redirected (RFC 9700 §4.11.2).

### 5.6 Other client properties

| Property | Stored-client rule |
|---|---|
| `grant_types` | exactly `authorization_code`, `refresh_token`, enforced by the allow-list (blocker 2). The response type is `code` only (RFC 7591 §2.1 consistency). |
| `scopes` | a per-client list, **`openid` only by default**. `/authorize` refuses a request for any scope outside the list. Refresh keeps the scopes of the grant, which are already a subset. The list appears in the audit line and on the interstitial. Today `/authorize` accepts `profile`, `email`, `eduperson` and `groups` from every client and gates only the bridge's own scopes. For stored clients the list closes that gap. Configured clients are unchanged. |
| `accounts` | `local`, `federated` or both, validated by the existing `checkAccounts` (`config.go:950`), and within the ceiling's `accounts`. |
| `subject` | **`pairwise` only.** `public` stays configuration-only. |
| `audience` | **its own client ID, never another.** An extra audience would make the client's access tokens replayable at another resource server (go-fileshare, for example). |
| `refresh_lifetime` | bounded by a cap (proposed 30 days); empty means the same default a configured client gets. |
| device, `client_credentials`, `ssh`, `x509`, `kerberos`, `wireguard`, `ssf` | configuration only. |

### 5.7 The ceiling in the configuration file

```hcl
client_registration {
  redirect_hosts = ["wiki.example.org", ".apps.example.org"]
  scopes         = ["openid", "profile", "email"]
  accounts       = ["local", "federated"]
  reserved_names = ["Example University", "IT Security"]
  max_clients    = 500
  review_after   = "8760h"
}
```

- **No block, no feature.** A web session cannot change this file, so the
  ceiling holds even if an admin key or session is compromised.
- `redirect_hosts` takes exact hosts, or `.suffix` entries that match on a
  label boundary. A suffix that is a public suffix (from the embedded
  Public Suffix List) is refused at load.
- A client is **within the ceiling** when every redirect host, every scope
  and its `accounts` value are inside these lists. A client within the
  ceiling becomes `active` on one admin's per-action assertion (§6.2).
- A client **outside the ceiling** is stored as `pending` and needs a
  second admin's approval (§6.3).

### 5.8 First-use interstitial

The first time a person signs in to a stored client, after authentication
and before the redirect, the bridge shows a page:

> You are signing in to **Lab wiki** at **wiki.example.org**.
> It will receive: your identifier (and, for each scope beyond `openid`,
> what that scope carries).
> Registered by *alice* on 2026-12-01. Client ID `bc-…`.
> [Continue] [Cancel]

- The redirect host is always shown beside the name, and is taken from the
  redirect URI of this request.
- The page is served under the same CSP and `frame-ancestors 'none'` as
  the other bridge pages. Continue is a POST with a CSRF token bound to the
  pending login. Cancel returns `access_denied` to the redirect URI, which
  was already validated.
- Consent is recorded as kind `client_seen`, keyed by
  HMAC(salt, person ‖ client ID), with `expires` set to the client's review
  date. The record is cleared when the client's scopes or redirect hosts
  change, so the person is asked again.
- This answers RFC 8252 §8.6 (do not process requests automatically without
  user interaction unless the client's identity is assured), RFC 6819
  §4.4.1.4, and RFC 7591 §5 (warn users about clients registered
  dynamically or never seen before).
- Configured clients do not show it. They are the operator's own services.

### 5.9 Integrity of client rows and rollback

A client row is authorization policy: it decides who may receive identities.
So the row carries its own MAC, and the loader trusts nothing else:

```text
Km  = HKDF-SHA-256(ikm = subject salt, info = "go-authn bridge client row v1")
mac = HMAC-SHA-256(Km, "client" || 0x00 || key || 0x00 || canonical JSON without "mac")
```

- The canonical JSON uses sorted keys and no insignificant whitespace.
  Covering the kind and key stops a valid row from being renamed.
- Without the salt, a database writer cannot insert a client, add a key to
  `jwks`, change `redirect_uris`, or turn `disabled` or `deleted` back to
  `active`. Each of these fails the MAC and is quarantined (§5.2).
- **Rollback** (a restored backup, or a writer replaying an old valid row)
  passes a per-row MAC. Against that:
  - the registry keeps a **generation** counter and a digest: SHA-256 over
    the sorted `(id, mac)` pairs of all client rows;
  - every mutation writes the new generation and digest into its audit line
    and notification (§6.5);
  - the provider also writes them to a file beside the salt file
    (`client_registry.state`, mode 0600). At start, if the database's
    generation is lower than the file's, or equal with a different digest,
    every stored client goes to `pending`. The admin page then shows "the
    client registry was rolled back from generation N to M". An admin
    re-approves the clients, or runs `authn-bridge clients accept-rollback`
    after a deliberate restore;
  - the README gains a restore procedure: restoring the database restores
    old clients. Re-check the secrets rotated and clients deleted since the
    backup, then accept the rollback.
- **Residual risk, stated plainly:** someone who holds both the salt file
  and write access to the database can forge clients. The salt file's
  protection is the boundary.

## 6. The portal

### 6.1 Routes

They go beside the existing account routes (`account.go:86-103`):

| Route | Method | Action |
|---|---|---|
| `/account/clients` | GET | list configured clients (read-only, "from configuration") and stored clients (status, within ceiling or not, created by, last used, review date, quarantined rows). |
| `/account/clients/new` | GET, POST | create; the response page shows the client ID and, once, the secret. |
| `/account/clients/{id}` | GET | details, and the client's audit history (§6.5). |
| `/account/clients/{id}/approve` | POST | second-admin approval of a `pending` client (§6.3). |
| `/account/clients/{id}/rotate` | POST | new secret, with an optional overlap. |
| `/account/clients/{id}/disable` | POST | disable and revoke. |
| `/account/clients/{id}/enable` | POST | re-enable. |
| `/account/clients/{id}/delete` | POST | tombstone and revoke. |

A configured client ID in any POST path is refused with "configured in the
file; edit the configuration".

### 6.2 Gate: one assertion per action

Every request, GET included, passes `adminRefusal` (`admininvite.go:81-103`).
On top of that:

- POSTs go through `sameOrigin`, a `MaxBytesReader` of 32 KiB (the `jwks`
  field needs more room than the invite form), a CSRF token from
  `accountCSRF(k)` compared in constant time, and `accountThrottled`.
- **Every mutation needs its own WebAuthn assertion.** `adminRefusal` alone
  checks only that the session's step-up is under 3 minutes old
  (`admininvite.go:86`, `account.go:594`), so one assertion would authorise
  every POST in the window. Instead, each mutation goes through a new
  ceremony purpose, `purposeClientAction`, beside `purposeStepUp` and
  `purposeAddKey`:
  1. the form is submitted;
  2. the server stores the action and its parameters, and derives the
     challenge as SHA-256(random nonce ‖ canonical digest of the action);
  3. the admin touches the key;
  4. the server verifies the assertion against that challenge, consumes the
     nonce once, and only then performs exactly that action.
  The credential named in the audit line therefore proves this action, not
  just a recent session.
- The credential must still be an attested key in `admin_aaguids` whose
  metadata is still trusted, so a key whose metadata was revoked loses
  access immediately (#137, #138).
- The single-use nonce also makes the one-time pages safe against reload.
  Reloading the rotate or create response re-posts a consumed nonce and is
  refused. It does not rotate again, which would drop the secret just
  deployed and its overlap.

### 6.3 Second-admin approval

A client outside the ceiling (§5.7) is created as `pending`. It is
invisible to `/authorize` and the token endpoint.

- Another admin approves it at `/account/clients/{id}/approve` with their
  own per-action assertion. The approver must be a **different account**
  and a **different credential** from the creator's.
- The approval is recorded in `approved_by`, audited and notified.
- A pending client expires after 7 days unless it is approved. A periodic
  sweep (hourly) removes expired pending clients as tombstones, because the
  state loader deletes expired rows only at start.
- Approval cannot be argued around: the creator has no override.
- **With a single admin, clients outside the ceiling cannot be registered.
  That is intended.** The operator either widens the ceiling in the
  configuration file or appoints a second admin.

### 6.4 Limits (DoS)

- At most 20 client mutations per admin per hour. The counter is kept in
  `state` (kind `ratelimit`), so a restart does not reset it.
- At most `max_clients` stored clients in total (500 by default), counting
  active, disabled and pending. Tombstones do not count.
- Every field has a length bound (§4.2, §5.3, §5.5).

### 6.5 Audit and notification

- **A notification sink is required.** Client registration is refused at
  load unless either `mail { }` exists or there are at least two admins.
  With mail, every other admin receives a mail per mutation. With two or
  more admins, the other admins also see, at their next step-up, "N client
  changes since your last visit", with links. One admin and no mail
  together mean the feature cannot be enabled.
- **Audit entries are stored**, not only logged. Each mutation writes a
  `client_audit` row containing:
  - the admin;
  - the action and the client ID;
  - the credential ID and AAGUID;
  - the remote address;
  - the registry generation and digest (§5.9);
  - the MAC of the previous audit row, forming a chain.

  The row itself carries a MAC under the label
  `"go-authn bridge client audit v1"`. The client page shows the client's
  history, and a break in the chain is shown as such.
- The log line keeps the existing format:

  ```text
  account: audit: client: <admin> <action> <client_id> name=<quoted> scopes=<list> with credential <credential id> aaguid <aaguid> from <remote addr> generation <n>
  ```

  The secret and its hash never appear in the line.
- A **failed notification** is not silent. The acting admin sees "the other
  admins could not be notified", a failure counter is exported, and
  `/readyz` notes it.

### 6.6 Disable, enable, rotate, delete

- **Disable**: status becomes `disabled` in the same synchronous write, and
  `secret_hash_prev` and the overlap are cleared. Then the bridge revokes,
  by client ID, every refresh family (`revokeMatching` keyed on
  `g.client.ID`, a new `revokeClient` beside `revokePerson` at
  `operate.go:111`), pending authorization codes, device grants, login
  seals, and issued access tokens that name the client (blocker 7). Each
  revocation runs after the snapshot swap, and the post-put re-check
  (§5.1) catches a request that resolved the client just before the swap.
  Access tokens already handed to resource servers stay valid until they
  expire, the same limit `operate.go:104-110` documents for
  `RevokePerson`.
- **Enable** brings a client back with no sessions. For a confidential
  client it offers "enable and rotate" first, because a secret that leaked
  and caused the disable would otherwise work again. Enabling a client
  that is now outside the ceiling makes it `pending`.
- **Rotate** generates a new secret and shows it once. The admin chooses
  an overlap of 0 (default), 1 h, 24 h or 7 days. During the overlap,
  `secret_hash_prev` still verifies. Rotation does not revoke refresh
  families, because secrets authenticate the client, not the user.
  **"Rotate and revoke"**, for a suspected leak, forces the overlap to 0.
- **Delete**: disable, then rewrite the row as a tombstone (§4.1).

### 6.7 Lifecycle

- Each stored client records `last_used`, the last successful token
  request, written at most once per hour.
- Each client has a `review_at` date: creation plus the ceiling's
  `review_after` (default one year). At that date an admin must confirm the
  client with a per-action assertion, or it is **disabled automatically**.
  A client unused for 90 days is also disabled automatically. RFC 7591 §5
  allows such expiry.
- Without this, a decommissioned host that someone else later takes over
  would remain a live client.

### 6.8 Admin API (gRPC)

`ListClients` (`admin.go:172-182`) also returns stored clients, with new
`source`, `status`, `within_ceiling` and `quarantined` fields. Create,
approve, rotate, disable and delete stay **web-only** in phase 1, because
the gRPC admin API has no per-action hardware-key assertion to bind the
audit record to. The offline command (§5.2) covers recovery.

### 6.9 Documentation

The README section "Inviting a local account from the web: `admins`"
(README.md:493-532) gains a sibling section on registering clients. It
covers the ceiling, the second admin, the interstitial, the restore
procedure (§5.9) and the salt file as root of trust (§5.4). The admin API
section (README.md:1553) documents the new fields. The docs site and
landing page are updated in the implementation pull requests.

## 7. Threat model

| Threat | Mitigation |
|---|---|
| **A malicious, compromised or deceived admin makes any host a silent relying party** (review H1) | Ceiling in the configuration file (§5.7). Per-client scopes, `openid` by default (§5.6). First-use interstitial naming the host and the registering admin (§5.8). A second admin is required outside the ceiling (§6.3). Audience fixed to the client's own ID; pairwise subjects only. |
| **Spoofed name** | NFKC-stable names only; a single-script profile; reserved names from the configuration; uniqueness including tombstones (§4.2). Residual risk: a whole-name look-alike in one script (all-Cyrillic `Мооԁӏе`) passes. It is mitigated because the name is always shown beside the host and the ID. No logo. |
| **Open redirect** (RFC 9700 §2.1, §4.11.2) | Canonical https URIs only, checked as listed in §5.5. Exact match. Hosts within the ceiling. Errors before redirect validation are not redirected. |
| **Admin session theft** | One WebAuthn assertion per action, bound to the action's digest and consumed once (§6.2). Attested AAGUID that is still trusted, min certification L2, CSRF, `sameOrigin`, `SameSite=Strict` `__Host-` cookie. A stolen session cookie alone performs nothing. |
| **Silent abuse by one admin key** | A notification sink is required. Audit entries are stored and chained. Other admins see changes at their next step-up. Failed notifications are surfaced (§6.5). |
| **Database write access or restore** (review H2) | A row MAC under its own HKDF label. Key equals `id`. The `bc-` pattern. Quarantine on failure. Generation and digest checked against a file beside the salt (§5.9). Residual risk stated: salt plus database writer forges clients. |
| **Secret leakage** | Shown once with `no-store`. Reloads are refused. HMAC with a pepper kept outside the database. Never logged. Overlap rotation; rotate-and-revoke forces overlap 0. Disable clears the previous hash. `private_key_jwt` offered first (RFC 9700 §2.5). `client_secret_jwt` refused. |
| **One bad row stops the provider** (review M4) | Quarantine instead of a fatal error; policy rules warn at load. Offline command for recovery (§5.2). |
| **Disable or delete not taking effect** (review M5) | Issued tokens name their client. Post-put re-check. A gone client never becomes the nil "account page" client. Disable clears the previous secret (§5.1, §6.6). |
| **DoS by registrations** | Per-admin rate limit persisted in `state`. `max_clients`. Field and request size bounds. |
| **DoS on the token endpoint** | Verification costs one HMAC after an exact-length check; no slow KDF (§5.4). |
| **Configuration and stored-client races** | There is no reload (`hangup.go:13-27`), so the only "race" is at restart. The `bc-` prefix and the loader's checks make ID collisions impossible. A name collision is logged and does not block start. Clients load before grants. Leaving the ceiling sends a client back to `pending` (§5.2). |
| **Two processes on one database** | A start-up lease row refuses a second live process (§5.2). Multi-instance deployments remain unsupported, as for all `state` (`state.go:34`). |
| **Grant confusion** (RFC 9700 §4.15) | Per-client grant allow-list (blocker 2); server-chosen IDs that cannot match a `sub` or a Kerberos principal. |
| **An abandoned client is taken over** (review L6) | `last_used`, review date, automatic disable (§6.7). |

Not found by the review, and kept as is: an outsider reaching the portal
(`__Host-` cookie with `SameSite=Strict`, session-bound CSRF, `sameOrigin`,
CSP `frame-ancestors 'none'` per RFC 9700 §4.16), a WebAuthn phishing path
(the assertion is origin-bound), and an ID collision between configured and
stored clients once the loader enforces the `bc-` shape.

## 8. Implementation order (each step a pull request)

1. Registry with re-resolution by ID, `errClientGone`, and the client ID in
   issued tokens. No behaviour change (blockers 3, 7, 8).
2. Per-client grant allow-list and per-client scopes (blocker 2, §5.6).
3. Admins without `mail` (blocker 1).
4. Stored-client loader: row MAC, quarantine, `never` expiry, load order,
   start-up lease, generation file, `bc-` reservation; hash verification
   (blockers 4, 5); offline command. MINOR release.
5. Ceiling block, canonical redirect validator, name profile.
6. Portal routes, per-action assertion, second-admin approval, stored audit
   chain, notifications, revocation with post-put re-check.
7. First-use interstitial.
8. Lifecycle (last used, review, auto-disable), `ListClients` fields,
   README and docs.

Every step gets tests. The loader, the redirect URI validator (seeded with
the rejected forms of §5.5), the name profile and the `jwks` form parser get
fuzz targets with a committed corpus.

## 9. Phase 2 outline: RFC 7591 / RFC 7592

Outline only; it needs its own design pass.

- **Endpoint.** `POST /register` (RFC 7591 §3), JSON, TLS (§5). The
  endpoint is **closed** unless it receives an initial access token (IAT),
  which §3 allows ("MAY be protected"), departing from §3's SHOULD on open
  registration. The review recommends closed-by-default (open question 6).
  Unknown metadata
  is ignored (§2). `client_id` is always server-chosen (§3.2.1).
- **Bounds on the unauthenticated endpoint:** a 16 KiB body limit, a budget
  of failed attempts per source address, and an IAT lookup by hash. The
  lookup takes the SHA-256 of the presented token, so no comparison runs on
  the secret itself, and the stored hash is then compared in constant time.
- **Initial access tokens.**
  - An admin mints them in the portal under the same per-action gate
    (§6.2).
  - Each is single-use, lives at most 1 hour, has 256 random bits, and is
    stored as its SHA-256, the way refresh tokens are.
  - Each carries a **policy**: allowed redirect hosts, scopes, auth methods,
    the `accounts` value, and the activation mode. The policy can never
    exceed the configuration ceiling (§5.7).
  - The IAT is consumed in the same synchronous write that creates the
    client. The policy is **kept with the client** (`iat_policy`).
    `created_by` names the admin who minted the IAT.
- **Activation.**
  - *Trusted host*: the client is `active` at once only if every redirect
    URI host **exactly equals** a host in the IAT policy.
  - *Pending*: everything else, including any host matched only through a
    `.suffix` entry, is stored as `pending`. A suffix covers user-content
    and dangling hosts. Suffixes match on a label boundary, and public
    suffixes are refused. A pending client needs an admin's approval, and
    the second-admin rule of §6.3 applies outside the ceiling. It counts
    towards `max_clients` and expires after 7 days through the periodic
    sweep.
  - Every phase 2 client goes through the first-use interstitial (§5.8).
- **Registration access tokens** (RFC 7592 §1.3, §2).
  - 256 bits, issued once, stored as HMAC under a separate HKDF label, and
    sent as Bearer.
  - Following RFC 7592 §5 they do not expire, rotate on each successful
    update, and are invalidated on delete. After delete the endpoint
    answers 401 (§2.1).
  - In an update request, a `client_secret` the client sends must match the
    current one, which works against the hash (§2.2). The client can never
    set its own secret.
- **Updates stay inside the admitted policy.** Every update (RFC 7592 §2.2)
  is validated against the client's stored `iat_policy` and the ceiling.
  An update that changes redirect URIs, auth method, keys or scopes to
  anything outside the original policy moves the client back to `pending`
  and revokes its grants. Its first-use consent records are cleared. RAT
  updates are audited and notified like portal mutations (§6.5). A leaked
  RAT therefore cannot silently move a live client to a new redirect host.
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
3. Native apps (loopback and private-use schemes) are configuration-only in
   phase 1, as the review recommends. Should a later phase open them to
   stored `none` clients?
4. Should the gRPC admin API gain create, approve and rotate once it has a
   per-action assertion of its own?
5. Defaults: `max_clients` 500, 20 mutations per admin per hour, review
   after one year, auto-disable after 90 days unused, pending expiry
   7 days, tombstone retention 2 years?

6. Phase 2: confirm a closed-by-default endpoint (IAT mandatory), as the
   review recommends.

Settled on 2026-12-01: the maintainer adopted all four mitigations of H1.
With them, as the review proposed, `subject` is `pairwise` only and the
audience is the client's own ID only.

## 11. Security review: how each finding was resolved

| Finding | Resolution |
|---|---|
| **H1** silent relying party | Adopted in full. (a) ceiling in the configuration file, §5.7; (b) per-client `scopes`, `openid` by default, §5.6; (c) first-use interstitial, §5.8; (d) second-admin approval outside the ceiling, with a single admin such clients cannot be registered, §6.3. Audience own ID only and `pairwise` only, §5.6. |
| **H2** client rows without integrity | Row MAC over kind, key and canonical value; key equals `id`; `bc-` pattern; quarantine; generation and digest against a file beside the salt; restore procedure; residual risk stated. §4.1, §5.2, §5.9. |
| **H3** RAT rewrites an active client | Policy kept with the client and applied to every update; changes outside it go to `pending` and revoke grants; exact-host auto-activation only; suffixes on a label boundary, public suffixes refused, always `pending`; RAT updates audited and notified. §9. |
| **M1** host-less and non-canonical URIs | Canonical-only validator with the reproduced forms in the fuzz corpus. §5.5. |
| **M2** step-up is a window | One assertion per mutation, `purposeClientAction`, challenge bound to the action digest, consumed once. §6.2. |
| **M3** silent audit trail | Notification sink required (mail or a second admin); stored, chained audit rows; "changes since your last visit"; failed notifications surfaced; rate counter persisted. §6.4, §6.5. |
| **M4** one row stops the provider | Quarantine for integrity failures; policy rules warn at load (except the ceiling, which sends the client back to `pending`); offline command. §5.2. |
| **M5** disable and delete weaker than stated | Client ID in issued tokens (blocker 7); post-put re-check; `errClientGone` (blocker 8); disable clears the previous hash; enable offers rotation. §5.1, §6.6. |
| **M6** `math.MaxInt64` expiry | Use the existing `never`; periodic sweep for pending expiry. §5.2, §6.3. |
| **L1** HMAC corrections | Choice kept. Pepper rationale corrected; exact-length check before hashing; `secret_alg` stored; the salt as root of six things in the README; `secret_hash` for configured clients noted as an out-of-scope follow-up. §5.4. |
| **L2** rotation and the one-time page | Single-use nonce refuses reloads; rotate-and-revoke forces overlap 0; `loadClientKeys` must refuse `oct` and private JWKs, never echoing them. §5.3, §6.2, §6.6. |
| **L3** name rules | Single-script profile instead of a UTS #39 table; reserved names from the configuration; tombstoned names stay reserved. §4.2. |
| **L4** loopback and private-use schemes | Configuration-only in phase 1; the shared-node port risk is stated. §5.5. |
| **L5** state assumptions | Feature refused without `state`; start-up lease row. §1, §5.2. |
| **L6** lifecycle | Tombstones reframed as audit records with retention; `last_used`, review date, auto-disable. §4.1, §6.7. |
| **L7** phase 2 bounds | Body limit, failure budget per address, IAT lookup by hash. §9. |

RFC 7592's security considerations are its §5 (§6 is privacy); every
reference here to them cites §5.
