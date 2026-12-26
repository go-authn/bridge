# Changelog

Versions follow [semantic versioning](https://semver.org). Releases before
v0.23.6 are described in their [GitHub releases](https://github.com/go-authn/bridge/releases).

## Unreleased

- What is left out of the federation's metadata is now reported (go-authn/saml's
  `Metadata.Skipped`: an identity provider described twice or with no usable
  signing certificate, a certificate that does not parse, an entity ID that is
  too long). The log names each, at start and when the list changes;
  `authn-bridge check` adds a `skipped` block; `/metrics` has
  `bridge_metadata_skipped`. At most 20 lines are written out, then how many
  more. An entity's certificates that do not parse share one line, however many
  ("and N more"), so the number is not a number of certificates.

- go-authn/saml v0.9.0 to v0.10.3. An encrypted assertion whose content cipher
  is AES-CBC is now refused, even when it is signed (saml v0.10.0); AES-GCM is
  unchanged, and so are signed assertions that are not encrypted. An IdP whose
  entity ID exceeds the schema's 1024 characters is left out of the federation
  (saml v0.10.2).
  **Upgrade:** an IdP that still encrypts with AES-CBC can no longer sign its
  users in. Ask its operator to move to
  AES-128-GCM or AES-256-GCM (XML Encryption 1.1).
- Tests pin that refusal at the bridge's ACS: a signed response encrypted with
  AES-128-CBC is refused, the same one with AES-128-GCM is accepted, and the
  SP is built without the CBC opt-in. No change in behaviour.
- Administrators sign in only with a proven hardware key. At sign-in (local
  login, step-up, client gate) an administrator's key is refused when it has no
  proven model (stored before attestation was required), its model left
  `admin_aaguids`, the metadata now reports its model compromised, or it is
  backup eligible (BE=1) or backed up (BS=1): a synced passkey leaves the
  hardware (WebAuthn L3 §4, "Backup Eligible"). Enrolment refuses BE=1 for an
  administrator too. The person sees one fixed message (403); the log has a
  `local: audit: admin sign-in REFUSED` line with the reason and
  `bridge_logins_total{...="local_admin_refused"}` counts it. Without current
  metadata the answer is 503 "try again later", not counted as a failed
  attempt; non-administrators are not affected.
  **Upgrade:** an administrator whose only key is unproven or synced is locked
  out. Recovery: `authn-bridge local-account invite --config /etc/authn-bridge
  <login>` (a new key, proved, BE=0), then `local-account remove-passkey` for the
  old one (`local-account passkeys` shows which keys are backup eligible).
- The rule also holds for what an administrator already bought: a refresh
  token, a Kerberos ticket or an SSH certificate is refused (and a refresh
  token spent) once the key it came from is unproven, synced, removed from
  `admin_aaguids` or reported compromised; the administrator signs in again.
  With no current metadata the grant is refused as an outage (503 at `/token`,
  the refresh token is kept). There is no break-glass: if the metadata or CRL
  egress is blocked past `nextUpdate`, administrators are refused until it
  returns.
- `local { admins_only = true }`: every local account is an administrator.
  Configuration load and `authn-bridge check` refuse an `accounts_file` login
  that is not in `admins` (naming it); `local-account invite` and the web
  invitation refuse a login that is not in `admins`. It is enforced at every
  use too: a login outside `admins` is not served, including one added to the
  accounts file while running (a log line names it).
- `authn-bridge mds-aaguids --fetch` stores as the invoking user and now
  refuses unless that user owns `mds_dir`: run it as the service user, never as
  root (`sudo -u <user> authn-bridge mds-aaguids --fetch ...`). `--hcl` prints
  a description on one line.
- New read-only command `authn-bridge mds-aaguids --match "YubiKey Bio"` lists
  the models of the FIDO metadata (cache; `--fetch` downloads) with description,
  certification and status; `--hcl` prints a ready-to-paste `admin_aaguids`
  block, a compromised model as a comment. `authn-bridge check` warns of an
  `admin_aaguids` entry that is absent from the metadata, compromised, or below
  `admin_min_certification`.
- Client registration: the page of a pending client offers approve and reject
  only to an administrator the approval accepts, so no longer to the creator of
  a client nobody else ever approved. A pending request ends at the next sweep
  when no administrator allowed to approve it is left, the creator being
  counted out as the approval does (before, it waited the seven days).
- An administrator's new passkey is refused at enrolment (invitation or "add a
  key") unless its model is proved, allowed by `admin_aaguids` and not below
  `admin_min_certification`, and the metadata is current. Nothing is stored,
  the invitation stays usable, the log gives the reason and the page a short
  message (403, or 503 "try again later" without metadata). Keys already
  stored and non-administrator enrolment are unchanged.
- With no `saml { idps }` listed, an IdP of the federation whose entity ID is
  another one of its entity IDs, or the local accounts', followed by `!` is no
  longer allowed to log people in, the same ambiguity the configuration check
  refuses among the IdPs it lists.
- An administrator removes another account's passkey from the web portal:
  `/account/clients/passkeys` lists every local account's passkeys (ID, created,
  last used, proved model or "model not proved", backup-eligible) with a Remove
  button, the action `remove-passkey` of the per-action WebAuthn gate. Same store
  function as `local-account remove-passkey`; immediate; logged and audited with
  the administrator, the account and the key; the holder is mailed, and the
  mail names the administrator and says such a removal cannot be undone. The page
  refuses an administrator's own last passkey that can pass the gate (409): a key
  never proved, or of a model no longer allowed, does not count. A removal
  signed with a key the administrator no longer holds (removed between the
  signature and the removal) is refused (409). The listing reads the passkey
  table once, not once per account. The webhook's `removal.done` event of such
  a removal carries `by`, the administrator's login; the confirm dialog names
  the key and the account. The command has no such guard.
- The `branding` block takes a background photo (`background_file`, JPEG, PNG
  or WebP, 2 MiB and 4096 px at most, header decoded at load, with a required
  `background_credit` shown in the footer) and up to 8 `link` blocks shown in
  the footer of every page. The photo is a same-origin hashed asset, not drawn
  on the auto-submit page; no inline style is added.
- Applications and institutions listings and revocations now see a refresh being
  served, as a revocation by person or by institution already did: the
  disable and delete of a stored client end a family whose token is being
  rotated (before, the rotation went on and returned a new token), the portal
  lists such a family (and ends it, where it answered "no such session"), and
  the people an institution vouched for include the holder of such a grant.
  The portal no longer lists a grant whose family has ended.
- Reading the identity record back from the store groups the rows that share
  an identifier in one linear pass and writes each merged row once, however
  the rows chain together.
- The alert logged when a login cannot be recorded names the institution whose
  share of the record is full, which is not always the one that logged in (a
  login can join rows that another institution is charged for).
- Configuration: two entity IDs where one is the other followed by `!` (the way
  a subject is written, entity ID then `!` then identifier) are refused at load,
  among the `saml { idps }` and the local entity ID.
- Client registration, step 6c review fixes: disable refuses a pending client
  (it could be made active again with no approval by disable then enable);
  rotating a disabled client forces overlap 0 and enable clears any previous
  secret, so the secret of before the disable never answers again; a token or
  refresh exchange that authenticated with a secret replaced before it finished
  (rotate with revoke) is refused and its family revoked. Tests: the refusal
  table now asserts each expected status.
- Client registration, step 6e: a `client_registration` ceiling block is
  refused unless it names at least two administrators (`admins`) and a
  `notify_to` recipient. Every stored-client create waits for a second
  administrator, inside the ceiling as well as outside it; there is no
  single-administrator opt-out (`single_admin_within_ceiling` is refused as an
  unknown attribute). Enable restores an approval and never stands in for one:
  a disabled client no second administrator approved (a pending row disabled
  from the command line, a rejected or expired request) becomes pending again
  instead of active.
- Client registration, step 6d, review fixes (four-eyes, OWASP ASVS V4). The
  requester is recorded once, on the transition into pending, and a later write
  to a pending row cannot hand the request back to its author; approval checks
  the request age itself (7 days) and that the requester is not the approver,
  and re-checks the approver is still an administrator; a create is refused
  with 403 unless another current administrator exists; a request nobody can
  approve any more is ended by the sweep (audit row attributed to `(sweep)`);
  expiry revokes what the client holds; the sweep runs once at start and its
  loop is joined before the lease is released. Loader exception, unchanged: a
  client approved outside the ceiling stays active when the ceiling is
  tightened later.
- Client registration, step 6d: second-administrator approval of stored
  clients. A create or enable outside the ceiling becomes pending (403 when the
  bridge has a single administrator); another administrator approves or rejects
  it through the per-action WebAuthn gate; self-approval is refused; a request
  left 7 days is ended by a sweep; a pending client is never served. Audit rows
  for request, approve, reject and expire; pages in seven languages. Where the
  design is silent the stricter option was taken: reject also needs a different
  administrator; an expired request that once served is disabled, not deleted;
  a pending client cannot be rotated and an enable into pending skips rotation;
  expiry counts from the request, which a later write does not restart;
  "different credential" is checked against the credential the request was
  made with (and, for a request that is not a revival, or a revival of a
  client no second administrator ever approved, the creation credential); a
  different account from the requester is always required, and from the
  creator too for those two cases. Putting such a client back to pending from
  the command line keeps the creator out as well; another administrator's
  enable of a client nobody else approved is refused when no third
  administrator exists (the creator may enable it, and then another approves).
- Client registration, step 6c: the portal can create, rotate, disable, enable
  and delete a stored client (`/account/clients/new`, and forms on
  `/account/clients/<id>`), each through the per-action WebAuthn gate, the audit,
  the notice, the hourly limit, the conditional write and the ceiling. Pages in
  seven languages, one same-origin script, the same CSP plus `connect-src
  'self'`. The secret of a creation or a rotation is shown once and is in no log,
  audit row, notice or URL. Where design #142 is open the stricter choice was
  taken: a creation outside the ceiling is refused (403) instead of made
  pending; an enable of a client now outside the ceiling is refused; a rotation
  of a `private_key_jwt` or `none` client is refused; `auth` and `accounts` have
  no default; a rotation with revoke has no overlap. Deferred: the second
  administrator's approval and the 7-day pending sweep (design step 6 bundles
  them with the pending state) and editing a client (design 6.1 has no edit
  route). The client list page no longer says "read only".
- `SetGuard` to `strict` now says how many live grants the switch cuts, in
  the answer (`SetGuardResponse.cut`, plus a warning) and in the log; to
  `linked-only` it warns what the entry refuses; to the mode an entry already
  holds it answers that nothing changed, and cuts nothing again. An entry from
  before the field holds no mode, so setting it `linked-only` is a change that
  records the mode. The help of `bridge_guard_refusals_total` names the
  refresh-token requests it counts. The
  refusal line of a kept refresh token is throttled like the login and account
  ones, and a refresh from the wrong client is answered as any other wrong
  client before the guard mode is looked at, so the answer no longer tells a
  strict entry from a plain one. A merge of rows of one institution is held to
  what it adds, with a test.
- Disabling a person now carries a guard mode, chosen at disable time
  (`DisablePerson.guard`, default `strict` for a NEW entry, the constant
  `defaultGuardMode`) and changeable with the new `SetGuard` RPC, which is
  attributed in the log. UPGRADE: an entry written before the field loads as
  `linked-only`, never `strict`, so an upgrade with an empty identifier record
  locks nobody out; start-up logs an ALERT naming each such entry and how to
  switch it with `SetGuard` once the record is populated. Disabling a person
  again keeps the mode in force. `strict` also reaches grants already issued
  (userinfo, refresh, Kerberos, SSH, account) to a row the record does not name,
  after a restart too. `strict` also refuses a login the identifier record cannot tie to a username
  its own institution released (new, forgotten and opaque-id-only users too);
  `linked-only` refuses only what the record links to the person. A refusal by
  the guard has its own log line (`guard: refused ...`, throttled to one per
  minute per institution and reason) and metric
  `bridge_guard_refusals_total{reason}`; `bridge_logins_total` has a
  `guard_refused` label apart from `disabled`. A disable that links nothing returns a
  warning (`DisablePersonResponse.warnings`) and is logged, and start-up logs
  strict entries that list no identifier. One institution may hold at most a
  quarter of the identifier rows and a quarter of their bytes, so that neither
  many small rows nor a few large ones fill the record for the others. A strict
  entry refuses the live grants of people the record does not name, so
  `DisablePerson` warns of how many it cuts; a refresh token so refused is not
  spent and works again once the entry is linked-only or ends; disabling again
  an entry written before the mode field keeps its start-up ALERT. Known limits: linked-only cannot refuse a row
  nothing links; a merge past 64 identifiers leaves two rows; the admin socket
  and local accounts are not guarded; identifiers are kept for 100 years
  (`identityForever`), with no expiry for a person who has no entry in force.
- Client registration, step 6 part (b2): every client change by an
  administrator is now audited, notified and rate-limited. A hash-chained,
  HMAC-signed audit record is stored per change (admin, action, client, name,
  scopes, credential, AAGUID, address, generation, digest) and shown on the
  client's page, which says so when the chain is broken (a deleted or changed
  row). The chain is anchored: a MAC'd head record (first and last sequence
  number, MAC of the newest row) is written in the same transaction as each
  row, so a row deleted at the start or the end, or the whole chain, is seen.
  A chain with anything wrong is never written over: the next change is
  refused (503, before the action runs) until an operator repairs it; a row
  whose MAC fails keeps the place its key gives, not the one its text claims
  (and its claimed sequence number never moves the "seen" mark). A replayed
  earlier head with the newest rows deleted is reported through two checks:
  the registry generation the newest rows recorded (also after a restart) and
  the newest head this process has seen; the offline commands disable, delete,
  requarantine and accept-rollback now write a record (`cli:<user>`); the
  clients list shows the broken-chain alert; a limit of one row no longer
  panics. Residuals are in the README.
  If the audit record of a change that already ran cannot be stored, the
  administrator gets a 500 that says the change was made, not a 200 with a
  warning. A stored change count that does not decode refuses with its own
  503 ("the change limit could not be checked"), not "too many changes"; the
  clients list says when the changes of others could not be checked; a row
  records the client as it was before the action, with its scopes quoted in
  the log. Each other administrator is mailed one notice (no secret, no link
  to follow); a notice that cannot be sent is reported
  to the acting administrator and counted in
  `bridge_client_notify_failures_total` / `bridge_client_audit_failures_total`
  (and `bridge_client_notify_last_failure_timestamp_seconds`); `/readyz` is
  unchanged, since its endpoint can only fail readiness. With two or more
  administrators the list shows a banner of the changes since the last visit.
  An administrator makes at most 20 changes an hour, checked at begin and
  again at finish. `setStatusIf` and `removeIf`, the conditional forms of
  disable and remove, exist and are tested, but nothing calls them yet: the
  command line still uses the unconditional `setStatus` and `remove`, and the
  portal actions that will use them come in a later step. `max_clients` counts active, disabled and pending clients,
  not tombstones.

- Hardening of `mail-test` and the mail sender (findings of the review of
  `mail-test`): a delivery reads at most 1 MiB from the server in all (the
  greeting, every reply, the TLS handshake; `net/textproto` has no line limit),
  and a server that sends more is refused with a named error; a reply is
  scrubbed of the hex forms of the password too (and of the `AUTH PLAIN` blob),
  as it already was of the base64 forms (the blob forms are matched before the
  password's own, so the user name part of a blob is hidden too; spaced or
  re-encoded variants are not recognised; the escaped form `net/textproto`
  prints for a password with a quote or a backslash is); every send error is scrubbed and
  bounded at its source, so the invitation and notice log lines no longer carry
  an echoed password or an unbounded reply; a final reply cut at the limit is a
  refusal, not a success; `FuzzScrubReply` has a committed corpus.

- Tests only (#168, #170, #169): the xmlsec1 judge skips only when xmlsec1
  says "key is not found", fails on any other error with its stderr, on empty
  output, and on a service provider key that is not RSA; the screenshot test
  waits for `ui.js` to hide the language button.

- Client registration, step 6 part (b1): the findings deferred from the 6a
  review. A stale WebAuthn assertion no longer LOWERS a passkey's stored
  signature counter: the gate refuses when the row's counter is not the one the
  assertion was verified against (it was 1048576 -> 2 with the action run). A
  begin that is refused leaves the administrator's earlier prompt in place,
  and one that replaces it on a full table is accepted. A configured client ID
  `.`, `..` or longer than 256 bytes is refused at load (the listing could not
  link to it). Conditional writes of the state table compare bytes on MySQL
  (`v = CAST(? AS BINARY)`; the `BINARY` operator is deprecated since MySQL
  8.0.27). The two login paths (the OIDC login and the account step-up) now
  store the counter the same way: a counter that moved while the assertion was
  being verified refuses the login, and a key removed meanwhile does too.

## v0.53.0 — 2026-12-08

- Administrators send the same test mail from the web, at `/account/mail-test`
  (linked from the account page): same code and output as the CLI, same
  authorization as the invitation page, POST with CSRF. No free recipient: only
  `test_to` or the administrator's own address. One per minute and ten per hour
  per administrator, ten per hour in all; each send is audited. The page never
  shows the password or the user name.

- `authn-bridge mail-test` is run as root: a `systemd-creds:` password is read
  from `/etc/credstore.encrypted`, so it no longer refuses outside a unit nor
  prints the `systemd-run` recipe (README, docs/install.md).

## v0.52.1 — 2026-12-07

- Documentation and tests use generic example names (#165); text only, no
  behaviour change.

- Tests only (#164): the xmlsec1 judge skips (fails under `BRIDGE_REQUIRE_JUDGE`)
  when xmlsec1 cannot wrap a session key: xmlsec1 1.3.13 built on OpenSSL 4.1.1
  reports "key is not found" for the RSA key it was given, which turned
  `go test ./...` red on such machines. A client assertion whose `aud` is an
  empty string is logged quoted, as `aud [""]`.

## After v0.36.0, up to v0.52.0

These releases were not itemised per version; the entries below were written
under "Unreleased" and cover them together.

- `authn-bridge mail-test --config DIR [address]` checks a production SMTP
  setup: it sends one fixed plain-text mail ("authn-bridge: SMTP test") through
  the sender the notices and invitations use, prints the server's final reply,
  and on failure exits non-zero naming the stage (dial, TLS, AUTH, MAIL/RCPT,
  DATA). The password is never printed, and a server reply that echoes it is
  scrubbed. The address is one bare address (RFC 5321 4.5.3.1: at most 254 octets,
  local-part at most 64, now enforced for every address the bridge sends to or
  from); a new optional `mail { test_to }` is used when none is given, is
  validated at load by the same function (a bad value fails `check`), and `check`
  shows it as `test mail → ADDR`. With a `systemd-creds:` password outside a unit
  it refuses and prints the `systemd-run` recipe (README, docs/install.md).

- `/device_authorization` refuses a parameter sent more than once
  (`invalid_request`, RFC 6749 3.2), before it looks at the client, as `/token`
  does. A `private_key_jwt` assertion whose `aud` is missing or empty is now
  logged as such, not as `aud []`, and a null `aud` as claims that do not
  decode. The citation for the sole-audience rule
  is RFC 10070, the published form of the draft.

- Security (breaking, MINOR): a `private_key_jwt` client assertion is accepted
  only when `aud` is the issuer identifier as its sole value (a string, or an
  array of one). It was accepted when `aud` merely CONTAINED the token endpoint
  or the issuer, so a client that also used a hostile authorization server could
  sign `aud = [hostile AS, bridge]` and the hostile server could replay the
  assertion to `/token` within its lifetime. RFC 10070 4: the
  server MUST reject a JWT that does not hold its issuer as its sole audience,
  and the token endpoint URL MUST NOT be an audience (the class of
  CVE-2025-27370 and CVE-2025-27371). Migration: a client that sent
  `aud = <issuer>/token` must send `aud = <issuer>` (the `issuer` of
  `/.well-known/openid-configuration`, compared as written); a client that sent a
  list must send one value.

- Security (breaking, MINOR): four gaps left by the redirect-scheme rule below.
  (1) The configuration file refuses an `https` or `http` redirect URI with an
  empty host (`https:///cb`) and any redirect URI with user information
  (`https://app.example.org@evil.example/cb`, RFC 3986 3.2.1). (2) A private-use
  scheme must be a reverse domain name: two or more labels, each of letters,
  digits and hyphens, none empty, none starting or ending with a hyphen. `a.:x`,
  `a..b:x`, `.a:x` and a scheme with a `+` were accepted (RFC 8252 7.1, 8.4).
  (3) The client fingerprint that asks a person for consent again now holds the
  scheme of each private-use redirect URI, which has no host: changing
  `com.example.app:` to another scheme asks again. The fingerprint of a client
  with web redirects only is unchanged, so an upgrade asks nobody again. (4)
  `/authorize` no longer matches `HTTP://127.0.0.1:port/cb` against a registered
  `http://127.0.0.1/cb`: the scheme is compared as sent, like the rest of the
  URI (RFC 8252 8.4). A file that held one of (1) or (2) now fails to load, with
  the client and the URI named.

- Security: the configuration file refuses a `redirect_uris` entry whose scheme
  is not `https`, `http` on a loopback host (RFC 8252 7.3) or a lower-case
  reverse-domain private-use scheme (`com.example.app:/cb`, RFC 8252 7.1).
  `javascript:`, `data:`, `vbscript:`, a dotless custom scheme and a
  non-canonical spelling such as `HTTPS://` were accepted at load (RFC 6749
  3.1.2, RFC 9700 4.1). A file that held one now fails to load, with the client
  and the URI named. Not covered here (pre-existing, found by review): an empty
  host or userinfo still loads.

- Client registration, step 6 part (a): a read-only administrators' portal,
  `GET /account/clients` and `/account/clients/{id}` (configured and stored
  clients, quarantined rows, bounded and escaped), and the per-action WebAuthn
  gate every later change will go through: `POST /account/clients/action/begin`
  and `/finish`. The challenge is bound to the administrator, action, client and
  parameters; user verification is required; the finish request carries no
  parameter; the key must be the administrator's own, attested and of an allowed
  model still trusted. No action is registered yet, so nothing can be changed.
  Seven languages; fuzz target `FuzzClientActionRequest` with its corpus.
  Reviewed: the client is judged again at finish (deleted or written since
  begin is refused), a key removed mid-verification is not written back,
  pending actions have their own table (8 per administrator), the audit
  records the outcome after the action, and the listing shows the load
  warnings.
- RP-Initiated Logout 1.0: `end_session_endpoint` (`/logout`, GET and POST) in
  discovery, and the per-client `post_logout_redirect_uris` (up to 10, exact
  match). ID tokens carry a `sid` claim naming the application session the
  login began; logout with a valid `id_token_hint` (an expired one is accepted
  while its session is held) ends that session, its refresh and access tokens
  and the person's `/account` page, then redirects to a registered URI with the
  `state`, when the client registered one (otherwise a page). The person is
  asked first (CSRF-protected, never an open redirect) without a valid hint,
  with a hint for a session that is not held, or for a client that registered no
  URI; "yes" revokes the hint's session even when its record was evicted. A
  logout wins against a token request in flight. New in `state`: the `session`
  registry. README: logout and
  an Open OnDemand (`mod_auth_openidc`) section.
- **MINOR break:** a configured `client` whose ID starts with `bc-` (any case)
  is refused: the prefix is reserved for the clients the provider will generate
  (design go-authn/bridge#142). Rename such a client.
- `client_registration { redirect_hosts, scopes, accounts, reserved_names,
  max_clients, review_after }`: the ceiling of the clients that will be
  registered from the web portal. Absent, off. This release holds the
  configuration, the canonical redirect URI rules and the stored-row format
  (per-row HMAC, quarantine, rollback detection); nothing registers a client
  yet. A registered redirect URI is https only; loopback stays
  configuration-only. The docs-site page waits for the last slice.
- Stored clients (client registration, slice 2): the registry is wired into
  the server. A stored client authenticates with a secret kept as a keyed hash
  (HMAC-SHA-256, `secret_alg = hmac-sha256-v1`), only by its registered
  method, and only for `authorization_code` and `refresh_token`. The client is
  looked up again by ID at every use (login, code, token, refresh, userinfo);
  one disabled, deleted or sent back to pending stops at once, and a token
  carries its client ID. The provider holds a start-up lease on the registry
  (45 s, renewed every 10 s); a second provider refuses to start the registry.
  New offline command `authn-bridge clients list|disable|delete|requarantine|
  accept-rollback`, which records the operating-system user. Four findings of
  the slice 1 re-review are fixed: non-ASCII member names, a missing registry
  file at any generation, keyless rows counted toward the bound, and a
  non-regular registry file. Stored clients cannot use the service endpoints
  (`ssh`, `x509`, `kerberos`, `wireguard`, `ssf`).
- A refresh token is now clipped to the client's current `scopes` list
  (never widened), `client_credentials` honours it, and a loopback redirect
  is compared as sent (escaped path, no fragment, a real port).
- First-use interstitial for portal-registered clients (IDs `bc-...`): after
  sign-in and before the code is issued, the person is shown the client's name,
  the host the code goes to and the scopes, and answers with a CSRF-protected
  `POST /consent`. The approval is stored (kind `client_seen`, keyed by an HMAC of
  person and client) until the client's review date, and is void when the
  client's scopes or redirect hosts change. `prompt=none` shows nothing and
  answers `consent_required`; `prompt=consent` asks again. Configured clients
  are unchanged. Stored clients are not wired to `/authorize` yet, so nothing
  reaches this in production until the registry slice.
- `client { scopes = [...] }`: when set, `/authorize` and the device grant
  refuse any other scope with `invalid_scope`. Unset: unchanged.
- `local { admins }` no longer needs a `mail` block; only the invitation page
  (`/account/invite`) does, and it is a 404 without one.
- `POST /kerberos/tgt` now sends `method` to the KDC (`passkey` for a local
  account, `federated` for a person through their institution, `machine` for
  a machine identity). go-authn/kdc v0.13.0 refuses a mint request without it
  when its `PAC` is on, and records it in the ticket's PAC (S-1-18-1, a CAMMAC
  with the authentication indicator). **Needed before upgrading the KDC to
  v0.13.0 with a PAC configured**; an older KDC ignores the field.
- `local { admin_min_certification = "L2" }` (optional; L1, L1plus, L2,
  L2plus, L3, L3plus): an administrator's passkey must be of a model whose
  CURRENT FIDO certification level in the MDS3 blob is at least that
  (go-authn/fido `mds.Entry.CertificationLevel`, MDS 3.1 §3.1.3 and §3.1.4.1).
  Checked at registration and at each use, like the compromise statuses: a
  model downgraded or revoked later keeps sign-in but loses the administrator
  page. Unset: unchanged. An unknown value is a configuration error.
- go-authn/webauthn v0.3.0 to v0.5.0. To PROVE an administrator's model, the
  attestation certificate must now carry the `id-fido-gen-ce-aaguid` extension
  (`Policy.RequireAAGUIDExtension`), equal to the authenticator data's AAGUID.
  A key without it is stored and signs in, but is not proved (`"attested":
  false`, the log names the extension), like any other unproved key. Other
  registrations are unchanged.

- `local { admins = [...], admin_aaguids = [...] }`: an administrator invites a
  local account at `/account/invite` (login, e-mail, optional name). Same
  invitation as the CLI; the link goes only by e-mail; one notice per
  administrator with an address, without the link. Needs a `mail` block, a
  user-verifying assertion at most 3 minutes old, CSRF, and 10 invitations an
  hour per administrator. The authenticator-model allowlist reads only an
  AAGUID proved by verified attestation (below), and fails closed.
- An administrator's passkey model is now PROVED: registration asks for
  `attestation: "direct"` (everybody else still `"none"`); go-authn/webauthn
  v0.3.0 verifies the `packed` x5c statement; the model must be in the FIDO
  MDS3 metadata (go-authn/fido v0.16.0 `mds`, no compromise status), and the
  chain must lead to a root the metadata lists for it. Only then is
  `attested_aaguid` written. The metadata is kept in `local { mds_dir }`
  (default `/var/lib/authn-bridge/mds`, absolute, refused without `admins`) by
  a background goroutine, never on a request; the host needs outbound HTTPS to
  `mds3.fidoalliance.org` and HTTP to the CRL distribution points. A model
  reported revoked or compromised later stops opening the page. Existing
  administrators' keys are not attested: add a key again (see the README).
- `authn-bridge check` reports a `systemd-creds:` password it cannot read
  outside the unit as `resolved only inside the service`; the service refuses
  to start without it.

## v0.36.0

- A `contact` block with `security = true` now requires `given_name`: the
  REFEDS Security Contact Metadata Extension makes GivenName and EmailAddress
  mandatory, and go-authn/saml v0.9.0 refuses the metadata without it. A
  configuration written from the v0.35.0 README example (no `given_name`)
  refuses to start until one is added.

## v0.35.0

- The SP metadata (`/saml/metadata`) takes three optional blocks inside
  `saml { }`: `organization` (md:Organization), repeated `contact` blocks
  (md:ContactPerson, `security = true` for the REFEDS security contact) and
  `ui` (mdui:Logo, and `information_urls` / `privacy_statement_urls` by
  language). They are validated at start; an invalid value (a non-https URL, a
  logo without a size, an unknown contact type, an e-mail that is not a bare
  address, a language given twice) refuses to start. With none configured the
  metadata is byte-identical to v0.34.0 (tested against the v0.34.0 mapping and
  a golden file). Needs go-authn/saml v0.8.0.

## v0.34.0

- `authn-bridge check` prints the kerberos block as the issue (#117) asked:
  `kerberos      <kdc_url>, client certificate <name> until <date>, validity <d>`
  (supersedes the v0.33.1 line).
- The `kerberos` block now refuses at load, naming the field: an expired or
  not-yet-valid client certificate (the one thing with a lifetime; kdcd's
  `check` refuses its mint certificate the same way), and errors for a
  `ca_file` that is missing or not a certificate and for a key that does not
  belong to the certificate. A deployment whose client certificate already
  expired no longer starts: renew it.

## v0.33.1

- `authn-bridge check` now reports the `kerberos` block (#117): the KDC URL,
  the TGT validity and how many clients have `kerberos_tickets`, on a line of
  its own like the `local` and federation blocks.

## v0.33.0

- The `mail` block's SMTP password is now a secretsource reference:
  `password_from = "systemd-creds:smtp"` (or `file:PATH`, `keychain:...`, any
  scheme of go-authn/secretsource v0.9.0 (`file:` refuses symlinks and files owned by another uid); at most 4096 bytes). `password_file`
  stays as a **deprecated** alias of `password_from = "file:PATH"`; setting
  both is a configuration error. The file rules of `password_file` (owner,
  `0600`) are now secretsource's `file:` rules. AUTH is still sent only after
  TLS. Docs show `LoadCredentialEncrypted=` with `--with-key=host+tpm2` and the
  re-seal recovery path.

## v0.32.0

- New `mail` block (#122): an out-of-band plain-text e-mail to the account's
  own address (from the local accounts file, never from the request) when a
  passkey removal is requested or cancelled, so a thief holding one key cannot
  silently cancel the owner's removal with it. TLS only (implicit, or required
  STARTTLS), certificate verified; username and `password_file` are mandatory
  (a file owned by the service user, no group/other bits, one open); AUTH
  (PLAIN, else LOGIN) only after TLS, never in clear, not even to 127.0.0.1.
  No link in the text; CR/LF in headers refused (fuzzed). One mail per account
  per `window` (default 10m), events collapsed into a digest.
- Failure rules: a removal request whose notice cannot be sent **stays
  pending** (5 tries, then a loud `GAVE UP` log; a restart resumes it); a
  cancellation **applies even if its mail fails**, and the failure is logged
  and shown on the account page. An account with no address still gets its
  removal; the log and the page say nobody was told. Without a `mail` block,
  nothing changes. New record field `notice_pending`.

## v0.31.3

Dependencies (security fixes the 2026-11-21 audit led to):

- go-authn/directory v0.26.0 (Set names now compare by their LDAP equality
  key, case-insensitively, across sources; ldap v0.15.0 arrives as an indirect
  requirement), oidc v0.8.0, webauthn v0.2.0, saml v0.7.2,
  revocation v0.7.1, servercert v0.7.1 and wireguard v0.2.0: the audit's
  second round. oidc now honours a JWK's `alg` and binds ES256/384/512 to
  their curves; bridge's own uses (the verifier only) and the full suite are
  unchanged and pass. ldap, rp, scim, fido, krb5, kdc, cms and awscred are not
  required by bridge's go.mod, so none is bumped.
- go-authn/directory v0.17.0 to v0.24.0, go-authn/saml v0.7.0 to v0.7.1 and
  go-authn/webauthn v0.1.0 to v0.1.1: the audit's fixes in those modules.
  No change to bridge's configuration or behaviour is needed; the full suite
  passes unchanged.
- The other modules of the release train (ldap, krb5, cms, rp, totp,
  secretsource, scim, awscred, authnd) are not required by bridge's go.mod,
  so none is bumped. Bridge does not read secrets through secretsource, so
  its v0.6.0 refusal of an empty `file:` secret does not apply here.

Security (audit follow-up, [#125](https://github.com/go-authn/bridge/issues/125)):

- **MEDIUM: a token of a removed passkey still bought a Kerberos ticket (and
  kept an SSH certificate's person live).** The recheck built the person
  without the credential, so it only asked that the account kept some
  passkey. An access token now records the passkey it was bought with (state
  field `credential`, optional: a token stored before holds to the account
  only) and is held to it, before the KDC is asked, after it, and when an SSH
  certificate is withdrawn, as a refresh grant already was.
- **LOW: the Kerberos ticket lifetime used the host clock** instead of the
  provider's (`s.now`); a provider clock behind refused a valid login.
- **LOW: a display name could hold direction controls and invisible
  characters** (U+202E, U+2066, U+200E, U+200B, U+FEFF, U+2028, U+00AD...).
  They are refused; ZWJ and ZWNJ stay.
- **LOW: finishing an enrolment could exceed ten passkeys** when a key was
  added between its begin and its finish. The finish takes the account lock
  and rechecks the cap (409) before the invitation is burnt.
- Documentation: the Kerberos comment no longer reads as if the endpoint
  bounded refresh families.
- Examined and not defects: refresh lifetime (#2), certificate rows without
  an IdP (#5), the anonymous step-up begin (#7), HTML escaping of the
  authorize page (#8).

Security (found by the 2026-11-21 audit):

- **MEDIUM: a federated person and a local account could be one principal.**
  With a `local { scope }` equal to a federated IdP's scope (shibmd:Scope in
  the metadata), local `alice` and federated `alice@<scope>` were the same
  Kerberos principal, the same `eduperson_principal_name` and so the same SSH
  principal. A federated login whose username or eppn is in the local scope is
  now refused (`access_denied`) when it is minted, because metadata scopes
  change at every refresh; a federated token that exists anyway gets no
  Kerberos ticket; and `authn-bridge check` fails when a usable IdP's scope is
  the local scope. **Upgrade:** if `check` now reports the clash, give the
  `local` block another scope (local accounts' principals and eppn change
  with it).
Tests (no change to the program):

- The SAML side of the test suite is go-authn/saml/samltest by default
  (#81), so the suite runs where xmlsec1 is not installed: on a machine
  without it, 297 tests pass and 17 skip, where 88 passed and 226 skipped.
  xmlsec1 stays the independent judge for the attack documents and for a
  second run of the whole login (`TestLoginEndToEnd/xmlsec1`).
- With go-authn/saml v0.7.0, samltest also writes a non-Success status, a
  NameID subject, an ePTID given as a NameID and an AuthnInstant of its own
  (go-authn/saml#28), so those tests no longer fall back to xmlsec1: 301 pass
  and 13 skip without it. `TestASubjectKeepsItsShape` now runs each shape
  under both producers. The declined-authentication case of the account page
  sent `AuthnFailed` as bare text inside `samlp:Status`, with no StatusCode
  element; it now sends `Responder` / `AuthnFailed`, so the refusal it checks
  is the IdP's answer, not a malformed document. The parser the program
  links is unchanged by the go-authn/saml bump (v0.6.1 added fuzz targets
  and tests, v0.7.0 changed only samltest).

Removed (breaking, v0.30.0):

- **Application passwords, completely.** This provider issues no password of
  any kind. Gone: the `app_passwords` block and the client's
  `app_passwords = true` (a configuration that has either is refused at start),
  the `app_password` scope (`invalid_scope` at `/authorize` and
  `/device_authorization`), `/app-password` (404), the `authn-bridge
  app-password` command, the account page's row and revocation, the
  `bridge_app_passwords_total` metric, and the `app_passwords` fields of the
  admin API's `Client` and `Revoked` (field numbers reserved). SMB uses a
  Kerberos ticket (`kerberos` block), S3 temporary credentials. Passwords
  already stored are no longer reached by bridge: remove go-fileshare's
  `users "sql"` block and drop the table. See "No passwords" in the README.

Fixed:

- **An `accounts_file` that `--config` reads as configuration is refused**
  (#99). `docs/install.md` put it in `/etc/authn-bridge`, where `--config DIR`
  reads every `*.hcl`: `check` passed while it was empty, and the first account
  written to it stopped the next start with "Unsupported block type". `check`,
  startup and `local-account` now refuse that place, and `invite` no longer
  creates the file there. A configuration already in that state says which file
  holds account blocks and where to move it. The docs use
  `/etc/authn-bridge-local/accounts.hcl`.

Added:

- **`private_key_jwt` client authentication** (RFC 7523 2.2, OIDC Core 9) for
  confidential clients: `jwks` / `jwks_file` in a client block registers
  RS256, ES256 or EdDSA public keys instead of a `secret_file`, for
  `client_credentials` and `authorization_code`. One-use `jti` (bounded
  cache), `exp` within five minutes, `aud` = token endpoint or issuer. A
  machine client's token has `sub` and `azp` = the client ID and the client's
  `audience`; scope `machine`. See "Machines with a key and no secret".
- **Kerberos TGTs after a passkey login.** A `kerberos` block and a
  `kerberos_tickets` client flag: a token with the `kerberos` scope buys, at
  `POST /kerberos/tgt`, a KRB-CRED the realm's KDC minted over mutual TLS, for
  the token's scoped username, no longer than the session or ten hours. For SMB
  without a password on non-domain Windows (go-authn/kinit). A machine with a
  registered key and `kerberos_tickets` may ask `client_credentials` for the
  `kerberos` scope by name and gets a TGT for `<client>@<issuer host>`.
- **Guardrails on removing a passkey from `/account`.** Removing a key other
  than the one the page was opened with is deferred for `local {
  passkey_removal_delay }` (default `24h`, `"0"` = immediate as before): the key
  keeps working, any of the person's keys can cancel (`/account/removal/cancel`,
  a banner on every visit), and it is removed at its time. The session's own key
  still goes at once; the last key, and any removal that would leave only keys
  on their way out, is refused. Key added / removal requested / cancelled / done
  go to the audit log and, with `notify { url, secret_file, include_address }`,
  to an HMAC-SHA-256 signed webhook (`X-Bridge-Signature: sha256=<hex>`; client
  address family only unless `include_address`); the bridge has no mail facility,
  so the webhook feeds whatever sends the mail. Strings in all seven languages.
- **A home page at `/`** (it answered 404): what the service is, a "My account"
  button, what a passkey is, the federation people can sign in through (RENATER
  and eduGAIN by name, else the metadata host) and, from an optional `home {
  title, link "Name" { url } }` block, the deployment's own links (https only,
  refused at load otherwise, escaped on the page). Same design, seven languages,
  language combo and theme; same CSP. It shows nothing about clients, users or
  keys. Every other unknown path is still 404.
- **Seven languages and a theme switcher.** Pages now speak `fr`, `en`, `de`,
  `es`, `ja`, `ko` and `zh-cn` (the languages of the docs sites), chosen by the
  `lang` cookie, then `Accept-Language` with q-values (`zh-CN`/`zh-Hans` give
  `zh-cn`), then French; `<html lang>` is exact (`zh-CN`). The FR | EN link pair
  is replaced by a combo of language names in themselves, a form (`GET /lang`)
  that works without script, with a tiny static `/ui.js` that submits on change.
  A light / dark / system theme (`GET /theme`, `theme` cookie) is drawn by the
  server on `<html>`, with no flash and no script needed. The passkey script's
  words come from the page (`#msgs`), not from the script. German, Spanish,
  Japanese, Korean and Chinese were written without native review; corrections
  welcome. CSP gains `script-src 'self'` on every page (it already had it on the
  passkey pages); nothing inline. CJK uses system fonts.
- **Designed pages, and a `branding` block.** Every page is now a template file
  drawn by one Tailwind CSS v4 stylesheet (compiled at build time by
  `go run ./internal/webbuild` with the standalone CLI, pinned by version and
  sha256) and Lucide icons (lucide-static 1.75.0, ISC), light and dark, with a
  help panel on the passkey pages and a signed-out state. `branding { name,
  logo_file, accent_color, support_url }` gives a deployment its own name, logo
  (SVG or PNG, 256 KiB at most), accent (a validated `#rrggbb`, adjusted for
  WCAG AA) and support link. The assets are served from the provider's origin
  as `/assets/<name>.<hash>.<ext>`.
- **One language per page**, French or English: the `lang` cookie, else
  `Accept-Language`, else French, with an FR | EN switch (`/lang/<code>`, a plain
  link; `SameSite=Lax` cookie) and one catalogue of strings with a test for
  missing translations. This replaces the "fr / en" doubling of every label; the
  account page's "changed by X" sentence, which interpolated an
  already-bilingual value into each language, is now one sentence per language.
- **CSP:** `style-src 'unsafe-inline'` is replaced by `style-src 'self'` and
  `img-src 'self'` on every page; the pages have no inline style.
- CI: a `web` job regenerates the stylesheet and icons and fails on a
  difference; the Chrome lane keeps a screenshot of every page, light and dark,
  as an artifact.
- **"Mon compte / My account" at `/account`**, for every signed-in person,
  federated or local, behind a fresh authentication at most five minutes old
  (a passkey assertion for a local account; a SAML login with `ForceAuthn`,
  whose `AuthnInstant` is checked, for a federated person) held in a `__Host-`
  `SameSite=Strict` cookie. Sections: identity (read-only; a local account may
  change its display name; mail and groups never), passkeys for local accounts
  (add, list, remove, never the last; a removed key refuses the grants it
  bought), applications and sessions (the refresh-token families, revoke one or
  all), and technical access where configured (application password, SSH and
  X.509 certificates, WireGuard keys). CSRF, same-origin, per-host throttling
  and an audit line on every change. `/local/account` redirects. A real-Chrome
  test lane (`BRIDGE_REQUIRE_BROWSER=1` in CI) drives the provider's real pages
  with a virtual authenticator. `chromedp` is a test-only dependency.

- **Local accounts, passkey-only**: a `local { accounts_file, scope }` block
  (with a `state` block, which it requires), a login page served by the
  provider, and `authn-bridge local-account invite|revoke-invite|passkeys|
  remove-passkey|remove`. **There is no password**: no password field, no route
  that reads one, no hash, no setting that brings them back, and no
  `passwd` command. A person signs in with a passkey (WebAuthn, discoverable
  credentials, user verification required) and is enrolled by a one-time,
  admin-issued invitation, `<issuer>/local/enroll#<token>`: the token is in the
  fragment (in no log), stored only as a hash, single-use, expiring (24 hours,
  72 at most) and revocable. The credentials and invitations are in the state
  database. One more configured identity source under the entity ID
  `<issuer>/local`, held by `refused()` like an IdP: removing the block, the
  account or the passkey a grant was bought with refuses it. Verification is
  [go-authn/webauthn](https://github.com/go-authn/webauthn) (ES256, EdDSA,
  RS256; attestation `none`). `acr` is `https://refeds.org/profile/mfa`. CSRF,
  same-origin checks, per-host throttling, no open redirect, groups held to the
  scope. A `password_hash` in an accounts file is refused with a message that
  says so. No released version ever had local accounts with passwords. See
  the README. `saml` stays required. A passkey's ID, as the CLI lists and takes
  it, is lowercase hex: an ID in base64url began with `-` one time in 64 and
  could not be passed to `remove-passkey`, which read it as a flag.
- Pages now send `base-uri 'none'` and `X-Content-Type-Options: nosniff`.

## v0.23.12

Fixed:

- **A state row refused with an error no classifier knows still kept the
  provider not ready** (#94, left over from #84). Retries of one row are now
  bounded: after five flushes over at least thirty seconds in which the
  database took something else (a write, a delete, or a no-op probe) while
  the row kept failing, it is given up like a classified permanent error
  (logged once, counted in `bridge_state_rows_rejected_total{kind}`). A
  flush where nothing succeeds, the database being away, counts against no
  row, so an outage gives nothing up. The behaviour no longer depends on the
  list of driver error classes.

## v0.23.11

Fixed:

- **One row the database refuses for good stopped every later flush,
  revocations included.** `flushLocked` returned at the first error, so the
  pending deletes (refresh families, access tokens) queued behind a refused
  write never reached the database, and the provider stayed not ready until a
  restart reloaded what should have been revoked. A failed write no longer
  holds the deletes back, and a row refused for good (PostgreSQL SQLSTATE
  class 22/23, MySQL 1048/1062/1264/1265/1292/1366/1406/1452, SQLite
  constraint/mismatch/too-big) is logged once, counted in the new
  `bridge_state_rows_rejected_total{kind}`, and given up: it keeps working in
  memory but does not survive a restart. Other errors are retried as before.
  (#84)

## v0.23.10

Fixed:

- **An `AuthnInstant` in the future counted as a fresh authentication under
  `max_age`.** The elapsed time came out negative, so it was never past
  `max_age`. An instant later than now plus the clock skew (three minutes,
  go-authn/saml's `ClockSkew`) is now treated as unknown elapsed time (OIDC
  Core 3.1.2.1): the person is sent back to the IdP with `ForceAuthn`, as for
  a stale one. Within the skew nothing changes. (#85)

## v0.23.6

Fixed:

- **Metadata refresh could let every IdP lapse.** The refresh loop waited
  three quarters of `cacheDuration` (twelve hours without one) whatever was
  left of the metadata's `validUntil`, and kept waiting twelve hours once no
  valid metadata remained. One failed refresh near expiry left the provider
  with no IdP for up to twelve hours after the federation server was back.
  The schedule is now go-authn/saml's `Federation.Run`: never past half of
  the remaining validity, and with no valid metadata a retry from one minute,
  doubling to one hour.
- **A long IdP entity ID could wedge the state database.** The assertion
  replay key (the IdP's entity ID and the assertion ID) was stored as is, in a
  `VARCHAR(128)` column. PostgreSQL and MySQL in strict mode refuse a longer
  value, so the write stayed pending, the provider stayed not ready, and later
  revocations queued behind it never reached the database. The key is now
  the value's SHA-256. SQLite was not affected.
- **The rate limiter treated a clock stepping back as negative time** and
  drained every bucket by the size of the step. `time.Now`'s monotonic
  reading does not step, so production clocks were not affected. This is
  defence in depth.

Tested:

- XML signature wrapping (XSW1 to XSW8 and their same-ID variants), comment
  truncation (CVE-2017-11427), DOCTYPE and entity expansion, assertions for
  another audience, recipient, request or destination, and replay, all end to
  end through the ACS.
- Fuzzers for the ACS (`FuzzACSAccept`), the federation metadata, access
  token verification (including `alg` confusion seeds), the login cookie, and
  redirect URI matching.
- Chaos: the bridge's clock ±2 minutes (accepted) and ±1 hour (refused); a
  metadata server that is slow, down, answers 500, garbage, HTML, a
  truncated or tampered document, or nothing.

Dependencies: go-authn/saml v0.5.1 (same library code as v0.4.1, plus the
pure-Go `samltest` package the fuzzers use).
