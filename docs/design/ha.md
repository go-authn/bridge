# Design proposal: multi-datacenter high availability

Status: proposal, not for merge. Baseline: tag `v0.46.0` (`ae1f233`).
Evidence: `internal/app/ha_twonodes_test.go` on this branch, which runs two
bridge servers on ONE shared state database and fails today on purpose.

## 1. Verdict in one paragraph

The bridge cannot run as two active nodes today, even on one shared database.
The code says so itself (`internal/app/state.go:23-36`: "it is ONE process
still -- two instances on one database would each miss what the other wrote";
`internal/app/store.go:15-19`: "two behind a load balancer would each know
half the codes"). Every single-use guarantee (authorization code, refresh
rotation, SAML assertion ID, login replay) is enforced in process memory; the
database is a write-behind journal read once at start. Five two-node tests on
this branch fail, each on a security property, not only on availability.
With `client_registration` on, a second node refuses to start at all
(`errLeaseHeld`, `internal/app/clientlease.go:69-114`).

Recommendation: **option A** — N stateless bridge nodes, active-active, every
piece of shared state read and written through the database with atomic
single-use statements, on a PostgreSQL cluster run by
`openweft/weft-ha-postgresql`, synchronous replication across failure domains,
and the bridge's own driver choosing the primary (libpq-style multi-host,
`target_session_attrs=read-write`). No failover logic in any proxy.

## 2. How it was measured

```
HA_DESIGN_EXPECT_FAIL=1 gotest -v -count=1 \
  -run 'TestHATwoNodesSAMLReplayIsRefused|TestHATwoNodesRefreshReuseIsDetected|TestHATwoNodesRevocationReachesEveryNode|TestHATwoNodesCodeRedeemsOnTheOtherNode|TestHATwoNodesTokenIssuedElsewhereIsKnown|TestHALoginRoundTrips' \
  ./internal/app
```

Without `HA_DESIGN_EXPECT_FAIL=1` the five two-node tests skip, so CI on this
branch stays green. Each test builds node A and node B with `newServer` on the
same `cfg` (same SQLite state DB, same salt, same keys, same IdP metadata) —
the best case for HA: identical configuration, zero replication lag.

| Test | Result at v0.46.0 | What it means |
|---|---|---|
| `TestHATwoNodesSAMLReplayIsRefused` | FAIL: node B accepted a SAMLResponse node A had already accepted (a second code for one assertion). Control: node A alone refuses the replay. | SAML profiles §4.1.4.5 replay rule broken across nodes |
| `TestHATwoNodesRefreshReuseIsDetected` | FAIL: node B rotated a refresh token node A had already rotated | RFC 9700 §4.14.2 reuse detection broken |
| `TestHATwoNodesRevocationReachesEveryNode` | FAIL: node B answered `/userinfo` 200 for a token revoked on A | revocation is per node |
| `TestHATwoNodesCodeRedeemsOnTheOtherNode` | FAIL: `invalid_grant "the code is not valid"` | codes live only in memory |
| `TestHATwoNodesTokenIssuedElsewhereIsKnown` | FAIL: 401 on `/userinfo`, refresh `invalid_grant` | issued/refresh rows read only at start |
| `TestHALoginRoundTrips` | PASS (measurement) | see §4 |

The first two are the dangerous ones: with two nodes behind a load balancer
the replay and reuse protections silently become 1-in-N.

## 3. State inventory

"Mem" = held in process memory; "DB" = journalled to `bridge_state`
(`state.go:70-75`, one table `(kind,k,v,expires)`), loaded at start, then read
from memory. `put` is DELETE+INSERT (`state.go:118-137`), not
insert-if-absent, so even the DB cannot arbitrate uniqueness today.

| State | Where | Two nodes today | Needed for HA |
|---|---|---|---|
| Authorization codes, `spent` | Mem (`server.go:221-246`, `store.go:136-149` `take`) | code from A unknown on B; double redemption impossible to detect | DB, `DELETE … RETURNING` single-use |
| Refresh, rotated, family | DB journal, Mem reads (`state.go:516-577`) | reuse not detected (test) | DB read-through, rotation in one transaction with a conditional update |
| Issued access tokens / revocation | DB journal (`issued`), Mem reads | revocation on A invisible on B (test) | DB read, or short-lived JWT + DB revocation list |
| SAML assertion IDs (`assertion`, `ttlReplay` `state.go:596`) | `putNew` checks Mem only (`store.go:229-236`) | replay accepted on B (test) | `INSERT … ON CONFLICT DO NOTHING`, rows affected = 1 |
| Used logins (`acs.go:68`, `passkeys.go:1008`, checked `authorize.go:337`) | same as above | replay of a login on B | same |
| RFC 7523 JTI cache (`assertionJTIs`) | Mem | client assertion replayable once per node | DB insert-if-absent |
| Device codes, user codes, attempts | Mem (`server.go:221-246,232`) | device flow breaks when the poll lands on B; N× brute-force budget | DB |
| Passkey ceremonies (challenges) | Mem | ceremony started on A fails on B | DB, or seal in cookie like login |
| Passkey credentials | DB direct (`passkeys.go:165-352`) | safe | — |
| Login in progress | AES-GCM sealed cookie, key = HKDF(subject salt) (`loginseal.go:20-34,65-75`) | safe if salt identical | identical salt everywhere |
| Account sessions / opens | Mem | portal session lost on the other node | DB |
| Client-gate pending actions, clientseen `pending` (`clientseen.go:100`) | Mem | lost on the other node | DB |
| `client-seen`, registry rows, lease | DB (`clientseen.go:104`, `clientrow.go:56`, `clientlease.go:31`) | second node refuses to start | keep the lease only for single-writer jobs, not for serving |
| Registry signed file (`clientrow.go:398-400`, `clientregistry.go:345`) | node-local file beside the salt | diverges | DB is the source; file becomes an export |
| Disabled list `disabled_file` (`disable.go:77-164`) | file loaded at start, never re-read | disable on A never reaches B | DB |
| Certificate store `certificates_file` (`certstore.go:60-145`) | whole-file JSON rewrite from memory; Version = KRL/CRL number; serial uniqueness checked locally | B's certificates missing from A's KRL; shared file = last writer wins, records lost | DB rows, KRL number from a DB sequence |
| Local accounts `accounts_file` (`localaccounts.go:344-381`, invitations `server.go:121`) | file, re-read on mtime change, written by the node that invites | invitation on A invisible on B | DB, or config-managed read-only file and invitations disabled |
| Rate limits (`limits.go:36-58`), `localThrottle` (`local.go:62-71`), `adminInvites` (`server.go:124`), `notices` (`server.go:119`) | Mem | budget × N | accept × N and document it, or DB counters |
| SSF `setErrs`/`pendingVerify` (`ssf.go:631-654`); `ssf-stream`, `ssf-event` | Mem globals; DB journal | verification and delivery split between nodes | DB + lease-held single deliverer |
| IdP metadata cache, federation state (`operate.go:32-93`) | per node | fine (each node refreshes) | — |

## 4. Database round trips of one login (measured)

`TestHALoginRoundTrips` wraps the SQLite driver and counts
Prepare/BeginTx/Exec/Query/Commit/Rollback. Today reads come from memory, so
these are writes only:

| Step | Round trips at v0.46.0 |
|---|---|
| `/authorize` + discovery → IdP | 0 |
| ACS (assertion put 4 = BEGIN/DELETE/INSERT/COMMIT, used-login put 4) | 8 |
| `/token`, code exchange (web client, no refresh) | 4 |
| `/userinfo` | 0 |
| refresh rotation | 17 |

Option A adds the reads (code take, refresh lookup, revocation check), so a
login will be roughly 15-20 round trips and a refresh 20+. Under synchronous
replication each COMMIT waits at least one primary↔standby RTT (PostgreSQL
§26.2.8: "The minimum wait time is the round-trip time between primary and
standby"; only top-level commits wait). Collapsing each `put` into one
statement (upsert instead of BEGIN/DELETE/INSERT/COMMIT) and the refresh
rotation into one transaction is part of option A, not an optimisation for
later: at 10 ms inter-site RTT, 17 sequential commits are 170 ms per refresh.

## 5. Options

### A. N stateless bridge nodes + PostgreSQL HA (recommended)

Bridge changes (one PR series, each with its two-node test turned on):

1. `putNew` → `INSERT … ON CONFLICT DO NOTHING`, success iff one row affected.
2. `take` → `DELETE … WHERE kind=$1 AND k=$2 AND expires>now() RETURNING v`.
3. Refresh rotation → one transaction, conditional `UPDATE … WHERE state='active'`;
   zero rows = reuse → revoke the family (RFC 9700 §4.14.2: the AS "cannot
   determine which party submitted the invalid refresh token" and revokes
   "the active refresh token"; §4.2.4: codes "MUST be invalidated by the
   authorization server after their first use").
4. Every memory TTL store in §3 read-through/write-through the DB.
5. Disabled list, certificate store (KRL number from a sequence), registry and
   invitations into the DB.
6. Lease (`clientlease.go`, TTL 45 s, heartbeat 10 s, fenced writes
   `state.go:158`, `clientlease.go:163-179`) kept for single-writer background
   jobs (registry export, SSF delivery) only; serving no longer needs it.
7. A PostgreSQL driver for the state DB (pgx v5); SQLite stays for one node.

PostgreSQL HA: **weft-ha-postgresql rather than Patroni.** Both expose the
same role contract (weft README: `/primary` 200 on the leader, 503 otherwise,
`/replica`, `/health` on :8008, kept from Patroni). weft is Go, ours, elects
through etcd, and fences every peer (`VMFencer`: StopVM, then polls VMStatus;
a timeout blocks promotion) before promoting; a follower that detects split
brain demotes itself. Patroni's `synchronous_mode` "will not promote a standby
unless it is certain that the standby contains all transactions" and has a
quorum mode; it is Python, which is why weft replaced it. Weakness to close
before production: the weft README claims "RPO 0" without stating the commit
mode or count, and describes 12 unit + 5 integration tests on embedded etcd,
with no production use mentioned. Ask its session to document
`synchronous_commit` and the `synchronous_standby_names` it writes.

Replication: `synchronous_commit = on` (or `remote_apply` if reads may go to
standbys), `synchronous_standby_names = 'ANY 1 (<standbys in other sites>)'`.
PostgreSQL §26.2.8 warns commits "may never be completed if any one of the
synchronous standbys should crash" with a FIRST list of one; ANY 1 over ≥2
standbys avoids that. RPO 0 across sites requires at least one standby in
another failure domain, and three failure domains (or two sites + an etcd
witness) so that etcd keeps a quorum when one site is cut off.

Routing to the primary — **no failover logic in a proxy.** The bridge DSN
lists every PostgreSQL host with `target_session_attrs=read-write` (libpq
§32.1.1.3/§32.1.2: hosts tried in order, `connect_timeout` per host). pgx v5
implements the same (`pgconn/config.go:266` multi-host via Fallbacks,
`:534,:639-640`, `ValidateConnectTargetSessionAttrsReadWrite` at `:1220`).
Inference, to verify in the implementation: pgx checks the attribute only at
connect, so set a connection max lifetime and treat SQLSTATE 25006
(read-only transaction) as a broken connection to drop and redial.

Rejected for the failover path:
- **DataDog/pg-proxy**: a transaction-level pooler routing eligible reads to
  replicas; its README mentions no failover, leader discovery or health
  checks; it needs CGO; no release visible. It would put routing in a proxy.
- **HAProxy + Patroni REST checks / caddy-l4 health checks**: failover in a
  proxy. For the record, caddy-l4 active HTTP health checks are
  [caddy-l4#423](https://github.com/mholt/caddy-l4/pull/423), merged
  2026-11-14 as `f1465b9`, milestone v0.1.4; `compare/v0.1.3...f1465b9` is
  `ahead` by 1, so **v0.1.3 (the version in production) does not contain it**.
  weft's README routes clients through such a Caddy SQL router; for the
  bridge we do not.
- **pgbouncer**: a pooler; useful for connection count, not for choosing the
  primary. Not needed at the bridge's load.

### B. raftkit-replicated store

Replicate `bridge_state` itself with a Raft library (hashicorp/raft README:
"a library for providing consensus", 3 or 5 servers recommended, a commit
needs one round trip to half the cluster; WAN not discussed). Same RTT cost
per commit as A, no PostgreSQL to run, but the store, snapshotting, membership
and operations are ours to build; raftkit has not started this. Long timeline;
revisit if PostgreSQL is not wanted at all.

### C. Active/passive with replicated SQLite

One active node, a warm standby fed by SQLite replication, DNS/GSLB switch.
Needs no code change for state (one process), but RPO > 0 (the last
unreplicated writes: refresh rotations, revocations, used assertions) and a
lost-write window that reopens replay; the passive node must not serve until
promoted, and the lease must be broken by an operator or a fencing step.
Acceptable only as an interim while A is built.

## 6. The front

- **Name and traffic**: one hostname (`login.mesocentre.plateau-de-saclay.net`
  today, behind Caddy 2.11.9 on one host). Choices: DNS failover with a short
  TTL (simplest; clients cache), GSLB, or anycast (needs the sites' network
  operator). Any of them works with option A because nodes are stateless.
- **TLS/ACME**: Caddy obtains the certificate today. Per site, each Caddy can
  run ACME on its own (HTTP-01 fails on the site DNS does not point at; use
  TLS-ALPN-01/DNS-01, or a shared Caddy storage backend), or one certificate is
  distributed. Open: which CA/DNS access the sites have.
- **SAML**: one entityID, one signing/encryption key on every site, ACS URL on
  the shared hostname (one ACS in the RENATER metadata). Replay protection per
  SAML profiles §4.1.4.5 ("maintaining the set of used ID values for the
  length of time for which the assertion would be considered valid") must be
  global — this is what option A's insert-if-absent gives.
- **Keys and salt**: OIDC signing key, subject salt (also the login-seal key
  root), SAML key identical on every node, distributed by configuration
  management, never through the DB in plaintext. Rotation: publish the new
  OIDC key in JWKS on every node first, then sign with it, then retire the old
  one after the longest token lifetime. The salt cannot rotate without
  changing every pairwise subject; treat it as permanent.
- **Configuration**: same config on every node; a check at start that compares
  a hash of the security-relevant config across nodes (via the DB) and refuses
  to serve on mismatch.
- **Local accounts file**: move to the DB (§3) or make it read-only,
  config-managed, with web invitations disabled in HA mode.
- **Lease across a partition**: the lease TTL (45 s) must exceed the maximum
  clock skew plus the DB failover time; a node that cannot renew stops its
  single-writer jobs but keeps serving (serving no longer depends on it). The
  fencing token guards writes after a stale holder resumes.
- **Clock skew**: NTP on every node; expiry checks use the DB's `now()` for
  single-use rows so that node clocks do not disagree on whether a code expired;
  SAML `NotOnOrAfter` keeps its configured skew allowance.

## 7. Open parameters (only the user can answer)

1. How many sites, which ones; three failure domains, or two + a witness?
2. Network between sites: RTT, bandwidth, independent paths?
3. Is there an existing PostgreSQL (and who runs it), or does weft-ha-postgresql
   start from scratch?
4. RPO and RTO targets (RPO 0 costs one inter-site RTT per commit).
5. RENATER: is one entityID with one ACS on a shared hostname acceptable, or
   must each site be registered?
6. Do turnd, Forgejo and ccdps (same Caddy host today) move with the bridge?
7. DNS failover, GSLB or anycast — what does the network operator offer?

Production config (`/etc/authn-bridge*`, `/var/lib/authn-bridge`) was not
readable by the read-only account, so which features are enabled there
(`client_registration`, certificates, local accounts) is unverified.

## 8. Bibliography (opened)

- OASIS, *Profiles for SAML 2.0* (saml-profiles-2.0-os, 2005), §4.1.4.3, §4.1.4.5.
- RFC 9700, *OAuth 2.0 Security Best Current Practice*, §4.2.4, §4.14.2.
- PostgreSQL documentation, §26.2.8 *Synchronous Replication* (26.2.8–26.2.8.4).
- PostgreSQL documentation, libpq §32.1.1.3, §32.1.2 (multiple hosts, `target_session_attrs`).
- jackc/pgx v5.12.0 source, `pgconn/config.go`.
- Patroni documentation, *Replication modes*.
- openweft/weft-ha-postgresql README at v0.5.0.
- mholt/caddy-l4 pull request #423 and `compare/v0.1.3...f1465b9`.
- DataDog/pg-proxy README.
- hashicorp/raft README.
