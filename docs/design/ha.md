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

Topology (user decision, 2026-12-04): **three geographically distinct data
sites — Plateau de Saclay, Gennevilliers, Lognes** — each holding one
consensus voter (etcd first, then Raft embedded in the weft operator, §5.4),
one PostgreSQL node and stateless bridge nodes; every commit is
acknowledged by `ANY 1` of the two other sites. Losing any one site, a
plateau-wide event included, fails over automatically with RPO 0 (user
requirement) with weft-ha-postgresql v0.6.1, delivered (§5.3); losing two sites
stops writes until an operator acts.
See §5.1 for the topology, §5.2 for the latency it costs, §9 for the PR plan.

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
another failure domain, and three failure domains so that etcd keeps a
quorum when one site is cut off (§5.1).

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

### 5.1 Topology: three geographically distinct sites (recommended)

| Site | consensus (DCS) | PostgreSQL | bridge |
|---|---|---|---|
| Plateau de Saclay | 1 voter | 1 node + weft operator | N stateless nodes |
| Gennevilliers (l'UNIF datacenter) | 1 voter | 1 node + weft operator | N stateless nodes |
| Lognes (l'UNIF datacenter) | 1 voter | 1 node + weft operator | N stateless nodes |

The consensus voter is an etcd member until the Raft embedded in the weft
operator replaces it (user decision, §5.4); the target per site is then
PostgreSQL + operator, no etcd.

- The consensus store has a real quorum (2 of 3): losing any one site keeps
  a leader, and weft can fence and promote automatically.
- PostgreSQL: `synchronous_standby_names = 'ANY 1 (<other-site-1>,
  <other-site-2>)'` on each node. A commit returns once one other site has
  it, so every committed write exists in at least two sites.
- **Losing any one site — including a plateau-wide event — is an automatic
  failover with RPO 0**: the two survivors hold the consensus quorum, and at least
  one of them holds every committed write — **provided weft promotes the
  survivor that holds them**, which v0.5.0 does not guarantee and v0.6.1
  does (§5.3).
- Losing two sites at once: no quorum, and the survivor cannot read the
  other sync members' LSNs, so nothing is promoted and writes stop — by
  design, for RPO 0 (§5.3); recovery is manual.
- Bridge nodes in every site, behind DNS (§6). A bridge node talks to the
  current primary, wherever it is.

**Rejected: two plateau sites + Gennevilliers.**

| Variant | Normal commit latency | Plateau-wide event |
|---|---|---|
| (a) `ANY 1` over the two others | lowest: the other plateau site usually acks first (plateau RTT) | Gennevilliers alone is 1 etcd member of 3: no quorum, no automatic promotion; it may lack the last commits, so promoting it by hand can lose writes (RPO > 0) |
| (b) Gennevilliers required in the sync set (`FIRST 1 (gennevilliers)` or `ANY 2`) | every commit pays Saclay–Gennevilliers RTT, the same price as the recommended topology | RPO 0 (Gennevilliers has every commit), but still 1 etcd member of 3: recovery is a manual, operator-confirmed promotion |
| Recommended: Saclay + Gennevilliers + Lognes, `ANY 1` | nearest off-site ack (§5.2) | automatic failover, RPO 0 |

Variant (b) pays the recommended topology's latency without its automatic
recovery; variant (a) is faster but does not survive the event that a third
geographic site exists for.

**Rejected: two data sites + an etcd witness.** A witness (etcd only, at a
third plateau site or at Lognes) gives etcd its quorum, but holds no data.
When one data site is lost, the survivor is primary with no synchronous
standby left: with strict synchronous mode it stops accepting writes
(available but read-only, RPO 0 kept), and without it it continues
asynchronously (writes accepted, RPO > 0 until the site returns). Neither
meets "RPO 0 and keep serving" through a single-site loss, which three data
sites do. With exactly two sites and no witness, there is no quorum at all:
either failover is manual, or an automatic one risks split brain and loses
the writes made on the side that is later discarded when the link drops.

### 5.2 Sizing: what synchronous replication costs per flow

Stated formula (upper bound: a bridge node in another site than the primary,
every statement a round trip, every commit waiting for a remote standby):

  added latency per flow = RTT × DB writes per flow

with the writes measured in §4: ACS 8, code exchange 4, refresh 17. (More
precisely: statements pay the node→primary RTT, and each COMMIT also pays the
primary→fastest-standby RTT, PostgreSQL §26.2.8.)

The RTT to use is the one to the **nearest off-site ack**: with `ANY 1` the
fastest of the two other sites answers first.

RTT estimates from fibre physics (light in fibre ≈ 5 µs/km one way; fibre
paths are longer than straight lines). **All are estimates to be measured**,
plus equipment delay; the 100GbE/400GbE figures are bandwidth and do not
bound the RTT.

| Pair | Straight line | Fibre path (assumed) | RTT estimate |
|---|---|---|---|
| Saclay–Gennevilliers | ≈ 25 km | 40–60 km | ≈ 0.4–0.6 ms |
| Saclay–Lognes | ≈ 40 km | 60–100 km | ≈ 0.6–1.0 ms |
| Gennevilliers–Lognes | — | unknown | **unknown: to measure** |

Per-flow cost by where the primary is:

| Primary at | Nearest off-site ack (estimate) | ACS (×8) | code (×4) | refresh (×17) |
|---|---|---|---|---|
| Saclay | Gennevilliers, 0.4–0.6 ms | 3.2–4.8 ms | 1.6–2.4 ms | 6.8–10.2 ms |
| Gennevilliers | Saclay 0.4–0.6 ms, or Lognes if nearer (unknown) | ≤ 3.2–4.8 ms | ≤ 1.6–2.4 ms | ≤ 6.8–10.2 ms |
| Lognes | Saclay 0.6–1.0 ms, or Gennevilliers if nearer (unknown) | ≤ 4.8–8 ms | ≤ 2.4–4 ms | ≤ 10.2–17 ms |

A bridge node in another site than the primary also pays its own RTT to the
primary per statement; keeping the primary where most traffic enters (weft
priority, if it has one) or cutting statements (§9, PR 1) reduces that.

**Measurement that settles it** (before go-live): between the actual hosts of
all three pairs (Saclay–Gennevilliers, Saclay–Lognes, Gennevilliers–Lognes), (1) TCP round-trip time to the PostgreSQL port,
p50/p99 over at least a week including busy hours, and (2) commit latency of
a one-row INSERT with `synchronous_commit = on` against a standby in the
other site, compared with the same INSERT with `synchronous_commit = local`.
The difference is the per-commit price; multiply by the counts above.

### 5.3 Does weft-ha-postgresql promote the standby with the newest data?

The defect list below was read at tag v0.5.0 (`d0224dc`), through the GitHub
contents API; the v0.6.1 delivery follows it.

What it does:
- On a leaderless tick, a replica campaigns only if `isMostAdvanced`
  (`internal/reconcile/reconcile.go:227-230`), then fences every peer and
  refuses to promote if one fence fails (`:233-241`), then promotes
  (`:242`). Good.
- `isMostAdvanced` compares LSNs, tie-broken by name only when equal
  (`reconcile.go:278-308`); a test pins that the higher LSN wins over the
  lexically lower name (`TestIsMostAdvanced_HigherLSNPeerWins`, `most_advanced_test.go:29`).
- The LSN compared is the **replay** LSN on a standby:
  `pg_last_wal_replay_lsn()` (`internal/postgres/postgres.go:134-145`), read
  each tick and published through the DCS member row
  (`reconcile.go:148-154`, announced at `:117`).
- The sync set is every member in another DC (`reconcile.go:313-324`),
  written as `ANY 1 (…)` (`postgres.go:212-215`).

What it does not do:
1. **It compares replay, not receive/flush, positions.** A synchronous
   commit (`synchronous_commit = on`) is acknowledged once the standby has
   flushed the WAL, not replayed it. Scenario: standby G flushed the last
   acknowledged commit but replays behind; standby L never received it but
   has replayed everything it got. If L's replay LSN exceeds G's, L
   campaigns, G does not, and the acknowledged commit is lost on the new
   timeline. `pg_last_wal_receive_lsn()` is not used anywhere in the two
   files read.
2. **It does not restrict candidates to the sync set at failure time.**
   Every member is a candidate; nothing checks that the winner was in
   `synchronous_standby_names` when the primary failed.
3. **Peers absent or at LSN 0 do not gate promotion**
   (`reconcile.go:285-289`, tests `TestIsMostAdvanced_PeerWithZeroLSNIgnored` and
   `_AllPeersUnobserved`, `most_advanced_test.go:97,156`): if the
   standby that acknowledged the last commits has no fresh member row (its
   agent slow, its lease lapsed), the other one promotes and loses them.
   Each member's LSN is also up to one period old (5 s default,
   `reconcile.go:50-52`) — inference: the decision compares a fresh own
   value with possibly stale peer values.
4. **Sync replication silently turns off**: with no off-DC standby in the
   member list, `ConfigureSyncStandbys` writes an empty
   `synchronous_standby_names` — "sync replication disabled"
   (`postgres.go:212-213`) — so the primary keeps committing
   asynchronously (RPO > 0) instead of blocking as Patroni's
   `synchronous_mode_strict` does.

The openweft session (owner of weft-ha-postgresql) confirmed the four
defects above (2026-12-04) and added two (its reading): `Members()` is
lease-bound, so a DOWN peer vanishes from the list instead of showing as LSN
0; the dead old primary was never fenced; member names were joined unquoted.

#### What v0.6.1 delivers (all defects above are closed)

The fix was modelled on Patroni's `/sync` key (Patroni
`docs/replication_modes.rst`) and landed as the RPO-0 series, each PR merged
after two opus reviews. **This design requires v0.6.1**
(`fcd1c478281f8c99ff17e910289f2816e0252674`), not v0.6.0
(`6454b6bc0dbf1a1c24f2b6bb0fa64b9baf6c6035`): v0.6.0's default etcd session
TTL of 15 s fails the agent's own start-up check (TTL must be strictly more
than 3 x the 5 s reconcile interval), so an agent started with default
timing flags refuses to start.

| PR | Merge SHA | What it delivers |
| --- | --- | --- |
| #13 | `dc73a45` | flush LSN instead of replay LSN; strict (blocking) placeholder; quoted member names |
| #14 | `9db57b2` | durable sync key K in the DCS (non-lease): leader, members, pending shrink |
| #16 | `0efcbd8` | a shrink waits until `pg_stat_replication` shows the removed standby `async` |
| #17 | `f270902` | the leader enforces server-wide `synchronous_commit = on` (`remote_apply` accepted) with `ALTER SYSTEM`; per-role or per-database overrides are logged at ERROR and exported as the gauge `weft_ha_postgresql_sync_commit_overrides`, not refused |
| #18 | `6454b6b` | the old leader is fenced first and alone; fresh LSN announcements are then required from every member of K; comparison on (timeline, LSN); K admits only members streaming from this primary; timeline 0 is refused |
| #19 | `fcd1c47` | etcd session TTL default 20 s (was 15 s) |

The rule, as the operator applies it:

- The operator writes only `ANY 1 (...)` over the members of K.
- Promotion requires hearing from **every** member of K and takes the highest
  (timeline, LSN); a down member of K blocks failover. Same-datacenter
  standbys are never candidates.
- The shrink takes 3 ticks. A member leaves K only once a remaining member
  has announced an LSN >= L, where L is the primary's LSN recorded after the
  new standby list is in force. A primary change voids a pending shrink.
- An empty set is strict (commits block); asynchronous fallback exists only
  by the explicit opt-in `--allow-async-fallback`.
- Failover floor: with the 20 s default TTL, automatic failover cannot start
  sooner than **20 s** after the leader's last renewal (it was 15 s with the
  v0.6.0 default). This feeds the RTO question of §8.

#### v0.7.0 (2026-12-06): the supervisor's WAL checks

v0.7.0 (`7746596bd0b22df768f85e005a509d19f74150d1`, the merge commit of
weft PR #21; the tag and the merge commit were both read on 2026-12-06)
delivers the weft side of go-supervise/supervisor's requirement D-W1, except
W1b case 2 and W1e (lineage tokens), which are planned for v0.8.0. See
go-supervise/supervisor#10, §12, which also lists the limits of what v0.7.0
covers: two cases are tested only on crafted files, and all 12 refusal
mutants are killed, but no test is guaranteed to catch any of them by an
assertion. In the measured test orders they are caught by a panic, with one
exception: walscan.go:590 under `-shuffle 42` (corrected v0.7.0 release
notes, release 470856158, and the weft PR #24 review at `88271a5`, both read
on 2026-12-06). A third limit costs liveness only: a packager-suffixed
`pg_controldata --version` and a first read of `pg_control` torn in its
version field refuse the member instead of retrying. A bad CRC is still
retried. Among these checks are the `pg_control` and
WAL-geometry checks. The supervisor design of go-supervise/supervisor#10
depends on them. §5.6 above still leaves the choice of the site supervisor
open. The RPO-0 rule above rests on v0.6.1; it was not re-checked against
v0.7.0. A deployment that uses go-supervise as the site supervisor needs at
least v0.7.0, which is a necessary condition, not a sufficient one.

#### The RPO-0 contract and its limit (user decision, 2026-12-05, H9 option a)

**RPO 0 covers commits made at `synchronous_commit` = `on` or
`remote_apply`.** PostgreSQL documents why nothing stronger is possible
(§19.5.1: the parameter "can be changed at any time; the behavior for any one
transaction is determined by the setting in effect when it commits"; §26.2.8:
it "can be set by individual users ... dynamically by applications"). No
server setting can stop a session from lowering it for its own transaction
(`SET LOCAL synchronous_commit TO OFF`), so weft logs and counts role or
database overrides (#17) but cannot refuse a session-level one. weft's check
reads `pg_file_settings`, not its own session, and is a policy check: it does
not prove that a given commit waited.

Consequences for the bridge (plan item 13):
- the bridge must **never lower** `synchronous_commit`, per session or per
  transaction;
- on every new connection it checks `SHOW synchronous_commit` is `on` or
  `remote_apply`, and refuses the connection otherwise;
- whether the bridge will be PostgreSQL's **only** client is undecided (§8):
  any other client that lowers the setting for its own commits is outside the
  RPO-0 contract.

Other stated limit (weft README): a backend cancelled while it waits for a
standby can leave its unreplicated commit visible locally.

Still pending: the embedded-Raft phase (§5.4, item 11; weft PR #15) got a
DEFECT review and is being revised.

Consequence, by design: **losing two sites blocks automatic failover**. The
one survivor cannot read the LSN of the two other key members, so it must
not promote (RPO 0 forbids guessing). This matches what the quorum loss of a
3-member consensus store (etcd today, the embedded Raft of §5.4 later)
already imposes; recovery from a two-site loss is manual.

### 5.4 Consensus store: embedded Raft instead of etcd (user decision)

User decision (2026-12-04 19:21): after weft-ha-postgresql v0.6.1, replace
etcd with Raft **embedded in the weft operator**, behind its `internal/dcs`
interface.
- Library: `go.etcd.io/raft`, or `go-raftkit/raftkit` once its state has
  been assessed.
- Per site: PostgreSQL + the operator; no etcd process.
- etcd stays a supported backend until the embedded one passes the same
  partition tests (kill a site, partition a site, two-site loss).
- The quorum is unchanged: 3 Raft voters, one per site, 2 of 3 needed.
  At most one leader per term because each voter votes once per term and a
  winner needs a majority [O1 §5.2]; a voter refuses a candidate whose log
  is less up-to-date (last term, then length) [O1 §5.4.1], which is what
  makes an elected leader hold every committed entry [O1 §5.4.3].
- Safety needs `broadcastTime ≪ electionTimeout ≪ MTBF` [O1 §5.6]; for a
  WAN the dissertation measured 300–600 ms timeouts (10–20× the one-way
  latency) [O2 §9.4, p.136]. Our timeouts follow from the inter-site RTT,
  to be measured (§8).
- Adding or replacing a site's voter is a membership change: joint
  consensus `C_old,new`, new servers join as non-voting members first, a
  leader not in `C_new` steps down once `C_new` is committed [O1 §6]
  (the dissertation's chapter 4 covers the same; only §4.2.3 was read in it).
- Options to enable: **PreVote** — a candidate increments its term only if a
  majority would grant its vote, so a rejoining partitioned site does not
  depose the leader [O2 §9.6, pp.136–137; first sketched §4.2.3, p.40];
  and the leader step-down that etcd calls **CheckQuorum** — "a leader in
  Raft steps down if an election timeout elapses without a successful round
  of heartbeats to a majority of its cluster" [O2 §6.2, p.69] (the word
  CheckQuorum does not appear in the pages read; it is etcd's name).
- Reads served by the leader need a heartbeat round with a majority; a lease
  instead "would rely on timing for safety (it assumes bounded clock skew)"
  [O1 §8].

### 5.5 Consensus inside PostgreSQL (extension)

Question (user, 2026-12-04 19:34): could the consensus run inside
PostgreSQL, as an extension with Raft in a background worker, instead of in
a separate operator? Every statement below cites a page that was opened
(URLs in §11); "not stated" means the page read does not say, and
"inference" marks reasoning that no source states.

**Prior art**

| Project | Licence | Maturity (what was read) | Demote and restart |
|---|---|---|---|
| Postgres Pro **BiHA** [B1, B2] | ships only with Postgres Pro Standard/Enterprise; licence terms not read | vendor-documented feature, Enterprise 16–18 [B1] | elections "based on the Raft consensus algorithm", the candidate must "have the greatest LSN" [B1]; demoted leader rejoins by `pg_rewind`, automatic only with `biha.autorewind` and a successful `--dry-run` [B2 §27.3.7]; a hung biha worker is SIGKILLed "and all backends are restarted" [B2 §27.3.9]; fencing left to a `LEADER_CHANGE_STARTED` callback: "You can use this callback to fence the old leader" [B2 §27.3.12] |
| **pg_replica** (hyperiondb) [R1, R2, R3] | AGPL-3.0 [R3] | 69 commits, 14 stars; "Status: in production, used for hsearch"; 3-node Docker suite, stateright model check, "Jepsen-style chaos test" [R1, R3]; Rust/pgrx, openraft on "a small embedded tokio runtime" [R2] | "does not start/stop the Postgres process" — systemd/Docker does; "OS supervisor restarts Postgres → bgworker rejoins"; "a down node doesn't need to vote"; demoted primary `pg_rewind`, else `pg_basebackup` re-clone; fencing = Raft term as token + self-demotion on quorum loss [R2]; quorum-sync ties `synchronous_standby_names` to membership, "writes stall if too few sync standbys are up" [R2] |
| **pgraft** (pgElephant) [P1, P2, P3] | MIT [P1] | 40 commits, 24 stars, one author, commits Oct 2025–Sep 2026 [P1, P3]; "CI builds and smoke-tests every push"; failover "1 – 3 s" claimed without published test results [P1] | C background worker "ticks every 100 ms" into a Go etcd-io/raft engine [P1, P2]. Source at `bc816af` [P5]: Go built as a separate `-buildmode=c-shared` library (`Makefile:77`), `dlopen`ed by the worker **after the fork** (`src/pgraft.c:309-319` → `src/pgraft_go.c:190`), not in `_PG_init` (`src/pgraft.c:158-191`); worker restarted after a crash (`BGW_DEFAULT_RESTART_INTERVAL`, `src/pgraft.c:209`); `PreVote: true`, CheckQuorum not set (`src/pgraft_go.go:1201`); **no promote or demote of PostgreSQL** in the files read — it elects a Raft leader only. `synchronous_standby_names`: not referenced in the files read. |
| **pg_auto_failover** (contrast) [A1] | not read | not assessed | the extension is only the **monitor** ("implemented as a PostgreSQL extension"), a single authoritative node, no consensus; the per-node **keeper** is a separate process that runs PostgreSQL "as a sub-process" [A1]; with no healthy standby it sets `synchronous_standby_names = ''` and disables failover [A1] |

**PostgreSQL's background-worker contract** [G1, G2]
- A worker started at `BgWorkerStart_ConsistentState` keeps running after
  promotion: start states "only indicate when the processes are to be
  started; they do not stop when a different state is reached" [G1].
- Workers have "a lifetime closely linked to the server's status" and must
  exit on `WL_POSTMASTER_DEATH` [G1]; a crashed worker is restarted "after
  the time period configured via `bgw_restart_time`, or immediately if the
  postmaster reinitializes the cluster due to a backend failure" [G1]; with
  `restart_after_crash` on (default), PostgreSQL "will automatically
  reinitialize after a backend crash" [G2].
- "There are considerable robustness and security risks in using background
  worker processes because, being written in the C language, they have
  unrestricted access to data" [G1].

**Go inside a backend** [F1, F2]
- The FerretDB talk built Go with `-buildmode=c-shared` and preloaded it;
  it failed because ".so starts the Go runtime thread", then "PostgreSQL
  forks the process with threads", quoting Ian Lance Taylor: "A
  multi-threaded program can not safely call fork" (slides 57–61). The
  workaround dlopens the Go library inside the worker after the fork
  (slides 70–77), and "Some duct tape might be required" (slide 82) [F1].
- mkabilov/bgworker ("Experiments with PostgreSQL background worker written
  in golang") is archived since 2025-02-21, 8 commits [F2].
- pgraft applies exactly that workaround, and its source shows it [P5]:
  - `Makefile:77` builds `pgraft_go.so` with `go build -buildmode=c-shared`;
    the extension's own `.so` does not link Go.
  - `_PG_init` (`src/pgraft.c:158-191`) only sets hooks and GUCs and
    registers the worker; the comment at `src/pgraft.c:219-226` reads
    "Register worker during preload but start it later to avoid
    multithreading issues".
  - `pgraft_main` (`src/pgraft.c:255`) waits 3 s (`:292`, plus 5 s in
    recovery, `:295-301`), then calls `pgraft_go_load_library()`
    (`:309-319`), which does `dlopen(..., RTLD_LAZY | RTLD_GLOBAL)`
    (`src/pgraft_go.c:190`): the Go runtime starts in the worker, after the
    postmaster forked it, so the fork-with-threads problem of [F1] does not
    arise for the postmaster.
  - Crash: `bgw_restart_time = BGW_DEFAULT_RESTART_INTERVAL`
    (`src/pgraft.c:209`); an explicit shutdown exits 0 so it is not restarted
    (`src/pgraft.c:692-698`). Raft state is in `raft.NewMemoryStorage()`
    (`src/pgraft_go.go:275`) plus files written with fsync and rename
    (`src/pgraft_go.go:395-426, 513`); default directory
    `/tmp/pgraft/<name>` (`src/pgraft_sql.c:217`).
  - Second load path: the SQL function `pgraft_init()`
    (`src/pgraft_sql.c:279-294`) calls `pgraft_init_from_gucs()`, which
    `dlopen`s Go and starts a Raft node (`src/pgraft_sql.c:243-259`) in the
    **calling backend** when that process has not loaded it; the guard
    `pgraft_go_is_initialized()` is per process (`src/pgraft_go.c:528-535`).
    Inference, not tested: calling it from a session puts a second Go
    runtime and Raft node in a client backend.
  - Demotion: no `promote`, `demote`, `pg_promote` or `standby.signal` in
    `pgraft.c`, `pgraft_go.c`, `pgraft_go.go`, `pgraft_apply.c`,
    `pgraft_sql.c`, `pgraft_core.c`, `pgraft_state.c` or
    `docs/concepts/split-brain.md`; the worker only waits on
    `RecoveryInProgress()` (`src/pgraft.c:295`). Not read: `pgraft_kv*.c`,
    `pgraft_guc.c`, `pgraft_json.c`, `pgraft_log.c`, `pgraft_util.c`,
    `pgraft_go_callbacks.c`, `scripts/pgraft_cluster.py`.

**Against our needs**

| Need | In-process extension | Out-of-process Go operator (§5.4) |
|---|---|---|
| Voter survives PostgreSQL restart and demote | No: the worker lives and dies with the postmaster [G1] and is restarted on every crash-reinitialisation [G1, G2]; pg_replica accepts this ("a down node doesn't need to vote") [R2]. Inference: while a site's PostgreSQL is stopped for `pg_rewind` or a `pg_basebackup` re-clone [B2, R2], that site has no vote, so one site re-cloning plus one site lost is no quorum. | Yes by construction: the operator process outlives PostgreSQL stops (inference; to verify in item 11's partition tests). |
| Fencing through an infrastructure API | BiHA delegates it to a callback [B2 §27.3.12]; pg_replica fences by term and self-demotion only [R2]; pgraft: none found in the source read [P5]. Inference: an infrastructure credential would then live in the PostgreSQL server's address space. | weft fences through an API today (`VMFencer`, §A) with the credential in the operator. |
| Go code reuse | Workable: a C shim plus a c-shared Go library `dlopen`ed in the worker after the fork [F1], done by pgraft [P5]. Cost: a C/cgo boundary to own, and Go's runtime in a process that shares PostgreSQL's shared memory; no maintained framework found [F2]. | Native: weft is Go; `go.etcd.io/raft` or raftkit links directly. |
| Memory safety | A worker has "unrestricted access to data" [G1]; a crash reinitialises the whole server [G1, G2] (inference: a Raft or cgo bug becomes a database outage). pg_replica itself lists a glibc mismatch causing "silent corruption" among its gotchas [R3]. | A crash of the operator does not touch PostgreSQL's memory (inference: separate process). |
| RPO 0 | Achievable: BiHA quorum `ANY` [B2 §27.3.10], pg_replica quorum-sync [R2]. Not a differentiator. | Achievable with weft v0.6.1, delivered (§5.3), within the contract of §5.3. Not a differentiator. |

**Verdict: the out-of-process Go operator with embedded Raft is kept**, on
two documented grounds: the background worker's lifetime is the
postmaster's [G1, G2], and a fault in a worker is a fault in the database
server [G1, G2]. The fork problem is **not** a ground: pgraft's source shows
a post-fork `dlopen` that avoids it [P5]. Nor does pgraft supply what we
need from an operator: it elects a Raft leader but promotes, demotes and
fences nothing in the files read [P5]. Fencing and RPO 0 do not discriminate.

What the sources did not settle, and what would:
- How pgraft behaves under crash-restart: a prototype that kills the worker
  and the postmaster in a loop and counts lost votes and term changes
  (source read only, nothing run).
- Whether a rewind or re-clone outage is long enough to matter: measure
  `pg_rewind` and `pg_basebackup` times on a bridge-sized database across
  the 400Gb links (§8) during item 11's partition tests.
- BiHA's licence terms: not read; BiHA is out of scope anyway unless the
  project adopts Postgres Pro.

### 5.6 Process supervision (go-supervise/supervisor, `svd`)

BiHA and pg_replica leave PostgreSQL restarts to "the supervisor" [B2, R2].
The fleet's candidate is go-supervise/supervisor, read at `0b829b4` [S1]
(no tags). Everything below is from its design document and code; nothing
was run.

**State at `0b829b4`.** "Status: design, with phase P0 implemented … Nothing
is supervised yet: no process is started" (`README.md:5-15`); `cmd/svd`
has only the hidden `helper` entry point (`cmd/svd/main.go:1-2, 19-33`); the
FSM's states and actions exist as data (`fsm/types.go:36, 252-253`). The
`run`/`start`/`restart` CLI is phase P1 = v0.1.0, Linux
(`SUPERVISOR.md:1740`, `:1569-1573`). **So it cannot supervise a site
today**; the answers below are about the design.

| Question | What the design gives (`docs/design/SUPERVISOR.md` at `0b829b4`) | For a site's PostgreSQL + operator |
|---|---|---|
| Start order | `require` / `want` / `order` edges; `require` also means "A fails if B fails", `want` does not; cycles refused (`:451-457`, `:471`) | `postgresql` → `want` → `operator`: PostgreSQL starts after the operator settles, and an operator crash does not stop PostgreSQL. **Never** `operator require postgresql`: it would drag the voter down with every PostgreSQL stop (inference from `:454`). |
| Restart, backoff | `restart.on` ∈ never/on-failure/always (`:639-645`); Backoff delay `min(initial·factor^(n−1), max)` (`:669-670`, `fsm/types.go:253`); intensity per service and per instance, OTP-style; a `terminal` service failing, or instance overflow, puts the **whole instance** in Quiescing and exits (`:695-700`) | Covers PostgreSQL crash loops. PostgreSQL must not be `terminal`, and instance intensity must be set so a flapping PostgreSQL cannot quiesce the instance and take the voter with it (inference from `:696`). |
| Health | readiness by inherited fd, `sd_notify` (main-pid check), polled probe, or exit for oneshots (`:1212-1231`); liveness by watchdog or probe, not cascading (`:1246-1253`); `/v1/health` (`:1256-1258`) | Readiness by probe (`pg_isready`-style exec) works for any PostgreSQL build; `sd_notify` needs a PostgreSQL built with systemd support (not verified for Debian's). The probe sees liveness only, never role. |
| Demote → restart | No notion of a role or of a per-start argument. The API and CLI offer `start`, `stop`, `restart` (`:1570`) | The operator writes `standby.signal` itself, then calls `svd restart postgresql`; the operator needs an API grant for that service (§8.2 of [S1]). Workable, all role logic stays in the operator. |
| `pg_rewind`, re-clone | `kind = oneshot`, Done on a natural exit 0 (`:638`, `:674`); the "oneshot obligation": a stopped oneshot is re-run, so it "must tolerate being run again" (`:656`) | Both fit as oneshots the operator starts before restarting PostgreSQL. A re-clone into a half-filled data directory must therefore clean up first; writing it re-runnable is ours. |
| Supervisor restarts | "children never outlive svd", except Leaked trees (and a macOS escape) (`:1287-1291`); trees are cgroups on Linux (`:1276`) | **A restart or upgrade of `svd` stops PostgreSQL and the operator together**: the site loses its database and its vote at once, the very coupling §5.5 rejects for the postmaster, one level up. |
| Under systemd | mode B: `Type=notify`, `Delegate=yes`; svd moves into a sub-cgroup (`:1309-1313`) | On the Debian VMs it would run as one systemd unit. |

**Library or service.** Failure modes compared (inference):
- *Operator embeds a supervisor library and owns the `postgres` child*: any
  operator restart (crash, upgrade) kills PostgreSQL, because the child dies
  or is orphaned with its parent. A voter restart becomes a database
  restart. Rejected: it inverts the requirement that the voter outlive
  PostgreSQL, not the other way round. (The fleet's go-proc/supervisor and
  go-proc/respawn libraries, extracted from weft, untagged, were not read
  for this section.)
- *Operator and PostgreSQL as two services of `svd`*: an operator crash
  leaves PostgreSQL running (with `want`); a PostgreSQL crash leaves the
  operator voting. An `svd` restart stops both [S1 `:1287-1291`]. Upgrades
  of `svd` must then be scheduled like a site failover.
- *Operator and PostgreSQL as two systemd units* (today's Debian): the same
  independence, and no third process whose restart stops both (inference;
  how systemd re-executes itself on upgrade was not read). `Restart=`, `After=`/`Wants=`, `Type=notify` and oneshot units cover the
  table above for these two processes (systemd behaviour as documented in
  [S1]'s own citations, `:464`, `:1310`; systemd's manual was not reopened
  here).

**Single package.** `svd` is a supervisor, not a packager: it does not build
or ship a `.deb`. "One package, one service per site" would be a `.deb`
holding `svd`, the operator, the HCL recipes and one systemd unit for `svd`
(mode B). Inference: on Debian this replaces two systemd units with one unit
plus a second supervisor inside it, and adds the `svd`-restart coupling
above. go-zpkg/zpkx's `zpks` is the other fleet supervisor; it was not read
for this section.

**Verdict: open.** For the production Debian VMs, two systemd units
(operator; PostgreSQL with `Wants=`/`After=` the operator) give every
property the table needs without the restart coupling. `svd` becomes the
candidate where there is no systemd (containers, mode C; FreeBSD; macOS
test sites) once P1 ships. What would settle it: P1 released, then item 11's
partition tests run once under systemd and once under `svd`, counting votes
lost per supervisor restart.

**Missing for this use** (requests for the go-supervise session; nothing
filed):
1. A runtime: P1 (`run`, `start`, `restart`, cgroup trees, API) is not
   implemented at `0b829b4`.
2. A way to restart or upgrade `svd` without stopping its trees (re-adopt
   running cgroups after an `exec` of the new binary), or a per-service
   "survives the supervisor" flag; the design states the opposite
   (`:1287-1291`).
3. Persistent holds: whether a `stop` (goal = down) set by the operator to
   fence PostgreSQL survives an `svd` restart is not stated in the sections
   read (§2.3 holders was not read); a fenced PostgreSQL must not come back
   up because `svd` restarted.
4. Debian packaging of `svd` itself (a `.deb` with its mode-B unit).
5. A tagged release, so a site can pin it.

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
  today, behind Caddy 2.11.9 on one host). **Baseline: DNS** (available): one
  A/AAAA record per site's front, short TTL, and a health-driven update that
  withdraws a site whose bridge `/healthz` fails. Clients and resolvers cache,
  so a site loss costs up to one TTL for some users; a browser's retry on
  another address often hides it. **Optional improvement: anycast** (maybe
  possible): the same address announced from every site, withdrawn by the
  site's router when its health check fails; failover is then a routing
  convergence, not a cache expiry. Either works because bridge nodes are
  stateless; neither needs failover logic in a proxy.
- **TLS/ACME**: Caddy obtains the certificate today. Per site, each Caddy can
  run ACME on its own (HTTP-01 fails on the site DNS does not point at; use
  TLS-ALPN-01/DNS-01, or a shared Caddy storage backend), or one certificate is
  distributed. Open: which CA/DNS access the sites have.
- **SAML**: one entityID, one signing/encryption key on every site, ACS URL on
  the shared hostname (one ACS in the RENATER metadata). Replay protection per
  SAML profiles §4.1.4.5 ("maintaining the set of used ID values for the
  length of time for which the assertion would be considered valid") must be
  global — this is what option A's insert-if-absent gives.
- **One entityID, one ACS — does the federation accept it?** What the SAML
  specification says (opened): `entityID` "Specifies the unique identifier of
  the SAML entity whose metadata is described" (metadata §2.3.2); an
  `<SPSSODescriptor>` carries `<AssertionConsumerService>` "[One or More]"
  indexed endpoints (§2.4.4). An entity is a logical service, not a host: the
  IdP posts to the ACS URL and cannot see how many servers answer it. Since
  every node serves the same hostname, the metadata does not change at all
  for HA: one entityID, one ACS URL, one key, exactly what is registered
  today. Every node must hold the same SP private key (to decrypt
  assertions) and the same metadata. What RENATER requires (not verified):
  `services.renater.fr/federation/…` answered HTTP 403 to an unauthenticated
  fetch and `federation.renater.fr/registry` did not resolve from here, so
  RENATER's own rules were NOT read. A third-party guide (LemonLDAP::NG,
  "Connect to Renater Federation") says registration is done in the registry
  and that RENATER does not allow the same entityID for an SP and an IdP —
  which does not concern us. Conclusion: no metadata change is needed by the
  spec; an operator logged in to the RENATER registry should confirm that a
  multi-site deployment under one registered entity needs no declaration.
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

## 7. The services sharing the host today

Read over ssh, read-only, on the production host (`systemctl cat`, the
Caddyfile, `ls`): the same Caddy fronts turnd, Forgejo, gitcorsproxy and the
ccdps landing page; a local PostgreSQL 17 (`postgresql@17-main`) runs there,
and `forgejo.service` is ordered `After=postgresql.service`. Each must either
move with the bridge (fail over with it) or become HA itself.

### 7.1 turnd (go-turn/turn)

State: secrets in `/etc/turnd/` (OIDC client secret, session key, TURN
secret; files, rotatable by repeating the flag — README); refresh tokens in
memory, "lost on a restart: everybody signs in again once" (README); room and
rendezvous state and TURN relay allocations in process (the README does not
say otherwise); `--relay-ip 157.136.250.7`, a per-host public address. No
state directory (`/var/lib/turnd` does not exist).
Verdict: **HA-able as N independent instances**, not as a cluster. TURN
credentials are HMAC over a shared secret and sessions are signed, so any
instance with the same secret files accepts them. A TURN allocation is tied
to one relay IP and cannot move; a lost site drops its relayed calls, the
clients re-allocate elsewhere (WebRTC ICE restart). Rooms must be on one
instance per room: either route the rendezvous to one site at a time (DNS,
active/standby) or teach turnd a shared room store. Recommendation: one turnd
per site with its own relay IP, same secret files from config management,
`turn.`/`collab.` names in DNS like the bridge; the rendezvous stays
active/standby until turnd has a shared store (a turnd change, for its
session).

### 7.2 Forgejo

State: git repositories, attachments and LFS on local disk
(`WorkingDirectory=/var/lib/forgejo`; the cheat sheet's
`[repository] ROOT` defaults under the app data path), its database on the
local PostgreSQL, and a queue of type `level` by default (LevelDB, local).
The cheat sheet's only HA mention is `[database] HOST_PRIMARY`/`HOST_REPLICA`
"for high availability setups which use a primary/secondary architecture";
it documents no multi-instance Forgejo.
Verdict: **move with the bridge, active/passive.** Its database moves into the
same weft-ha-postgresql cluster (another database, RPO 0); its data directory
needs block- or filesystem-level replication to the standby sites (inference:
not studied here; the choice belongs to whoever runs Forgejo), and one
Forgejo runs at a time, started by the failover. Active-active Forgejo would
need shared repository storage and a shared queue (redis), which this design
does not attempt.

### 7.3 ccdps landing page and gitcorsproxy

ccdps: static files built by Hugo, installed in `/var/www/ccdps`. No state:
**HA-able trivially** — install the same build on every site's Caddy.
gitcorsproxy: a stateless relay to github.com (its unit has `DynamicUser=yes`
and no state directory; rate limit per IP in memory, so N sites give N× the
budget, as for the bridge's throttles). **HA-able**: run one per site.

### 7.4 Caddy

Each site runs its own Caddy (with caddy-l4 for TURN over 443) and holds the
certificates for the shared names: ACME per site with TLS-ALPN-01 or DNS-01,
or a shared certificate storage. Caddy routes to local upstreams only; it
does no database failover.

## 8. Parameters: answered and open

Answered by the user (2026-12-04):

1. Sites: **3 data sites** (decision): Plateau de Saclay, Gennevilliers and
   Lognes (the last two are l'UNIF datacenters).
2. Links: the three datacenters are directly linked — Saclay, Gennevilliers
   and Lognes over 400Gb links operated by l'UNIF (user, 2026-12-04).
   **RTTs: not measured** — kept as parameters (§5.2 says which measurement
   settles them).
3. PostgreSQL: does not exist yet for the bridge; it is to be instantiated.
   (A local PostgreSQL 17 on the production host serves Forgejo, §7.)
4. RPO = 0. No loss of data.
5. RENATER, one entityID and one ACS: answered from the spec in §6; the
   registry's own rules are still to be confirmed by an operator.
6. turnd, Forgejo, ccdps: §7.
7. DNS available (baseline); anycast maybe (optional improvement).
8. Topology per site (decision, 19:21): after weft-ha-postgresql v0.6.1,
   PostgreSQL + the weft operator with embedded Raft, no etcd; etcd stays
   until the embedded backend passes the same partition tests (§5.4).
9. A two-site loss stops automatic failover by design (RPO 0), as the
   consensus quorum loss already does (§5.3).

Still open:

- The measured RTTs of the three pairs (§5.2); Gennevilliers–Lognes has no
  estimate at all.
- RTO target (how long a site loss may interrupt logins).
- **Is the bridge PostgreSQL's only client?** If other clients (Forgejo's
  local PostgreSQL is a separate instance, §7) connect to the HA cluster, any
  of them can lower `synchronous_commit` for its own commits, outside the
  RPO-0 contract (§5.3). Undecided by the user.
- Production config (`/etc/authn-bridge*`, `/var/lib/authn-bridge`) was not
  readable by the read-only account, so which features are enabled there
  (`client_registration`, certificates, local accounts) is unverified.

## 9. Implementation plan (numbered PRs, go-authn/bridge unless stated)

Each bridge PR turns one `TestHATwoNodes*` from expected-fail into a normal
test (drop its `HA_DESIGN_EXPECT_FAIL` gate) and stays correct on SQLite.

1. **State store interface + PostgreSQL driver.** `bridge_state` behind an
   interface with SQLite and PostgreSQL (pgx v5) implementations; DSN with
   multi-host `target_session_attrs=read-write`, connection max lifetime,
   SQLSTATE 25006 = drop the connection. Single statement upserts (cuts the
   §4 counts). Two-node test harness on PostgreSQL in CI.
2. **Atomic single use.** `putNew` = insert-if-absent, `take` = delete
   returning; SAML assertion IDs, used logins, RFC 7523 JTIs, authorization
   codes. Turns on the SAML-replay and code-on-the-other-node tests.
3. **Refresh rotation in one transaction** with reuse → family revocation;
   issued tokens and revocation read from the DB. Turns on the refresh-reuse,
   revocation and token-issued-elsewhere tests.
4. **Remaining memory TTL stores to the DB**: device and user codes and
   attempts, passkey ceremonies, account sessions, client-gate actions,
   clientseen pending, SSF verify state.
5. **Files to the DB**: disabled list, certificate store (KRL/CRL number
   from a sequence, serial uniqueness by a unique key), registry (file
   becomes an export), local-account invitations.
6. **Lease for jobs only**: a second node starts and serves; the lease
   elects the single runner of registry export and SSF delivery.
7. **Config-consistency check**: hash of security-relevant config compared
   across nodes through the DB; refuse to serve on mismatch.
8. **Throttles**: DB-backed counters, or N× documented and accepted.
9. **Docs**: `docs/install.md` HA section, README, landing page and docs site.
10. **DONE (weft-ha-postgresql v0.6.1, `fcd1c47`): promote only the most
    advanced sync standby** (openweft; §5.3): PRs #13 #14 #16 #17 #18 #19.
    Durable sync key, flush LSN, (timeline, LSN) comparison, old leader
    fenced first, strict empty set, server-wide `synchronous_commit`
    enforcement, TTL 20 s. The chaos test (kill a site, partition a site,
    slow a standby's replay, lose two sites) is not part of this claim: not
    verified here.
11. **weft-ha-postgresql: embedded Raft DCS** (openweft, after v0.6.1; pending:
    weft PR #15 got a DEFECT review and is being revised;
    §5.4): a Raft backend inside the operator behind `internal/dcs`
    (`go.etcd.io/raft`, or `go-raftkit/raftkit` after its state is
    assessed); the same partition tests as the etcd backend; etcd stays an
    option until the embedded backend passes them.
12. **Deployment** (infrastructure, not this repository): 3 sites ×
    (PostgreSQL + weft operator, bridge, Caddy), plus one etcd member per
    site until item 11 passes its partition tests; DNS records with
    health-driven withdrawal, RTT and commit-latency measurement of §5.2
    before go-live; then turnd per site and Forgejo active/passive (§7).
13. **RPO-0 contract on the bridge side** (go-authn/bridge, depends on item
    1): (a) on every PostgreSQL connection, `SHOW synchronous_commit` must be
    `on` or `remote_apply`, else the connection is refused; (b) a test
    asserting the bridge never lowers `synchronous_commit` (no `SET`, `SET
    LOCAL` or `set_config` of it anywhere in the driver); (c) `endedSIDs` (the
    sessions ended by RP-Initiated Logout, per-process memory since #151,
    merged as `d7bba80` in v0.48.0) moves to shared state in PostgreSQL, so
    a logout on one site is enforced on all of them (finding of the security
    review of #151); the multi-site test logs out on node A and expects node
    B to refuse the session.

## 10. Bibliography (opened)

- OASIS, *Profiles for SAML 2.0* (saml-profiles-2.0-os, 2005), §4.1.4.3, §4.1.4.5.
- OASIS, *Metadata for SAML 2.0* (saml-metadata-2.0-os, 2005), §2.3.2, §2.4.4.
- LemonLDAP::NG documentation, *Connect to Renater Federation*.
- go-turn/turn README.
- Forgejo documentation, *Configuration Cheat Sheet* (first 100 000 characters).
- Not readable from here: RENATER `services.renater.fr` federation pages (HTTP 403),
  `federation.renater.fr/registry` (does not resolve).
- RFC 9700, *OAuth 2.0 Security Best Current Practice*, §4.2.4, §4.14.2.
- PostgreSQL documentation, §26.2.8 *Synchronous Replication* (26.2.8–26.2.8.4).
- PostgreSQL documentation, libpq §32.1.1.3, §32.1.2 (multiple hosts, `target_session_attrs`).
- jackc/pgx v5.12.0 source, `pgconn/config.go`.
- Patroni documentation, *Replication modes* (`docs/replication_modes.rst`,
  the `/sync` key; cited via the openweft session).
- openweft/weft-ha-postgresql README at v0.5.0; source at v0.5.0:
  `internal/reconcile/reconcile.go`, `internal/reconcile/most_advanced_test.go`,
  `internal/postgres/postgres.go`.
- openweft/weft-ha-postgresql at v0.6.1 (`fcd1c47`): README and CHANGELOG
  (read through raw.githubusercontent.com; note that the CHANGELOG as read
  lists the TTL change under "Unreleased" and has no v0.6.1 heading). The
  docs page of that tag was not opened.
- openweft/weft-ha-postgresql v0.7.0: the tag and the merge commit of PR #21
  (`7746596`), read with the REST API on 2026-12-06; the scope and the limits
  of v0.7.0 are taken from go-supervise/supervisor#10 §12, at head `baaf6c4`.
- PostgreSQL 17 documentation, §19.5.1 (`synchronous_commit`: values,
  per-transaction behaviour) and §26.2.8 (`ANY`/`FIRST`, per-user and
  per-transaction durability levels), re-read 2026-12-05.
- mholt/caddy-l4 pull request #423 and `compare/v0.1.3...f1465b9`.
- DataDog/pg-proxy README.

## 11. Appendix: consensus bibliography (opened 2026-12-04)

Consensus algorithm
- [O1] D. Ongaro, J. Ousterhout, *In Search of an Understandable Consensus
  Algorithm (Extended Version)*, USENIX ATC 2014,
  https://raft.github.io/raft.pdf (PDF opened 2026-12-04). Sections read:
  §5.2 Leader election (Election Safety, randomized 150–300 ms timeouts);
  §5.4.1 Election restriction; §5.4.2 committing entries from previous
  terms; §5.4.3 Safety argument (Leader Completeness, by contradiction);
  §5.6 Timing and availability; §6 Cluster membership changes (joint
  consensus, non-voting new members, leader step-down, removed servers
  ignoring RequestVote within the minimum election timeout); §8 Client
  interaction (read-only requests, lease relies on bounded clock skew).
- [O2] D. Ongaro, *Consensus: Bridging Theory and Practice*, PhD
  dissertation, Stanford, 2014, https://github.com/ongardie/dissertation
  (`online.pdf` opened 2026-12-04; book page numbers). Read: table of
  contents; §4.2.3 (pp.40–41: disruptive servers, Pre-Vote first sketched
  and found insufficient against them);
  §6.2 *Routing requests to the leader* (pp.68–69: leader step-down without
  a majority heartbeat round, the mechanism etcd names CheckQuorum);
  end of §9.4, §9.5, §9.6 (pp.136–137: WAN timeouts, Pre-Vote algorithm and
  recommendation). Not read: the rest of chapter 4 (§4.2.2, §4.3 joint
  consensus; the paper's §6 was read instead), §3.10 leadership transfer,
  §6.4 read-only queries.

Independent testing
- Jepsen, *etcd 3.4.3* (K. Kingsbury, 2020-01-30),
  https://jepsen.io/analyses/etcd-3.4.3: "nothing but strict-serializable
  consistency for reads, writes, and even multi-key transactions" under
  pauses, crashes, clock skew, partitions and membership changes; but "etcd
  locks are fundamentally unsafe" — use fencing tokens.
- K. Kingsbury, *Call me maybe: etcd and Consul* (2014-06-09),
  https://aphyr.com/posts/316-call-me-maybe-etcd-and-consul: stale
  "consistent" reads in both etcd and Consul at the time (versions not
  stated). No Jepsen analysis of hashicorp/raft on its own was opened.

PostgreSQL synchronous replication
- `synchronous_standby_names`, `FIRST` vs `ANY` (quorum: "at least
  num_sync listed standbys"), empty = "synchronous replication is not
  enabled" — https://www.postgresql.org/docs/current/runtime-config-replication.html
- `synchronous_commit = on` waits until the standby has "received the
  commit record of the transaction and flushed it to durable storage";
  `remote_apply` waits for replay —
  https://www.postgresql.org/docs/current/runtime-config-wal.html

Patroni
- *Replication modes*, https://patroni.readthedocs.io/en/latest/replication_modes.html:
  the `/sync` key — "A node that is not the leader or current synchronous
  standby is not allowed to promote itself automatically";
  `synchronous_mode_strict` blocks writes instead of turning sync off.

§5.5 sources
- [B1] Postgres Pro Enterprise 18, *BiHA architecture*,
  https://postgrespro.com/docs/enterprise/18/biha-architecture
- [B2] Postgres Pro Enterprise 18, *BiHA administration* §27.3.3–27.3.12,
  https://postgrespro.com/docs/enterprise/18/biha-administration
- [R1] pg_replica 0.7.2 README, https://pgxn.org/dist/pg_replica/0.7.2/README.html
- [R2] pg_replica 0.4.0 `docs/ARCHITECTURE.md`,
  https://docs.rs/crate/pg_replica/0.4.0/source/docs/ARCHITECTURE.md
- [R3] https://github.com/hyperiondb/hyperiondb (licence, commits, "Gotchas")
- [P1] https://github.com/pgelephant/pgraft (README)
- [P2] https://pgelephant.github.io/pgraft
- [P3] https://github.com/pgelephant/pgraft/commits/main
- [P4] https://pgelephant.github.io/pgraft/concepts/architecture/
- [P5] pgraft source at commit `bc816afee21018a6836356fcc8d2cbf44753be54`
  (main head on 2026-12-04, read through the GitHub contents API):
  `Makefile`, `src/pgraft.c`, `src/pgraft_go.c`, `src/pgraft_go.go`,
  `src/pgraft_apply.c`, `src/pgraft_sql.c`, `src/pgraft_core.c`,
  `src/pgraft_state.c`, `docs/concepts/split-brain.md`.

§5.6 sources
- [S1] go-supervise/supervisor at commit
  `0b829b48b05da82a6112367bd07c94227add2fa0` (main head on 2026-12-04, no
  tags, read through the GitHub contents API): `README.md`, `doc.go`,
  `cmd/svd/main.go`, `schema.go`, `fsm/types.go`, and
  `docs/design/SUPERVISOR.md` (draft 17) §0 header, §2.1–2.2, §3.2 (lines
  636–675), §3.3 (689–713), §4, §5, §8.3, §11. Not read: §1, §2.3–2.4,
  §3.4–3.8, §6–7, §9–10, §12–13, the reviews and bibliographies beside it,
  `compile.go`, `fsm/step.go`, `fsm/tables.go`, `internal/`.
- [A1] pg_auto_failover *Architecture*,
  https://pg-auto-failover.readthedocs.io/en/main/architecture.html
- [G1] PostgreSQL, *Background Worker Processes*,
  https://www.postgresql.org/docs/current/bgworker.html
- [G2] PostgreSQL, `restart_after_crash`,
  https://www.postgresql.org/docs/current/runtime-config-error-handling.html
- [F1] FerretDB talk (Speaker Deck user `aleksi`), *Using PostgreSQL's background worker
  processes for fun and profit*,
  https://speakerdeck.com/aleksi/using-postgresqls-background-worker-processes-for-fun-and-profit
- [F2] https://github.com/mkabilov/bgworker
- hashicorp/raft README.
