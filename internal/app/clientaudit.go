// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Client registration step 6 part (b) (design 6.4 and 6.5): what every mutation
// of the registry leaves behind. An audit row per mutation, chained by MAC; a
// rate limit that survives a restart; a notice to the other administrators.

const (
	clientAuditLabel = "go-authn bridge client audit v1"
	// clientAuditKind holds the chain, clientAuditSeenKind the sequence number
	// each administrator has been shown, ratelimitKind the mutations of each
	// administrator in the last hour.
	clientAuditKind     = "client_audit"
	clientAuditSeenKind = "client_audit_seen"
	ratelimitKind       = "ratelimit"
	clientAuditV        = 1
	// clientAuditHeadKind holds the anchor of the chain: one MAC'd row, written in
	// the same transaction as each audit row, that says where the chain begins and
	// ends, so that rows deleted at either end, or all of them, are seen.
	clientAuditHeadKind = "client_audit_head"
	auditHeadKey        = "head"
	// maxAuditShown is how many rows of one client's history the page shows.
	maxAuditShown = 50
)

// maxAuditRows bounds the chain: beyond it the oldest row is dropped, and the
// anchor says which one is now the oldest. A variable so that a test can lower it.
var maxAuditRows = 5000

// clientMutationsPerHour is the most client mutations one administrator may
// make in an hour (design 6.4); a variable so that a test can lower it.
var clientMutationsPerHour = 20

// clientNotifyWait is how long a mutation waits for the notices to the other
// administrators before it says they could not be told.
var clientNotifyWait = 10 * time.Second

// auditRow is one stored audit row. Its MAC is the last member, and covers Prev,
// the MAC of the row before: a deleted, inserted or changed row breaks the chain.
// The secret of a client, and its hash, never appear in it.
type auditRow struct {
	V          int    `json:"v"`
	Seq        uint64 `json:"seq"`
	At         int64  `json:"at"`
	Admin      string `json:"admin"`
	Action     string `json:"action"`
	Client     string `json:"client,omitempty"`
	Name       string `json:"name,omitempty"`
	Scopes     string `json:"scopes,omitempty"`
	Credential string `json:"credential"`
	AAGUID     string `json:"aaguid"`
	Addr       string `json:"addr"`
	// Generation is the registry's generation after the mutation: a counter, which
	// a row's fingerprint is not (a disable then an enable within one second give
	// the same fingerprint). Digest is the digest of what the administrator
	// confirmed, parameters included.
	Generation uint64 `json:"generation"`
	Digest     string `json:"digest"`
	Prev       string `json:"prev"`
	MAC        string `json:"mac"`
}

// auditEntry is a row as read, with what is wrong with it ("" when nothing).
type auditEntry struct {
	auditRow
	Broken string
}

// auditHead is the anchor: where the chain begins (First) and where it ends (Seq
// and Last, the MAC of the newest row). It is MAC'd under its own kind and key,
// and written in the same transaction as the row that moves it, so a row deleted
// at either end, or the whole chain, disagrees with it.
type auditHead struct {
	V     int    `json:"v"`
	First uint64 `json:"first"`
	Seq   uint64 `json:"seq"`
	Last  string `json:"last"`
	MAC   string `json:"mac"`
}

type clientAudit struct {
	mu  sync.Mutex
	key []byte
	p   *persister
	now func() time.Time
	// lease is the lease the writes are fenced by (nil: none, or not held).
	lease func() *lease
	// gen is the registry's current generation (nil: not bound to a registry). The
	// chain's tail is bound to it: a row records the generation its change produced,
	// so a chain that ends below the registry's generation lost its newest records,
	// or a change was made without one.
	gen func() uint64
	// busy counts the gated changes between their check and their record: the
	// registry is then ahead of the chain for a moment, which is not a fault.
	busy atomic.Int32
	// high is the newest anchor this process has verified or written: an anchor
	// behind it is a replay (the registry generation cannot see a replay of
	// records of changes that left the registry as it was).
	high uint64
}

func auditSeqKey(seq uint64) string { return fmt.Sprintf("%020d", seq) }

// chainLocked returns the chain in order, each row checked: its MAC, its place,
// the MAC it chains to, and the anchor. problem is what is wrong with the chain as
// a whole ("" when nothing); a row's place is its key, never what its text says.
//
// checkGen asks for the tail to be compared with the registry's generation: append
// does not ask, because the change it records has already moved the registry.
func (a *clientAudit) chainLocked(checkGen bool) (out []auditEntry, problem string, err error) {
	rows, _, err := a.p.load(clientAuditKind, a.now())
	if err != nil {
		return nil, "", err
	}
	heads, _, err := a.p.load(clientAuditHeadKind, a.now())
	if err != nil {
		return nil, "", err
	}
	var head *auditHead
	if raw, ok := heads[auditHeadKey]; ok {
		h := &auditHead{}
		switch {
		case verifyRow(a.key, clientAuditHeadKind, auditHeadKey, raw) != nil:
			problem = "the anchor of the audit chain does not match its MAC"
		case json.Unmarshal(raw, h) != nil || h.First == 0 || h.Seq < h.First:
			problem = "the anchor of the audit chain is not readable"
		case h.Seq < a.high:
			problem = "the anchor of the audit chain is older than one seen before: an earlier copy was put back"
		default:
			head = h
			a.high = h.Seq
		}
	}
	keys := make([]string, 0, len(rows))
	for k := range rows {
		n, perr := strconv.ParseUint(k, 10, 64)
		if head != nil && perr == nil && n < head.First {
			continue // pruned, and not yet deleted
		}
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if head == nil && problem == "" && len(keys) > 0 {
		problem = "the audit chain has no anchor: it was removed"
	}
	if head != nil && len(keys) == 0 {
		problem = "every record of the audit chain is missing"
	}
	// A registry past generation 0 has had changes, each of which leaves a record
	// and an anchor: neither is a chain that was removed, not one that never began.
	// A registry that predates the audit starts its chain by an explicit, signed
	// genesis record (`clients audit-start`), never by itself.
	if checkGen && head == nil && problem == "" && len(keys) == 0 && a.gen != nil && a.busy.Load() == 0 && a.gen() > 0 {
		problem = "the registry has changed but the audit chain is empty and has no anchor: it was removed, or it was never started (`authn-bridge clients audit-start`)"
	}
	out = make([]auditEntry, 0, len(keys))
	prevMAC, prevSeq := "", uint64(0)
	for i, k := range keys {
		e := auditEntry{}
		raw := rows[k]
		place, perr := strconv.ParseUint(k, 10, 64)
		switch {
		case verifyRow(a.key, clientAuditKind, k, raw) != nil:
			e.Broken = "the MAC of this record does not match"
			_ = json.Unmarshal(raw, &e.auditRow)
		case json.Unmarshal(raw, &e.auditRow) != nil || e.Seq == 0 || auditSeqKey(e.Seq) != k:
			e.Broken = "this record is not where it says it is"
		case i > 0 && e.Seq != prevSeq+1:
			e.Broken = "records are missing before this one"
		case i > 0 && e.Prev != prevMAC:
			e.Broken = "this record does not follow the one before it"
		case i == 0 && head != nil && e.Seq != head.First:
			e.Broken = "records are missing before this one"
		case i == 0 && e.Seq == 1 && e.Prev != "":
			e.Broken = "this record does not follow the one before it"
		}
		if perr == nil {
			e.Seq = place // never the number the text claims
		} else {
			e.Seq = 0 // a key that is no number gives the text no number to claim
		}
		prevMAC, prevSeq = e.MAC, e.Seq
		out = append(out, e)
	}
	if head != nil && len(out) > 0 && problem == "" {
		if last := out[len(out)-1]; last.Seq != head.Seq || last.MAC != head.Last {
			problem = "records are missing at the end of the audit chain"
		}
	}
	// The tail against the registry: the newest sound row says which generation of
	// the registry it produced, and the registry is not allowed to be past it.
	if checkGen && head != nil && problem == "" && a.gen != nil && a.busy.Load() == 0 {
		var newest uint64
		for _, e := range out {
			if e.Broken == "" {
				newest = max(newest, e.Generation)
			}
		}
		if cur := a.gen(); cur > newest {
			problem = "the registry has changed since the newest record of the audit chain: records are missing at its end, or a change was made without one"
		}
	}
	return out, problem, nil
}

// readLocked is the chain for the page: when the chain as a whole is wrong, a last
// entry says so.
func (a *clientAudit) readLocked() ([]auditEntry, error) {
	es, problem, err := a.chainLocked(true)
	if err != nil {
		return nil, err
	}
	if problem != "" {
		es = append(es, auditEntry{Broken: problem})
	}
	return es, nil
}

func (a *clientAudit) entries() ([]auditEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.readLocked()
}

// errAuditChain is what a chain that cannot be extended answers: it is never
// repaired by writing over it.
var errAuditChain = errors.New("the audit log cannot be extended: its chain is damaged")

func (a *clientAudit) extendableLocked(checkGen bool) ([]auditEntry, error) {
	have, problem, err := a.chainLocked(checkGen)
	if err != nil {
		return nil, err
	}
	if problem != "" {
		return nil, fmt.Errorf("%w: %s", errAuditChain, problem)
	}
	for _, e := range have {
		if e.Broken != "" {
			return nil, fmt.Errorf("%w: record %d: %s", errAuditChain, e.Seq, e.Broken)
		}
	}
	return have, nil
}

// writable says whether the chain can take one more row; a mutation asks before
// it runs, so that it never stands without its record.
func (a *clientAudit) writable() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err := a.extendableLocked(true)
	return err
}

// append stores row at the end of the chain, and moves the anchor, in one
// transaction. A chain with anything wrong is refused, never written over.
func (a *clientAudit) append(row *auditRow) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.appendLocked(row, false)
}

// startChain writes the genesis record of a registry that has none: only on a
// chain with no anchor and no record at all. The record carries the registry's
// generation, signed, so that the chain begins there on purpose; an operator
// runs it once, offline, for a registry that predates the audit. The newest
// anchor this process remembers is forgotten: it is the operator's act.
func (a *clientAudit) startChain(row *auditRow) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	rows, _, err := a.p.load(clientAuditKind, a.now())
	if err != nil {
		return err
	}
	heads, _, err := a.p.load(clientAuditHeadKind, a.now())
	if err != nil {
		return err
	}
	if len(rows) > 0 || len(heads) > 0 {
		return errors.New("the audit chain already exists (or its remains do): it is not started again")
	}
	// The marks of what administrators were shown belong to the old chain.
	marks, _, err := a.p.load(clientAuditSeenKind, a.now())
	if err != nil {
		return err
	}
	for k := range marks {
		a.p.del(clientAuditSeenKind, k)
	}
	a.high = 0
	return a.appendLocked(row, true)
}

func (a *clientAudit) appendLocked(row *auditRow, genesis bool) error {
	have, err := a.extendableLocked(false)
	if err != nil {
		return err
	}
	if genesis && len(have) != 0 {
		return errors.New("the audit chain already exists: it is not started again")
	}
	n := len(have)
	if !genesis && n == 0 && a.high > 0 {
		// This process has seen records of this chain, and none remain: it was
		// removed between the gate's check and this write. It is not started here
		// by accident, only by an operator (audit-start). The registry's
		// generation is not compared: concurrent first changes move it ahead of
		// the chain legitimately.
		return errors.New("the registry has changed but the audit chain is empty: it is started only by `authn-bridge clients audit-start`")
	}
	row.V, row.Seq, row.At, row.Prev = clientAuditV, 1, a.now().Unix(), ""
	first := uint64(1)
	if n > 0 {
		last := have[n-1]
		if last.Seq == ^uint64(0) {
			return errors.New("the audit sequence is exhausted")
		}
		row.Seq, row.Prev = last.Seq+1, last.MAC
		first = have[0].Seq
		if n >= maxAuditRows && n >= 2 {
			first = have[1].Seq
		} else if n >= maxAuditRows {
			first = row.Seq // a bound of one: only the new row stays
		}
	}
	key := auditSeqKey(row.Seq)
	raw, mac, err := signRowMAC(a.key, clientAuditKind, key, row, func(m string) { row.MAC = m })
	if err != nil {
		return err
	}
	h := &auditHead{V: clientAuditV, First: first, Seq: row.Seq, Last: mac}
	hraw, err := signRow(a.key, clientAuditHeadKind, auditHeadKey, h, func(m string) { h.MAC = m })
	if err != nil {
		return err
	}
	if f := a.p.fail; f != nil {
		for _, kk := range [][2]string{{clientAuditKind, key}, {clientAuditHeadKind, auditHeadKey}} {
			if err := f(kk[0], kk[1]); err != nil {
				return err
			}
		}
	}
	var l *lease
	if a.lease != nil {
		l = a.lease()
	}
	if err := a.p.putManyFenced([]rowPut{
		{clientAuditKind, key, raw, registryExpiry},
		{clientAuditHeadKind, auditHeadKey, hraw, registryExpiry},
	}, l); err != nil {
		return err
	}
	a.high = max(a.high, row.Seq)
	if n > 0 && n >= maxAuditRows {
		a.p.del(clientAuditKind, auditSeqKey(have[0].Seq))
	}
	return nil
}

func hashedAdmin(admin string) string {
	h := sha256.Sum256([]byte(admin))
	return hex.EncodeToString(h[:16])
}

// errRateLimitUnreadable is the answer when the stored record of an
// administrator's mutations does not decode.
var errRateLimitUnreadable = errors.New("the stored record of the administrator's changes does not decode")

// recentLocked is the times, within the last hour, of the administrator's
// mutations.
func (a *clientAudit) recentLocked(admin string) ([]int64, error) {
	rows, _, err := a.p.load(ratelimitKind, a.now())
	if err != nil {
		return nil, err
	}
	var all []int64
	if raw, ok := rows["cm-"+hashedAdmin(admin)]; ok {
		if json.Unmarshal(raw, &all) != nil {
			// Unreadable is not empty: reading it as empty would let a
			// corrupted row switch the limit off. The caller refuses.
			return nil, errRateLimitUnreadable
		}
	}
	cut := a.now().Add(-time.Hour).Unix()
	kept := all[:0]
	for _, t := range all {
		if t > cut {
			kept = append(kept, t)
		}
	}
	return kept, nil
}

// over says whether the administrator has made as many mutations in the last hour
// as the limit allows. It records nothing.
func (a *clientAudit) over(admin string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, err := a.recentLocked(admin)
	return len(n) >= clientMutationsPerHour, err
}

// take records one mutation, unless the limit is reached: then it records
// nothing and says false.
func (a *clientAudit) take(admin string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, err := a.recentLocked(admin)
	if err != nil || len(n) >= clientMutationsPerHour {
		return false, err
	}
	n = append(n, a.now().Unix())
	raw, err := marshalRow(n)
	if err != nil {
		return false, err
	}
	return true, a.p.put(ratelimitKind, "cm-"+hashedAdmin(admin), raw, a.now().Add(time.Hour))
}

// seen is the last audit sequence number the administrator was shown.
func (a *clientAudit) seen(admin string) (uint64, error) {
	rows, _, err := a.p.load(clientAuditSeenKind, a.now())
	if err != nil {
		return 0, err
	}
	// A mark that is not ours (its MAC fails, or it is not a mark) shows nothing as
	// seen: the administrator is told of every change again, never of fewer.
	raw := rows[hashedAdmin(admin)]
	if raw == nil || verifyRow(a.key, clientAuditSeenKind, hashedAdmin(admin), raw) != nil {
		return 0, nil
	}
	var m seenMark
	if json.Unmarshal(raw, &m) != nil {
		return 0, nil
	}
	return m.Seq, nil
}

// seenMark is the stored form of what an administrator was shown; it is MAC'd
// like the chain, so that a writer of the store cannot hide changes from them.
type seenMark struct {
	Seq uint64 `json:"seq"`
	MAC string `json:"mac"`
}

func (a *clientAudit) markSeen(admin string, seq uint64) error {
	m := seenMark{Seq: seq}
	raw, err := signRow(a.key, clientAuditSeenKind, hashedAdmin(admin), &m, func(s string) { m.MAC = s })
	if err != nil {
		return err
	}
	return a.p.put(clientAuditSeenKind, hashedAdmin(admin), raw, registryExpiry)
}

// unseen is how many changes by other administrators the administrator has not
// been shown, and the last sequence number.
func (a *clientAudit) unseen(admin string) (n int, last uint64, broken bool, err error) {
	es, err := a.entries()
	if err != nil {
		return 0, 0, false, err
	}
	seen, err := a.seen(admin)
	if err != nil {
		return 0, 0, false, err
	}
	for _, e := range es {
		if e.Broken != "" {
			broken = true
		}
		if e.Seq > last {
			last = e.Seq
		}
		if e.Seq > seen && e.Admin != admin {
			n++
		}
	}
	return n, last, broken, nil
}

// intact says whether the chain reads as sound, for a page that does not count.
func (a *clientAudit) intact() (bool, error) {
	es, err := a.entries()
	if err != nil {
		return false, err
	}
	for _, e := range es {
		if e.Broken != "" {
			return false, nil
		}
	}
	return true, nil
}

// auditCLI is the row an offline command leaves (the registry lease is held, no
// provider runs): who, what, and the generation the change produced.
func (r *clientRegistry) auditCLI(by, action, id, name, scopes string) error {
	_, _, gen := r.describe(id)
	return r.audit.append(&auditRow{Admin: by, Action: action, Client: id, Name: name, Scopes: scopes,
		Credential: "cli", Addr: "cli", Generation: gen})
}

// describe is the name, the scopes and the generation the audit line of a
// mutation of client id carries.
func (r *clientRegistry) describe(id string) (name, scopes string, gen uint64) {
	sn := r.snap.Load()
	name, scopes = describeIn(sn, id)
	return name, scopes, sn.gen
}

// describeBefore is the name and the scopes of client id now; the gate reads it
// before the action runs, so that a row says what was confirmed, and not what an
// action left (a rename would otherwise record the new name).
func (r *clientRegistry) describeBefore(id string) (name, scopes string) {
	return describeIn(r.snap.Load(), id)
}

func describeIn(sn *regSnap, id string) (name, scopes string) {
	if rc, ok := sn.clients[id]; ok && rc.row != nil {
		name = rc.row.Name
		for i, s := range rc.row.Scopes {
			if i > 0 {
				scopes += " "
			}
			scopes += s
		}
	}
	return name, scopes
}

// recordClientChange is what every mutation that ran leaves: the audit row, the
// log line and the notices. It returns what the acting administrator must be
// told did not work, and, apart, the failure to store the audit record: the change
// stands without it, which the caller says as an error.
func (s *server) recordClientChange(in *gatedAction) (warnings []string, auditErr error) {
	_, _, gen := s.clients.describe(in.Client)
	name, scopes := in.preName, in.preScopes
	if name == "" && scopes == "" {
		// A client the action created has no earlier state: what it is now.
		name, scopes, _ = s.clients.describe(in.Client)
	}
	s.logf("account: audit: client: %s %s %s name=%q scopes=%q with credential %s aaguid %s from %s generation %d",
		in.Admin, in.Action, shown(in.Client), name, scopes, in.Credential, in.AAGUID, in.Addr, gen)
	row := &auditRow{Admin: in.Admin, Action: in.Action, Client: in.Client, Name: name, Scopes: scopes,
		Credential: in.Credential, AAGUID: in.AAGUID, Addr: in.Addr, Generation: gen, Digest: in.Digest}
	if err := s.clients.audit.append(row); err != nil {
		s.logf("account: audit: client: the audit record of %s %s %s could not be stored: %v", in.Admin, in.Action, shown(in.Client), err)
		s.counters.inc("bridge_client_audit_failures_total", "")
		auditErr = err
	}
	if n := s.notifyClientChange(in, name, scopes, gen); n > 0 {
		s.counters.inc("bridge_client_notify_failures_total", "")
		s.notifyFailedAt.Store(s.now().Unix())
		warnings = append(warnings, "the other administrators could not be notified")
	}
	return warnings, auditErr
}

// notifyClientChange mails every other administrator one message of its own, and
// waits, for a bounded time, to learn whether it was sent. It returns how many
// could not be told. Without mail there is nothing to send, and nothing failed:
// the banner of the next visit is the notice.
func (s *server) notifyClientChange(in *gatedAction, name, scopes string, gen uint64) int {
	m := s.cfg.Mail
	if m == nil || s.cfg.Local == nil {
		return 0
	}
	now := s.now()
	body := fmt.Sprintf("Administrator %s did %q on the client %s (%q, scopes %q) at %s on %s, from %s, generation %d.\n\nThis message contains no secret and no link to follow on purpose. If this was not expected, tell the other administrators.\n",
		textField(in.Admin), textField(in.Action), textField(shown(in.Client)), textField(name), textField(scopes),
		textField(s.cfg.Issuer), now.UTC().Format("2006-01-02 15:04 MST"), textField(in.Addr), gen)
	var others []string
	for a := range s.cfg.Local.adminSet {
		if a != in.Admin {
			others = append(others, a)
		}
	}
	slices.Sort(others)
	// The notify_to addresses are told too, once each: an address that is also an
	// administrator's is mailed a single time.
	type recipient struct{ who, to string }
	var rcpts []recipient
	told := map[string]bool{}
	for _, a := range others {
		to := s.localMail(a)
		if m, err := mailAddr(to); err == nil {
			told[strings.ToLower(m)] = true
		}
		rcpts = append(rcpts, recipient{"administrator " + a, to})
	}
	if cr := s.cfg.ClientRegistration; cr != nil {
		for _, to := range cr.NotifyTo {
			if k := strings.ToLower(to); !told[k] {
				told[k] = true
				rcpts = append(rcpts, recipient{"notify_to address " + to, to})
			}
		}
	}
	failed := 0
	results := make(chan error, len(rcpts))
	sent := 0
	for _, rc := range rcpts {
		a, to := rc.who, rc.to
		if _, err := mailAddr(to); err != nil {
			s.logf("account: client: %s is UNREACHABLE: no usable mail address, not told of %s %s", a, in.Admin, in.Action)
			failed++
			continue
		}
		msg, err := buildMessage(m.From, to, "Client change at "+textField(s.cfg.Issuer), now, body)
		if err != nil {
			s.logf("account: client: notice to %s: %v", a, err)
			failed++
			continue
		}
		sent++
		s.notifyWG.Add(1)
		go func() {
			defer s.notifyWG.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			err := m.send(ctx, s.mailTLS, to, msg)
			if err != nil {
				s.logf("account: client: notice to %s failed: %v", a, err)
			}
			results <- err
		}()
	}
	timer := time.NewTimer(clientNotifyWait)
	defer timer.Stop()
	for i := 0; i < sent; i++ {
		select {
		case err := <-results:
			if err != nil {
				failed++
			}
		case <-timer.C:
			s.logf("account: client: %d notice(s) not confirmed within %s", sent-i, clientNotifyWait)
			return failed + sent - i
		}
	}
	return failed
}
