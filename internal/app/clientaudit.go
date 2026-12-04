// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"sync"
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
	// maxAuditRows bounds the chain: beyond it the oldest row is dropped, and the
	// chain is checked from the oldest one kept.
	maxAuditRows = 5000
	// maxAuditShown is how many rows of one client's history the page shows.
	maxAuditShown = 50
)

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

type clientAudit struct {
	mu  sync.Mutex
	key []byte
	p   *persister
	now func() time.Time
}

func auditSeqKey(seq uint64) string { return fmt.Sprintf("%020d", seq) }

// readLocked returns the chain in order, each row checked: its MAC, its place,
// and the MAC it chains to.
func (a *clientAudit) readLocked() ([]auditEntry, error) {
	rows, _, err := a.p.load(clientAuditKind, a.now())
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]auditEntry, 0, len(keys))
	prevMAC, prevSeq := "", uint64(0)
	for i, k := range keys {
		e := auditEntry{}
		raw := rows[k]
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
		}
		if e.Seq == 0 {
			if n, err := strconv.ParseUint(k, 10, 64); err == nil {
				e.Seq = n
			}
		}
		prevMAC, prevSeq = e.MAC, e.Seq
		out = append(out, e)
	}
	return out, nil
}

func (a *clientAudit) entries() ([]auditEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.readLocked()
}

// append stores row at the end of the chain.
func (a *clientAudit) append(row *auditRow) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	have, err := a.readLocked()
	if err != nil {
		return err
	}
	row.V, row.Seq, row.At, row.Prev = clientAuditV, 1, a.now().Unix(), ""
	if n := len(have); n > 0 {
		row.Seq, row.Prev = have[n-1].Seq+1, have[n-1].MAC
	}
	key := auditSeqKey(row.Seq)
	raw, err := signRow(a.key, clientAuditKind, key, row, func(m string) { row.MAC = m })
	if err != nil {
		return err
	}
	if err := a.p.put(clientAuditKind, key, raw, registryExpiry); err != nil {
		return err
	}
	if len(have) >= maxAuditRows {
		a.p.del(clientAuditKind, auditSeqKey(have[0].Seq))
	}
	return nil
}

func hashedAdmin(admin string) string {
	h := sha256.Sum256([]byte(admin))
	return hex.EncodeToString(h[:16])
}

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
			all = nil // unreadable: as if empty, never a lock-out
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
	n, _ := strconv.ParseUint(string(rows[hashedAdmin(admin)]), 10, 64)
	return n, nil
}

func (a *clientAudit) markSeen(admin string, seq uint64) error {
	return a.p.put(clientAuditSeenKind, hashedAdmin(admin), []byte(strconv.FormatUint(seq, 10)), registryExpiry)
}

// unseen is how many changes by other administrators the administrator has not
// been shown, and the last sequence number.
func (a *clientAudit) unseen(admin string) (n int, last uint64, err error) {
	es, err := a.entries()
	if err != nil {
		return 0, 0, err
	}
	seen, err := a.seen(admin)
	if err != nil {
		return 0, 0, err
	}
	for _, e := range es {
		if e.Seq > last {
			last = e.Seq
		}
		if e.Seq > seen && e.Admin != admin {
			n++
		}
	}
	return n, last, nil
}

// describe is the name, the scopes and the generation the audit line of a
// mutation of client id carries.
func (r *clientRegistry) describe(id string) (name, scopes string, gen uint64) {
	sn := r.snap.Load()
	if rc, ok := sn.clients[id]; ok && rc.row != nil {
		name = rc.row.Name
		for i, s := range rc.row.Scopes {
			if i > 0 {
				scopes += " "
			}
			scopes += s
		}
	}
	return name, scopes, sn.gen
}

// recordClientChange is what every mutation that ran leaves: the audit row, the
// log line and the notices. It returns what the acting administrator must be
// told did not work.
func (s *server) recordClientChange(in *gatedAction) (warnings []string) {
	name, scopes, gen := s.clients.describe(in.Client)
	s.logf("account: audit: client: %s %s %s name=%q scopes=%s with credential %s aaguid %s from %s generation %d",
		in.Admin, in.Action, shown(in.Client), name, scopes, in.Credential, in.AAGUID, in.Addr, gen)
	row := &auditRow{Admin: in.Admin, Action: in.Action, Client: in.Client, Name: name, Scopes: scopes,
		Credential: in.Credential, AAGUID: in.AAGUID, Addr: in.Addr, Generation: gen, Digest: in.Digest}
	if err := s.clients.audit.append(row); err != nil {
		s.logf("account: audit: client: the audit record of %s %s %s could not be stored: %v", in.Admin, in.Action, shown(in.Client), err)
		s.counters.inc("bridge_client_audit_failures_total", "")
		warnings = append(warnings, "the audit record could not be stored")
	}
	if n := s.notifyClientChange(in, name, scopes, gen); n > 0 {
		s.counters.inc("bridge_client_notify_failures_total", "")
		s.notifyFailedAt.Store(s.now().Unix())
		warnings = append(warnings, "the other administrators could not be notified")
	}
	return warnings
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
	failed := 0
	results := make(chan error, len(others))
	sent := 0
	for _, a := range others {
		to := s.localMail(a)
		if _, err := mailAddr(to); err != nil {
			s.logf("account: client: administrator %s is UNREACHABLE: no usable mail address, not told of %s %s", a, in.Admin, in.Action)
			failed++
			continue
		}
		msg, err := buildMessage(m.From, to, "Client change at "+textField(s.cfg.Issuer), now, body)
		if err != nil {
			s.logf("account: client: notice to administrator %s: %v", a, err)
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
				s.logf("account: client: notice to administrator %s failed: %v", a, err)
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
