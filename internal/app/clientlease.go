package app

// The start-up lease (design 5.6).
//
// The registry is written by ONE process at a time: its generation, its digest
// and the file beside the salt file are a read-modify-write that two writers
// would interleave into a false rollback alarm. A provider that has a
// client_registration block takes a lease, a bridge_state row of kind "lease"
// and key "provider" naming its pid and host, and renews it; a second provider
// on the same database refuses to start, and the offline `clients` command
// refuses to run beside a live one.
//
// Liveness is the row's expiry, not the pid (a pid means nothing across hosts).
// A new lease is an INSERT, so the primary key decides between two starts; a
// stale one is taken over with an UPDATE that names the value it found, so two
// takeovers cannot both succeed.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	leaseKind = "lease"
	leaseKey  = "provider"

	leaseTTL       = 45 * time.Second
	leaseHeartbeat = 10 * time.Second
)

// leaseValue is what the row holds.
type leaseValue struct {
	PID   int    `json:"pid"`
	Host  string `json:"host"`
	Nonce string `json:"nonce"`
	Beat  int64  `json:"beat"`
	Until int64  `json:"until"`
}

// errLeaseHeld is why a lease was not taken.
var errLeaseHeld = errors.New("another provider holds the client registry lease")

// lease is a lease this process holds.
type lease struct {
	p    *persister
	now  func() time.Time
	lost atomic.Bool

	mu   sync.Mutex // guards mine and val, which renew replaces
	mine []byte     // the exact value in the row
	val  leaseValue

	// fenceHook runs inside fence, under mu, before its UPDATE (tests only).
	fenceHook func()
}

func leaseBytes(v leaseValue) []byte {
	b, _ := json.Marshal(v)
	return b
}

// acquireLease takes the lease, or says who holds it.
func acquireLease(p *persister, now func() time.Time) (*lease, error) {
	host, _ := os.Hostname()
	nonce, err := newClientSecret()
	if err != nil {
		return nil, err
	}
	t := now()
	v := leaseValue{PID: os.Getpid(), Host: host, Nonce: nonce, Beat: t.Unix(), Until: t.Add(leaseTTL).Unix()}
	l := &lease{p: p, now: now, mine: leaseBytes(v), val: v}

	// Expired rows are dropped by any load; do it here so that a stale lease is
	// simply absent.
	if _, err := p.b.db.Exec(`DELETE FROM bridge_state WHERE kind = `+p.b.arg(1)+` AND k = `+p.b.arg(2)+` AND expires <= `+p.b.arg(3), leaseKind, leaseKey, t.Unix()); err != nil {
		return nil, err
	}
	_, err = p.b.db.Exec(`INSERT INTO bridge_state (kind, k, v, expires) VALUES (`+
		p.b.arg(1)+`, `+p.b.arg(2)+`, `+p.b.arg(3)+`, `+p.b.arg(4)+`)`, leaseKind, leaseKey, string(l.mine), v.Until)
	if err == nil {
		return l, nil
	}
	// Not inserted: it is held (the primary key said so), or the database failed.
	var cur string
	var exp int64
	if qerr := p.b.db.QueryRow(`SELECT v, expires FROM bridge_state WHERE kind = `+p.b.arg(1)+` AND k = `+p.b.arg(2), leaseKind, leaseKey).Scan(&cur, &exp); qerr != nil {
		if errors.Is(qerr, sql.ErrNoRows) {
			return nil, fmt.Errorf("the lease row could not be written: %w", err)
		}
		return nil, qerr
	}
	if exp > t.Unix() {
		var h leaseValue
		json.Unmarshal([]byte(cur), &h)
		return nil, fmt.Errorf("%w: pid %d on %q, renewed %s", errLeaseHeld, h.PID, h.Host, time.Unix(h.Beat, 0).UTC().Format(time.RFC3339))
	}
	// Stale: take it over, naming the value found.
	res, err := p.b.db.Exec(`UPDATE bridge_state SET v = `+p.b.arg(1)+`, expires = `+p.b.arg(2)+
		` WHERE kind = `+p.b.arg(3)+` AND k = `+p.b.arg(4)+` AND v = `+p.b.arg(5), string(l.mine), v.Until, leaseKind, leaseKey, cur)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, fmt.Errorf("%w: it was taken over while this start read it", errLeaseHeld)
	}
	return l, nil
}

// renew extends the lease. A row that is no longer ours, or an error, leaves
// it not renewed; held says whether it is still good.
func (l *lease) renew() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	v := l.val
	v.Beat, v.Until = t.Unix(), t.Add(leaseTTL).Unix()
	next := leaseBytes(v)
	res, err := l.p.b.db.Exec(`UPDATE bridge_state SET v = `+l.p.b.arg(1)+`, expires = `+l.p.b.arg(2)+
		` WHERE kind = `+l.p.b.arg(3)+` AND k = `+l.p.b.arg(4)+` AND v = `+l.p.b.arg(5), string(next), v.Until, leaseKind, leaseKey, string(l.mine))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		l.lost.Store(true)
		return errors.New("the lease row is no longer ours")
	}
	l.mine, l.val = next, v
	return nil
}

// held says the lease is ours and has not run out. After TTL without a
// renewal another provider may take it, so this is false then too.
func (l *lease) held() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.lost.Load() && l.now().Unix() < l.val.Until
}

// errLeaseLost is why a fenced write was refused.
var errLeaseLost = errors.New("the client registry lease is no longer ours")

// fence touches the lease row inside tx, matching the exact value this process
// wrote: one row affected means it is still ours and stays ours until tx ends.
//
// ⛔ The UPDATE must CHANGE the row. MySQL counts changed rows, not matched
// ones, unless the data source name asks otherwise, so `SET v = v` reads 0 there
// and refuses every write. The expiry is moved by one second, up and down
// alternately (an even value goes up, an odd one down), so that it always
// differs from what it was and never drifts: the lease's real expiry is the
// in-memory one, which renew writes; a second more or less in the row is far
// inside the heartbeat's margin.
//
// ⛔ The lock is held through the UPDATE: a renew between reading the value and
// writing would change the value, the UPDATE would match nothing, and a lease
// that is held would be marked lost for good.
func (l *lease) fence(tx *sql.Tx) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fenceHook != nil {
		l.fenceHook()
	}
	res, err := tx.Exec(`UPDATE bridge_state SET expires = CASE WHEN expires % 2 = 0 THEN expires + 1 ELSE expires - 1 END WHERE kind = `+
		l.p.b.arg(1)+` AND k = `+l.p.b.arg(2)+` AND v = `+l.p.b.arg(3), leaseKind, leaseKey, string(l.mine))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		l.lost.Store(true)
		return errLeaseLost
	}
	return nil
}

// run renews the lease until ctx ends, then releases it.
func (l *lease) run(ctx context.Context, logf func(string, ...any)) {
	tick := time.NewTicker(leaseHeartbeat)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			l.release()
			return
		case <-tick.C:
			if err := l.renew(); err != nil {
				logf("client registry: renewing the lease: %v; registrations are refused until it is renewed", err)
			}
		}
	}
}

// release gives the lease up, if it is still ours.
func (l *lease) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.p.b.db.Exec(`DELETE FROM bridge_state WHERE kind = `+l.p.b.arg(1)+` AND k = `+l.p.b.arg(2)+` AND v = `+l.p.b.arg(3), leaseKind, leaseKey, string(l.mine))
	l.lost.Store(true)
}
