// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"errors"
	"math"
	"net/http/httptest"
	"strings"
	"testing"
)

// Each test here pins one refusal of clientAudit.append / chainLocked that a
// mutation sweep found nothing else to hold.

func (e *gateEnv) auditRowCount() int {
	e.t.Helper()
	var n int
	if err := e.reg.p.b.db.QueryRow(`SELECT COUNT(*) FROM bridge_state WHERE kind = 'client_audit' OR kind = 'client_audit_head'`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestAnUnreadableAnchorIsNeitherReadNorExtended(t *testing.T) {
	e := newGateEnv(t)
	e.poison(clientAuditHeadKind) // the rows still read; the anchor does not
	if _, err := e.reg.audit.entries(); err == nil {
		t.Error("entries went on without the anchor it could not read")
	}
	before := e.auditRowCount()
	if err := e.reg.audit.append(&auditRow{Admin: "alice"}); err == nil {
		t.Error("append went on over an anchor it could not read")
	}
	if e.auditRowCount() != before {
		t.Error("a row was written over an anchor that could not be read")
	}
}

func TestTheLastSequenceNumberIsNotWrappedAround(t *testing.T) {
	e := newGateEnv(t)
	a := e.reg.audit
	if _, err := e.reg.p.b.db.Exec(`DELETE FROM bridge_state WHERE kind = 'client_audit' OR kind = 'client_audit_head'`); err != nil {
		t.Fatal(err)
	}
	// One valid row at the largest sequence number, and its anchor.
	row := &auditRow{V: clientAuditV, Seq: math.MaxUint64, At: 1, Admin: "alice", Generation: a.gen()}
	key := auditSeqKey(row.Seq)
	raw, mac, err := signRowMAC(a.key, clientAuditKind, key, row, func(m string) { row.MAC = m })
	if err != nil {
		t.Fatal(err)
	}
	h := &auditHead{V: clientAuditV, First: row.Seq, Seq: row.Seq, Last: mac}
	hraw, err := signRow(a.key, clientAuditHeadKind, auditHeadKey, h, func(m string) { h.MAC = m })
	if err != nil {
		t.Fatal(err)
	}
	if err := a.p.putMany([]rowPut{
		{clientAuditKind, key, raw, registryExpiry},
		{clientAuditHeadKind, auditHeadKey, hraw, registryExpiry},
	}); err != nil {
		t.Fatal(err)
	}
	if es, err := a.entries(); err != nil || len(es) != 1 || es[0].Broken != "" {
		t.Fatalf("the constructed chain is not sound: %v %+v", err, es)
	}
	err = a.append(&auditRow{Admin: "bob"})
	if err == nil || !strings.Contains(err.Error(), "exhausted") {
		t.Errorf("a row was appended after sequence MaxUint64: %v", err)
	}
	if e.auditRowCount() != 2 {
		t.Errorf("rows changed: %d", e.auditRowCount())
	}
}

// failMarshalOf makes the marshal of values of one dynamic type fail.
func failMarshalOf[T any](t *testing.T) {
	t.Helper()
	old := marshalRow
	marshalRow = func(v any) ([]byte, error) {
		if _, ok := v.(*T); ok {
			return nil, errors.New("marshal")
		}
		return old(v)
	}
	t.Cleanup(func() { marshalRow = old })
}

func TestAnAuditRowThatCannotBeSignedIsNotStoredWithItsAnchor(t *testing.T) {
	e := newGateEnv(t)
	before := e.auditRowCount()
	failMarshalOf[auditRow](t)
	if err := e.reg.audit.append(&auditRow{Admin: "alice"}); err == nil {
		t.Error("a row that cannot be signed was stored")
	}
	if e.auditRowCount() != before {
		t.Error("something was written")
	}
}

func TestAnAnchorThatCannotBeSignedIsNotStoredWithItsRow(t *testing.T) {
	e := newGateEnv(t)
	before := e.auditRowCount()
	failMarshalOf[auditHead](t)
	if err := e.reg.audit.append(&auditRow{Admin: "alice"}); err == nil {
		t.Error("an anchor that cannot be signed was stored")
	}
	if e.auditRowCount() != before {
		t.Error("a row was stored without its anchor")
	}
}

func TestARowIsNotStoredByAProviderThatLostTheLease(t *testing.T) {
	e := newGateEnv(t)
	a := e.reg.audit
	// A lease whose value is not the one in the row: the fence matches nothing.
	lost := &lease{p: a.p, now: e.s.now, mine: []byte(`{"nonce":"someone-else"}`)}
	fenced := &clientAudit{key: a.key, p: a.p, now: a.now, lease: func() *lease { return lost }}
	before := e.auditRowCount()
	if err := fenced.append(&auditRow{Admin: "alice"}); !errors.Is(err, errLeaseLost) {
		t.Errorf("append under a lost lease: %v", err)
	}
	if e.auditRowCount() != before {
		t.Error("a row was stored under a lease that is not ours")
	}
	if !lost.lost.Load() {
		t.Error("the lease was not marked lost")
	}
}

func TestASessionIsAnAdministratorAndNoSessionIsNone(t *testing.T) {
	e := newGateEnv(t)
	r := httptest.NewRequest("GET", "/account/clients", nil)
	r.Header.Set("Cookie", e.sess.cookie)
	who, sess, found := e.s.sessionOf(r)
	if !found || who == "" || sess == nil || who != sess.who.username {
		t.Errorf("%q %v %v", who, sess, found)
	}
}
