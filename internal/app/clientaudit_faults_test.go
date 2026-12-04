// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"database/sql"
	"errors"
	"net/http/httptest"
	"testing"
)

// brokenAudit is an audit store whose database is closed: every read of it fails.
func (e *gateEnv) brokenAudit() *clientAudit {
	e.t.Helper()
	db, err := sql.Open("sqlite", "file:"+e.t.TempDir()+"/closed.db")
	if err != nil {
		e.t.Fatal(err)
	}
	db.Close()
	p := &persister{b: &stateBlock{Driver: "sqlite", db: db}, logf: func(string, ...any) {}}
	return &clientAudit{key: e.reg.audit.key, p: p, now: e.s.now}
}

func TestAnAuditStoreThatCannotBeReadSaysSoEverywhere(t *testing.T) {
	e := newGateEnv(t)
	a := e.brokenAudit()
	if _, err := a.entries(); err == nil {
		t.Error("entries: no error")
	}
	if err := a.append(&auditRow{Admin: "alice"}); err == nil {
		t.Error("append: no error")
	}
	if _, err := a.over("alice"); err == nil {
		t.Error("over: no error")
	}
	if ok, err := a.take("alice"); err == nil || ok {
		t.Errorf("take: %v %v", ok, err)
	}
	if _, err := a.seen("alice"); err == nil {
		t.Error("seen: no error")
	}
	if _, _, err := a.unseen("alice"); err == nil {
		t.Error("unseen: no error")
	}
}

func TestAnAuditRowThatCannotBeSignedOrAMarkThatCannotBeEncodedIsRefused(t *testing.T) {
	e := newGateEnv(t)
	old := marshalRow
	marshalRow = func(any) ([]byte, error) { return nil, errors.New("marshal") }
	t.Cleanup(func() { marshalRow = old })
	if err := e.reg.audit.append(&auditRow{Admin: "alice"}); err == nil {
		t.Error("append: a row that cannot be signed was stored")
	}
	if ok, err := e.reg.audit.take("alice"); err == nil || ok {
		t.Errorf("take: %v %v", ok, err)
	}
}

func TestTheHistoryOfAnUnreadableAuditLogIsSaidAsBroken(t *testing.T) {
	e := newGateEnv(t)
	old := e.s.clients.audit
	e.s.clients.audit = e.brokenAudit()
	t.Cleanup(func() { e.s.clients.audit = old })
	rows, broken := e.s.clientHistory(e.client)
	if !broken || len(rows) != 1 || rows[0].Broken == "" {
		t.Errorf("%v %+v", broken, rows)
	}
}

func TestNoSessionIsNoAdministrator(t *testing.T) {
	e := newGateEnv(t)
	who, sess, found := e.s.sessionOf(httptest.NewRequest("GET", "/account/clients", nil))
	if found || who != "" || sess != nil {
		t.Errorf("%q %v %v", who, sess, found)
	}
}
