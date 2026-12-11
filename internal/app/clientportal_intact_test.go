// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"strings"
	"testing"
)

// With fewer than two administrators the list page does not count unseen rows,
// but it still says whether the chain holds; and a log it cannot read is never
// shown as intact.

func TestTheListPageOfASoleAdministratorShowsABrokenChain(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b", "c")
	e.reg.p.del(clientAuditKind, auditSeqKey(2))
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK || !strings.Contains(body, `id="clients-chainbroken"`) {
		t.Errorf("the list page shows no alert: %d", st)
	}
}

func TestTheListPageOfASoleAdministratorShowsAGoodChainAsGood(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b")
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK || strings.Contains(body, `id="clients-chainbroken"`) || strings.Contains(body, "could not be checked") {
		t.Errorf("a good chain is reported: %d", st)
	}
}

func TestTheListPageOfASoleAdministratorSaysAnUnreadableLogIsUnchecked(t *testing.T) {
	e := newGateEnv(t)
	e.onlyAliceAndBob()
	e.mutations("a", "b")
	e.s.cfg.Local.adminSet = map[string]bool{"alice": true}
	e.poison(clientAuditKind)
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK || !strings.Contains(body, "the audit chain could not be checked") {
		t.Errorf("an unreadable log is shown as intact: %d", st)
	}
	if strings.Contains(body, `id="clients-chainbroken"`) {
		t.Error("an unreadable log is shown as a broken chain")
	}
}
