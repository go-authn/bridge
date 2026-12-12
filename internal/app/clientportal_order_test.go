// SPDX-License-Identifier: BSD-3-Clause

//go:build !nogrpc

package app

import (
	"net/http"
	"sort"
	"strings"
	"testing"
)

// storedIDsInPageOrder is the stored clients' IDs, in the order the list page
// shows them.
func (e *gateEnv) storedIDsInPageOrder(ids []string) []string {
	e.t.Helper()
	st, body := e.get("/account/clients", e.sess)
	if st != http.StatusOK {
		e.t.Fatalf("%d %s", st, body)
	}
	at := map[string]int{}
	for _, id := range ids {
		i := strings.Index(body, `href="clients/`+id+`"`)
		if i < 0 {
			e.t.Fatalf("the list does not show %s:\n%s", id, body)
		}
		at[id] = i
	}
	out := append([]string(nil), ids...)
	sort.Slice(out, func(i, j int) bool { return at[out[i]] < at[out[j]] })
	return out
}

func (e *gateEnv) addStored(name string) string {
	e.t.Helper()
	c, _, err := e.reg.create(newClientIn{Name: name, Auth: "none", RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientActive, ApprovedBy: "bob"})
	if err != nil {
		e.t.Fatal(err)
	}
	return c.ID
}

// The stored clients are listed by name, and by ID when the names tie.
func TestTheListShowsStoredClientsByNameThenByID(t *testing.T) {
	e := newGateEnv(t)
	// Differing names: the order is the names' order, whatever the IDs are.
	byName := map[string]string{"Lab notebook": e.client}
	for _, n := range []string{"Zulu", "Alpha", "Mike", "Bravo", "Yankee", "Charlie", "Xray", "Delta"} {
		byName[n] = e.addStored(n)
	}
	names := make([]string, 0, len(byName))
	ids := make([]string, 0, len(byName))
	for n, id := range byName {
		names = append(names, n)
		ids = append(ids, id)
	}
	sort.Strings(names)
	want := make([]string, len(names))
	for i, n := range names {
		want[i] = byName[n]
	}
	if got := e.storedIDsInPageOrder(ids); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("by name:\n got %v\nwant %v", got, want)
	}
}

func TestTheListShowsClientsOfTheSameNameByID(t *testing.T) {
	e := newGateEnv(t)
	// create refuses a name twice, so the tie is put into the snapshot directly:
	// rows read from a store may carry the same name.
	sn := e.reg.snap.Load()
	cp := *sn
	cp.clients = map[string]*regClient{}
	for id, rc := range sn.clients {
		if id != e.client {
			cp.clients[id] = rc
		}
	}
	base := sn.clients[e.client]
	var ids []string
	for i := 0; i < 8; i++ {
		row := *base.row
		row.ID = "bc-twin" + string(rune('a'+(i*5)%8))
		row.Name = "Twin"
		cp.clients[row.ID] = &regClient{row: &row, status: base.status}
		ids = append(ids, row.ID)
	}
	e.reg.snap.Store(&cp)
	want := append([]string(nil), ids...)
	sort.Strings(want)
	if got := e.storedIDsInPageOrder(ids); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("by ID:\n got %v\nwant %v", got, want)
	}
}
