// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// Every mutation needs the lease; without it, nothing is written.
func TestAMutationWithoutTheLeaseIsRefused(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Leased app", "client_secret_basic")
	r.lease.release()
	if err := r.reg.setStatus(c.ID, "alice", clientDisabled); !errors.Is(err, errRegistryReadOnly) {
		t.Errorf("setStatus without the lease: %v", err)
	}
	if err := r.reg.remove(c.ID, "alice"); !errors.Is(err, errRegistryReadOnly) {
		t.Errorf("remove without the lease: %v", err)
	}
	if err := r.reg.acceptRollback("alice"); !errors.Is(err, errRegistryReadOnly) {
		t.Errorf("acceptRollback without the lease: %v", err)
	}
	if _, _, err := r.reg.create(newClientIn{Name: "x", Auth: "none", Status: clientPending}); !errors.Is(err, errRegistryReadOnly) {
		t.Errorf("create without the lease: %v", err)
	}
}

func TestTheRegistryHoldsAtMostMaxClients(t *testing.T) {
	r := newRegFixture(t)
	r.reg.ceiling.MaxClients = 1
	r.newClient(t, "First app", "client_secret_basic")
	_, _, err := r.reg.create(newClientIn{
		Name: "Second app", Auth: "client_secret_basic", RedirectURIs: []string{"https://app.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice", Status: clientPending,
	})
	if err == nil || !strings.Contains(err.Error(), "max_clients") {
		t.Fatalf("a second client past max_clients: %v", err)
	}
}

func TestAnActiveClientOutsideTheCeilingIsRefused(t *testing.T) {
	r := newRegFixture(t)
	_, _, err := r.reg.create(newClientIn{
		Name: "Outside app", Auth: "client_secret_basic", RedirectURIs: []string{"https://other.example.org/cb"},
		Scopes: []string{"openid"}, Accounts: []string{accountsLocal}, CreatedBy: "alice",
		Status: clientActive, ApprovedBy: "bob",
	})
	if err == nil {
		t.Fatal("an active client outside the ceiling was created")
	}
}

func TestATombstoneIsFinalAndAnUnknownClientIsUnknown(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Doomed app", "client_secret_basic")
	if err := r.reg.remove(c.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := r.reg.setStatus(c.ID, "alice", clientActive); err == nil || !strings.Contains(err.Error(), "tombstone") {
		t.Errorf("reviving a tombstone: %v", err)
	}
	if err := r.reg.setStatus("bc-nosuchclient", "alice", clientDisabled); !errors.Is(err, errClientUnknown) {
		t.Errorf("an unknown client: %v, want errClientUnknown", err)
	}
	if _, err := r.reg.lookup("bc-nosuchclient"); !errors.Is(err, errClientUnknown) {
		t.Errorf("lookup of an unknown client: %v", err)
	}
	if r.reg.exists("bc-nosuchclient") {
		t.Error("an unknown client exists")
	}
	live, _ := r.newClient(t, "Live app", "client_secret_basic")
	if !r.reg.exists(live.ID) {
		t.Error("a registered client does not exist")
	}
	if _, ok := r.s.clientByID(live.ID); !ok {
		t.Error("clientByID misses a stored client")
	}
	if _, ok := r.s.clientByID("bc-nosuchclient"); ok {
		t.Error("clientByID finds an unknown client")
	}
	if _, ok := r.s.clientByID("not a stored id"); ok {
		t.Error("clientByID finds a client by a malformed id")
	}
}

func TestAStoredClientIsGoneWithoutARegistry(t *testing.T) {
	r := newRegFixture(t)
	c, _ := r.newClient(t, "Orphan app", "client_secret_basic")
	blk, err := r.s.resolveClient(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.s.stillThere(blk); err != nil {
		t.Fatalf("a live stored client: %v", err)
	}
	if err := r.s.stillThere(nil); err != nil {
		t.Errorf("nil: %v", err)
	}
	if err := r.reg.setStatus(c.ID, "alice", clientDisabled); err != nil {
		t.Fatal(err)
	}
	if err := r.s.stillThere(blk); !errors.Is(err, errClientGone) {
		t.Errorf("a disabled client: %v, want errClientGone", err)
	}
	r.s.clients = nil
	if err := r.s.stillThere(blk); !errors.Is(err, errClientGone) {
		t.Errorf("no registry: %v, want errClientGone", err)
	}
	if _, err := r.s.resolveClient(c.ID); !errors.Is(err, errClientUnknown) {
		t.Errorf("no registry: %v, want errClientUnknown", err)
	}
}

func TestMatchesSecretRefusesWhatIsMalformedOrEmpty(t *testing.T) {
	k := make([]byte, 32)
	secret, err := newClientSecret()
	if err != nil {
		t.Fatal(err)
	}
	c := &clientBlock{ID: "bc-x", secretHash: hashClientSecret(k, "bc-x", secret)}
	now := time.Now()
	if !c.matchesSecret(k, secret, now) {
		t.Fatal("the right secret is refused")
	}
	if c.matchesSecret(k, secret+"x", now) || c.matchesSecret(k, "", now) || c.matchesSecret(k, "short", now) {
		t.Error("a malformed secret is accepted")
	}
	empty := &clientBlock{ID: "bc-x"}
	if empty.matchesSecret(k, secret, now) {
		t.Error("a client with no hash accepts a secret")
	}
	// The previous secret works until its date, not after.
	prev := &clientBlock{
		ID: "bc-x", secretHash: hashClientSecret(k, "bc-x", "other"),
		secretHashPrev: hashClientSecret(k, "bc-x", secret), secretPrevUntil: now.Add(time.Hour),
	}
	if !prev.matchesSecret(k, secret, now) {
		t.Error("the previous secret is refused inside its window")
	}
	if prev.matchesSecret(k, secret, now.Add(2*time.Hour)) {
		t.Error("the previous secret is accepted after its window")
	}
	if _, err := clientSecretKey([]byte("short")); err == nil {
		t.Error("a short salt gives a key")
	}
}

func TestTheClientsCommandNeedsItsBlocks(t *testing.T) {
	r := newRegFixture(t)
	old := clientsConfig
	t.Cleanup(func() { clientsConfig = old })
	for name, edit := range map[string]func(*config){
		"no block": func(c *config) { c.ClientRegistration = nil },
		"no state": func(c *config) { c.State = nil },
	} {
		clientsConfig = func([]string, bool) (*config, error) {
			cp := *r.s.cfg
			edit(&cp)
			return &cp, nil
		}
		cmd := newClientsCmd(func() []string { return nil })
		cmd.SetArgs([]string{"list"})
		cmd.SetOut(new(strings.Builder))
		cmd.SetErr(new(strings.Builder))
		if err := cmd.Execute(); err == nil {
			t.Errorf("%s: the command ran", name)
		}
	}
}
