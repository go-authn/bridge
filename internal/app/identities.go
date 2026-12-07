// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"slices"
	"sync"
	"time"

	"github.com/go-authn/oidc"
)

// identities remembers, per person, every identifier an identity provider has
// ever released for them: subject-id, pairwise-id (saml-subject-id-attr-v1.0
// 3.3, 3.4: long-lived, never reassigned), eduPersonPrincipalName,
// eduPersonTargetedID, a persistent NameID, and the username.
//
// An IdP picks which of them to release at each login, so one person arrives
// under different identifiers over time. Every login that carries several of
// them ties them together; what is disabled is the person, which is the whole
// group. The rows live in the state database (kind "identity", no expiry), so
// they outlast every token; without a state block they live in memory, as the
// rest of the sessions do.
type identities struct {
	rows *ttl[identityRow]

	mu    sync.Mutex
	byKey map[string]string // "i\x00"+identifier or "n\x00"+username -> row key
	named map[string]bool   // IdPs that have released a username
}

// identityRow is one stored row: a person's identifiers and usernames, or (IdP
// set) the mark that this IdP released a username.
type identityRow struct {
	IDs   []string `json:"ids,omitempty"`
	Names []string `json:"names,omitempty"`
	IdP   string   `json:"idp,omitempty"`
}

const (
	identityKind = "identity"
	// maxIdentityRows bounds the table: past it a new person is not recorded
	// (and is said), the ones recorded stay.
	maxIdentityRows = 1 << 20
	// maxIdentityIDs bounds one person's identifiers, and one assertion's.
	maxIdentityIDs = 64
	// identityForever is the expiry of a row that does not expire.
	identityForever = 100 * 365 * 24 * time.Hour
)

func newIdentities(now func() time.Time) *identities {
	return &identities{
		rows:  newTTL[identityRow](now).capped(maxIdentityRows),
		byKey: map[string]string{},
		named: map[string]bool{},
	}
}

// persist writes the rows through to p, after reading what it holds.
func (r *identities) persist(p *persister) error {
	if r == nil {
		return nil
	}
	if err := r.rows.persist(p, identityKind, jsonEnc[identityRow], jsonDec[identityRow]); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows.mu.Lock()
	defer r.rows.mu.Unlock()
	for k, e := range r.rows.m {
		r.indexLocked(k, e.v)
	}
	return nil
}

func (r *identities) indexLocked(key string, row identityRow) {
	if row.IdP != "" {
		r.named[row.IdP] = true
		return
	}
	for _, id := range row.IDs {
		r.byKey["i\x00"+id] = key
	}
	for _, n := range row.Names {
		r.byKey["n\x00"+n] = key
	}
}

// keys are the lookup keys of a person: each identifier, and the username.
func (p *person) identityKeys() []string {
	out := make([]string, 0, len(p.ids)+2)
	seen := map[string]bool{}
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if p.subject != "" {
		add("i\x00" + p.subject)
	}
	for _, id := range p.ids {
		add("i\x00" + id)
	}
	if p.username != "" {
		add("n\x00" + oidc.ASCIILower(p.username))
	}
	return out
}

// observe records that all of who's identifiers are one person.
func (r *identities) observe(who *person) error {
	if r == nil || who.subject == "" {
		return nil
	}
	keys := who.identityKeys()
	r.mu.Lock()
	defer r.mu.Unlock()

	var hit []string
	merged := identityRow{}
	add := func(row identityRow) {
		for _, id := range row.IDs {
			if !slices.Contains(merged.IDs, id) && len(merged.IDs) < maxIdentityIDs {
				merged.IDs = append(merged.IDs, id)
			}
		}
		for _, n := range row.Names {
			if !slices.Contains(merged.Names, n) && len(merged.Names) < maxIdentityIDs {
				merged.Names = append(merged.Names, n)
			}
		}
	}
	for _, k := range keys {
		if g, ok := r.byKey[k]; ok && !slices.Contains(hit, g) {
			hit = append(hit, g)
		}
	}
	var current identityRow
	for _, g := range hit {
		if e, ok := r.rows.get(g); ok {
			add(e)
		}
	}
	if len(hit) == 1 {
		current, _ = r.rows.get(hit[0])
	}
	mine := identityRow{}
	for _, k := range keys {
		if k[0] == 'i' {
			mine.IDs = append(mine.IDs, k[2:])
		} else {
			mine.Names = append(mine.Names, k[2:])
		}
	}
	add(mine)

	var err error
	if len(hit) != 1 || len(merged.IDs) != len(current.IDs) || len(merged.Names) != len(current.Names) {
		target := "p-" + token()
		if len(hit) > 0 {
			target = hit[0]
		}
		if err = r.rows.put(target, merged, r.now().Add(identityForever)); err == nil {
			r.indexLocked(target, merged)
			// Written first, so a crash between the two leaves the union and a
			// stale row, never a person with no row.
			for _, g := range hit[min(1, len(hit)):] {
				r.rows.take(g)
			}
			for _, g := range hit[min(1, len(hit)):] {
				for k, v := range r.byKey {
					if v == g {
						r.byKey[k] = target
					}
				}
			}
		}
	}
	if who.username != "" && !r.named[who.idp] && who.idp != "" {
		if e := r.rows.put("i-"+hashToken(who.idp), identityRow{IdP: who.idp}, r.now().Add(identityForever)); e == nil {
			r.named[who.idp] = true
		} else if err == nil {
			err = e
		}
	}
	return err
}

func (r *identities) now() time.Time { return r.rows.now() }

// closure is every username and identifier of the person who is: who's own,
// and those recorded with any of them.
func (r *identities) closure(who *person) (names, ids []string) {
	if who.username != "" {
		names = append(names, oidc.ASCIILower(who.username))
	}
	if who.subject != "" {
		ids = append(ids, who.subject)
	}
	ids = append(ids, who.ids...)
	if r == nil {
		return names, ids
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]bool{}
	for _, k := range who.identityKeys() {
		g, ok := r.byKey[k]
		if !ok || seen[g] {
			continue
		}
		seen[g] = true
		if e, ok := r.rows.get(g); ok {
			names = append(names, e.Names...)
			ids = append(ids, e.IDs...)
		}
	}
	return names, ids
}

// subjectsFor are the identifiers of the people recorded under name: as a
// username, or as a sub (subsOf says which subs an identifier is known by).
func (r *identities) subjectsFor(name string, subsOf func(id string) []string) []string {
	if r == nil || name == "" {
		return nil
	}
	folded := oidc.ASCIILower(name)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows.mu.Lock()
	defer r.rows.mu.Unlock()
	var out []string
	for _, e := range r.rows.m {
		row := e.v
		if row.IdP != "" {
			continue
		}
		match := slices.Contains(row.Names, folded)
		for _, id := range row.IDs {
			if match {
				break
			}
			match = slices.Contains(subsOf(id), name)
		}
		if match {
			out = append(out, row.IDs...)
		}
	}
	return out
}

// releasedUsername says whether idp has ever released a username.
func (r *identities) releasedUsername(idp string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.named[idp]
}
