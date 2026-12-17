// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"slices"
	"sort"
	"strings"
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
//
// Usernames are qualified by the IdP that released them: the same uid or mail
// at two institutions is two people until an identifier says otherwise.
//
// What a record can say is that two identifiers were seen together. It cannot
// say that an identifier it has never seen is NOT the person's: that is what
// the guard of a disabled entry is for (disable.go, guards).
type identities struct {
	rows *ttl[identityRow]

	// wmu serialises the writers (observe, load), so that the database is
	// written without mu held: closure never waits for the writers' lock. It
	// can still wait for the one row write in progress, as reading a row takes
	// the lock of rows, which put holds across its write (store.go); a slow
	// database slows a login by one write, not by a queue of them.
	wmu sync.Mutex

	mu     sync.Mutex
	byKey  map[string]string   // "i\x00"+identifier or "n\x00"+idp+"\x00"+username -> row key
	groups map[string][]string // row key -> its lookup keys
	size   map[string]int      // row key -> bytes it is counted at
	bytes  int                 // sum of size
	idpsOf map[string][]string // row key -> the IdPs it holds
	perIdP map[string]int      // IdP -> rows that hold it
	// bytesOfIdP is the bytes of the rows that hold an IdP: a row held by
	// several IdPs is charged to them in equal parts, so the IdPs' bytes add up
	// to the bytes of the record. A login is held to a quarter of maxBytes for
	// its own IdP.
	bytesOfIdP map[string]int

	maxRows, maxBytes int // the bounds, a field so that a test can lower them
	maxRowsPerIdP     int // rows one IdP may be in: one IdP cannot fill the table
}

// identityRow is one stored row: a person's identifiers and usernames (each
// "idp\x00username") and the IdPs that released them.
type identityRow struct {
	IDs   []string `json:"ids,omitempty"`
	Names []string `json:"names,omitempty"`
	IdPs  []string `json:"idps,omitempty"`
}

const (
	identityKind = "identity"
	// maxIdentityRows and maxIdentityBytes bound the table: past either a new
	// identifier is refused with errIdentityFull, never dropped without a word.
	maxIdentityRows  = 1 << 20
	maxIdentityBytes = 256 << 20
	// maxIdentityRowsPerIdP bounds the rows one institution is in: an IdP that
	// creates accounts without end (a self-registration one) fills its own
	// share, and not the table everybody else's logins are recorded in.
	maxIdentityRowsPerIdP = maxIdentityRows / 4
	// maxIdentityIDs bounds one person's identifiers, and one assertion's.
	maxIdentityIDs = 64
	// maxIdentityLen bounds one identifier or username, in bytes.
	maxIdentityLen = 512
	// identityForever is the expiry of a row that does not expire.
	identityForever = 100 * 365 * 24 * time.Hour
)

var (
	// errIdentityFull is the record at a bound: nothing more is recorded.
	errIdentityFull = errors.New("identity record is full")
	// errIdentityIdPFull is one institution at its share of the record.
	errIdentityIdPFull = errors.New("identity record is full for this institution")
	// errIdentityTooMany is a person with more than maxIdentityIDs identifiers.
	errIdentityTooMany = errors.New("a person with too many identifiers")
	// errIdentityTooLong is an identifier longer than maxIdentityLen.
	errIdentityTooLong = errors.New("an identifier is too long to record")
)

// idpFullError is errIdentityIdPFull for the institution that is at its share,
// which is not always the one that logs in: a merge charges the rows of others.
type idpFullError struct{ idp string }

func (e *idpFullError) Error() string { return errIdentityIdPFull.Error() }

func (e *idpFullError) Is(target error) bool { return target == errIdentityIdPFull }

// fullIdP is the institution an error says is at its share, or "" if it does not.
func fullIdP(err error) string {
	var e *idpFullError
	if errors.As(err, &e) {
		return e.idp
	}
	return ""
}

func newIdentities(now func() time.Time) *identities {
	return &identities{
		rows:   newTTL[identityRow](now),
		byKey:  map[string]string{},
		groups: map[string][]string{},
		size:   map[string]int{},
		idpsOf: map[string][]string{},
		perIdP: map[string]int{},

		bytesOfIdP: map[string]int{},

		maxRows:       maxIdentityRows,
		maxBytes:      maxIdentityBytes,
		maxRowsPerIdP: maxIdentityRowsPerIdP,
	}
}

func rowBytes(r identityRow) int {
	n := 64
	for _, l := range [][]string{r.IDs, r.Names, r.IdPs} {
		for _, s := range l {
			n += len(s) + 32
		}
	}
	return n
}

func rowKeys(r identityRow) []string {
	out := make([]string, 0, len(r.IDs)+len(r.Names))
	for _, id := range r.IDs {
		out = append(out, "i\x00"+id)
	}
	for _, n := range r.Names {
		out = append(out, "n\x00"+n)
	}
	return out
}

// union is the identifiers, usernames and IdPs of all rows, without repeats.
func union(rows ...identityRow) identityRow {
	var u identityRow
	seen := map[string]bool{}
	add := func(dst *[]string, l []string, kind string) {
		for _, s := range l {
			if k := kind + "\x00" + s; !seen[k] {
				seen[k] = true
				*dst = append(*dst, s)
			}
		}
	}
	for _, r := range rows {
		add(&u.IDs, r.IDs, "i")
		add(&u.Names, r.Names, "n")
		add(&u.IdPs, r.IdPs, "p")
	}
	return u
}

// setLocked indexes row under key, replacing what key held. mu is held.
func (r *identities) setLocked(key string, row identityRow) {
	for _, k := range r.groups[key] {
		if r.byKey[k] == key {
			delete(r.byKey, k)
		}
	}
	ks := rowKeys(row)
	for _, k := range ks {
		r.byKey[k] = key
	}
	r.groups[key] = ks
	old, size := r.size[key], rowBytes(row)
	r.bytes += size - old
	r.size[key] = size
	r.countIdPsLocked(key, row.IdPs, old, size)
}

// countIdPsLocked sets the IdPs key's row holds, in the per-IdP counts of rows
// and of bytes: the row was counted at oldSize and is now at size.
func (r *identities) countIdPsLocked(key string, idps []string, oldSize, size int) {
	for _, i := range r.idpsOf[key] {
		if r.perIdP[i]--; r.perIdP[i] <= 0 {
			delete(r.perIdP, i)
		}
		if r.bytesOfIdP[i] -= idpShareOf(oldSize, len(r.idpsOf[key])); r.bytesOfIdP[i] <= 0 {
			delete(r.bytesOfIdP, i)
		}
	}
	if len(idps) == 0 {
		delete(r.idpsOf, key)
		return
	}
	r.idpsOf[key] = slices.Clone(idps)
	for _, i := range idps {
		r.perIdP[i]++
		r.bytesOfIdP[i] += idpShareOf(size, len(idps))
	}
}

// idpShareOf is what one of n institutions is charged for a row of size bytes
// that they all hold: an equal part, rounded up, so that what is taken off
// equals what was added. A row shared by two institutions is not charged in
// full to each, so what the institutions hold adds up to what the record holds.
func idpShareOf(size, n int) int {
	if n <= 1 {
		return size
	}
	return (size + n - 1) / n
}

// dropLocked forgets key's row from the index. mu is held.
func (r *identities) dropLocked(key string) {
	for _, k := range r.groups[key] {
		if r.byKey[k] == key {
			delete(r.byKey, k)
		}
	}
	delete(r.groups, key)
	old := r.size[key]
	r.bytes -= old
	delete(r.size, key)
	r.countIdPsLocked(key, nil, old, 0)
}

// persist writes the rows through to p, after reading what it holds, and
// indexes them. Rows that share an identifier (a crash between the two writes
// of a merge, two processes) are merged into the one with the smallest key,
// whatever order the database returned them in.
func (r *identities) persist(p *persister) error {
	if err := r.rows.persist(p, identityKind, jsonEnc[identityRow], jsonDec[identityRow]); err != nil {
		return err
	}
	return r.index()
}

// index builds the lookup from the rows held.
func (r *identities) index() error {
	r.wmu.Lock()
	defer r.wmu.Unlock()
	loaded := map[string]identityRow{}
	r.rows.mu.Lock()
	for k, e := range r.rows.m {
		loaded[k] = e.v
	}
	r.rows.mu.Unlock()
	keys := make([]string, 0, len(loaded))
	for k := range loaded {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	r.mu.Lock()
	defer r.mu.Unlock()
	// The rows that share an identifier, directly or through others, are one
	// person: the groups are found in one pass over the identifiers (a union
	// of sets whose root is the smallest key), and each group is merged and
	// written once, so the work is linear in what the store holds however the
	// rows chain together.
	parent := make(map[string]string, len(keys))
	var find func(k string) string
	find = func(k string) string {
		for parent[k] != k {
			parent[k] = parent[parent[k]]
			k = parent[k]
		}
		return k
	}
	join := func(a, b string) {
		ra, rb := find(a), find(b)
		switch {
		case ra < rb:
			parent[rb] = ra
		case rb < ra:
			parent[ra] = rb
		}
	}
	for _, key := range keys {
		parent[key] = key
	}
	owner := map[string]string{}
	for _, key := range keys {
		for _, k := range rowKeys(loaded[key]) {
			if o, ok := owner[k]; ok {
				join(o, key)
			} else {
				owner[k] = key
			}
			if g, ok := r.byKey[k]; ok && g != key {
				if _, held := loaded[g]; held {
					join(g, key)
				}
			}
		}
	}
	members := map[string][]string{}
	var roots []string
	for _, key := range keys {
		root := find(key)
		if _, ok := members[root]; !ok {
			roots = append(roots, root)
		}
		members[root] = append(members[root], key)
	}
	for _, target := range roots {
		group := members[target]
		if len(group) == 1 {
			r.setLocked(target, loaded[target])
			continue
		}
		parts := make([]identityRow, 0, len(group))
		for _, g := range group {
			parts = append(parts, loaded[g])
		}
		merged := union(parts...)
		// target is a key the table already holds, which put never refuses
		// (only a new key meets the bound).
		_ = r.rows.put(target, merged, r.now().Add(identityForever))
		for _, g := range group {
			if g != target {
				r.rows.take(g)
				r.dropLocked(g)
			}
		}
		r.setLocked(target, merged)
	}
	return nil
}

// identityKeys are the lookup keys of a person: each identifier, and the
// username as their IdP released it.
func (p *person) identityKeys() []string {
	out := make([]string, 0, len(p.ids)+2)
	add := func(k string) {
		if !slices.Contains(out, k) {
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
		add("n\x00" + p.idp + "\x00" + oidc.ASCIILower(p.username))
	}
	return out
}

// observe records that all of who's identifiers are one person. It returns an
// error, and records nothing, when the person would pass a bound; the caller
// decides what that costs (disable.go, loginRefused).
func (r *identities) observe(who *person) error {
	if who.subject == "" {
		return nil
	}
	keys := who.identityKeys()
	if len(keys) > maxIdentityIDs {
		return errIdentityTooMany
	}
	for _, s := range append([]string{who.subject, who.username, who.idp}, who.ids...) {
		if len(s) > maxIdentityLen {
			return errIdentityTooLong
		}
	}
	mine := identityRow{}
	for _, k := range keys {
		if k[0] == 'i' {
			mine.IDs = append(mine.IDs, k[2:])
		} else {
			mine.Names = append(mine.Names, k[2:])
		}
	}
	if who.idp != "" {
		mine.IdPs = []string{who.idp}
	}

	r.wmu.Lock()
	defer r.wmu.Unlock()
	r.mu.Lock()
	var hit []string
	for _, k := range keys {
		if g, ok := r.byKey[k]; ok && !slices.Contains(hit, g) {
			hit = append(hit, g)
		}
	}
	sort.Strings(hit)
	oldSize, parts := 0, []identityRow{}
	for _, g := range hit {
		oldSize += r.size[g]
		if e, ok := r.rows.get(g); ok {
			parts = append(parts, e)
		}
	}
	nrows, nbytes := len(r.groups), r.bytes
	idpRows := r.perIdP[who.idp]
	// What each institution holds without the rows this login merges, and what
	// those rows were charged to it: the merged row replaces them.
	rest, was := map[string]int{}, map[string]int{}
	for _, g := range hit {
		for _, i := range r.idpsOf[g] {
			share := idpShareOf(r.size[g], len(r.idpsOf[g]))
			if _, ok := rest[i]; !ok {
				rest[i] = r.bytesOfIdP[i]
			}
			rest[i] -= share
			was[i] += share
		}
	}
	if _, ok := rest[who.idp]; !ok && who.idp != "" {
		rest[who.idp] = r.bytesOfIdP[who.idp]
	}
	r.mu.Unlock()

	merged := union(append(parts, mine)...)
	if len(merged.IDs) > maxIdentityIDs || len(merged.Names) > maxIdentityIDs {
		return errIdentityTooMany
	}
	if len(hit) == 1 && len(parts) == 1 &&
		len(merged.IDs) == len(parts[0].IDs) && len(merged.Names) == len(parts[0].Names) && len(merged.IdPs) == len(parts[0].IdPs) {
		return nil
	}
	if nrows-len(hit)+1 > r.maxRows || nbytes-oldSize+rowBytes(merged) > r.maxBytes {
		return errIdentityFull
	}
	// A login that puts its IdP in a row that does not hold it yet is one more
	// row for that IdP; at its share it is not recorded (the caller fails open
	// or closed by the entries in force), and the others' logins still are.
	// The same for bytes: an IdP that sends few rows of the largest size is held
	// to a quarter of the bound as one that sends many of the smallest is.
	// Every institution the merged row is charged to is held to it, not only the
	// one that logs in: a merge that joins rows of others raises what they hold.
	// One whose charge does not grow is not refused for a share it already holds.
	share := idpShareOf(rowBytes(merged), len(merged.IdPs))
	for _, i := range merged.IdPs {
		if i == who.idp || share > was[i] {
			if rest[i]+share > r.maxBytes/4 {
				return &idpFullError{idp: i}
			}
		}
	}
	if who.idp != "" && idpRows >= r.maxRowsPerIdP {
		held := false
		for _, p := range parts {
			held = held || slices.Contains(p.IdPs, who.idp)
		}
		if !held {
			return &idpFullError{idp: who.idp}
		}
	}
	target := "p-" + token()
	if len(hit) > 0 {
		target = hit[0]
	}
	// Written first, so a crash between the two leaves the union and a stale
	// row, never a person with no row; persist merges them again.
	if err := r.rows.put(target, merged, r.now().Add(identityForever)); err != nil {
		return err
	}
	for _, g := range hit[min(1, len(hit)):] {
		r.rows.take(g)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, g := range hit[min(1, len(hit)):] {
		r.dropLocked(g)
	}
	r.setLocked(target, merged)
	return nil
}

func (r *identities) now() time.Time { return r.rows.now() }

// unscope is a stored username without its IdP.
func unscope(n string) string {
	if _, name, ok := strings.Cut(n, "\x00"); ok {
		return name
	}
	return n
}

// closure is every username and identifier of the person who is: who's own,
// and those recorded with any of them. Usernames come back as the disabled
// list compares them, without their IdP.
func (r *identities) closure(who *person) (names, ids []string) {
	if who.username != "" {
		names = append(names, oidc.ASCIILower(who.username))
	}
	if who.subject != "" {
		ids = append(ids, who.subject)
	}
	ids = append(ids, who.ids...)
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
			for _, n := range e.Names {
				names = append(names, unscope(n))
			}
			ids = append(ids, e.IDs...)
		}
	}
	return names, ids
}

// namedAt says whether the record ties who to a username released by idp: some
// row holding any identifier or username of who also holds one, scoped to idp.
// Known by an opaque identifier alone is not enough (disable.go, loginRefused).
func (r *identities) namedAt(who *person, idp string) bool {
	if idp == "" {
		return false
	}
	prefix := idp + "\x00"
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
			for _, n := range e.Names {
				if strings.HasPrefix(n, prefix) {
					return true
				}
			}
		}
	}
	return false
}

// subjectsFor are the identifiers of the people recorded under name: as a
// username, or (subsOf, when not nil) as a sub (subsOf says which subs an
// identifier is known by). Nothing is hashed under a lock.
func (r *identities) subjectsFor(name string, subsOf func(id string) []string) (ids []string) {
	if name == "" {
		return nil
	}
	folded := oidc.ASCIILower(name)
	var rows []identityRow
	r.rows.each(func(_ string, row identityRow) { rows = append(rows, row) })
	for _, row := range rows {
		match := false
		for _, n := range row.Names {
			if unscope(n) == folded {
				match = true
				break
			}
		}
		for _, id := range row.IDs {
			if match || subsOf == nil {
				break
			}
			match = slices.Contains(subsOf(id), name)
		}
		if match {
			ids = append(ids, row.IDs...)
		}
	}
	return ids
}
