package app

// The registry of stored clients (design 4, 5.1 and 5.6).
//
// It serves the clients of the database next to those of the configuration.
// Configured clients win every lookup: a stored client's ID starts with bc-,
// which a configured one may not.
//
// READING is lock-free: a snapshot is built from the rows at start and after
// every change, and swapped atomically. WRITING is one step under one mutex:
// the check (a name already taken, the bound) and the write of the rows are
// not separable, or two creates of one name both pass the check. Every write
// is one SQL transaction holding the client row(s) AND the registry row that
// records their digest, then the file beside the salt file; a crash between
// the two leaves the database exactly one generation ahead of the file, which
// the loader recognises (UpdateFile).
//
// A caller never keeps a *clientBlock across a step that could outlast a
// change: it asks again by ID (resolveClient), and a client that has gone is
// errClientGone, never a nil client, which the account page reads as "no
// client" (acs.go, loginseal.go, authorize.go).

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var (
	errClientUnknown     = errors.New("no such client")
	errClientDisabled    = errors.New("the client is disabled")
	errClientPending     = errors.New("the client is waiting for approval")
	errClientQuarantined = errors.New("the client's row is quarantined")
	// errClientGone is what a use of a client that was valid a moment ago says
	// when it no longer is, whatever the reason: disabled, deleted, quarantined,
	// outside the ceiling after a restart.
	errClientGone = errors.New("the client is gone")

	errRegistryReadOnly = errors.New("the client registry is read-only here: this process does not hold the lease")
	errRegistryRolled   = errors.New("the client registry was rolled back or replayed: accept the rollback with `authn-bridge clients accept-rollback` first")
)

// registryExpiry is the expiry of a registry row: the loader of the state
// database drops rows past their expiry, and a client does not expire.
var registryExpiry = time.Unix(253402300799, 0)

type regClient struct {
	block  *clientBlock
	row    *storedClient
	status string // the effective status
}

// regSnap is the registry as last read; it is never modified.
type regSnap struct {
	clients     map[string]*regClient
	quarantined map[string]string
	valid       map[string][]byte
	names       map[string]string // folded name -> id, of the clients that are not deleted
	live        int               // clients that are not deleted
	gen         uint64
	fileGen     uint64
	rolledBack  bool
	why         string
	updateFile  bool
	fresh       bool // no rows, no registry row and no file
	warnings    []string
}

type clientRegistry struct {
	// mu is the one writer: a check and the write it allows are one step.
	mu   sync.Mutex
	snap atomic.Pointer[regSnap]

	km, sk     []byte
	audit      *clientAudit
	filePath   string
	ceiling    *clientRegistrationBlock
	issuerHost string
	p          *persister
	now        func() time.Time
	logf       func(string, ...any)

	// lease is nil until this process holds it: nothing is written without it.
	lease *lease
}

// openRegistry reads the stored clients. It writes nothing; begin does, once
// the lease is held.
func openRegistry(cfg *config, p *persister, now func() time.Time, logf func(string, ...any)) (*clientRegistry, error) {
	km, err := clientRowKey(cfg.salt)
	if err != nil {
		return nil, err
	}
	sk, err := clientSecretKey(cfg.salt)
	if err != nil {
		return nil, err
	}
	ak, err := deriveKey(cfg.salt, clientAuditLabel)
	if err != nil {
		return nil, err
	}
	host := ""
	if u, err := url.Parse(cfg.Issuer); err == nil {
		host = u.Hostname()
	}
	r := &clientRegistry{km: km, sk: sk, filePath: cfg.registryFilePath(), ceiling: cfg.ClientRegistration, issuerHost: host, p: p, now: now, logf: logf}
	r.audit = &clientAudit{key: ak, p: p, now: now, gen: func() uint64 { return r.snap.Load().gen }, lease: func() *lease {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.lease
	}}
	sn, err := r.read()
	if err != nil {
		return nil, fmt.Errorf("client registry: %w", err)
	}
	r.snap.Store(sn)
	r.logSnap(sn)
	return r, nil
}

func (r *clientRegistry) logSnap(sn *regSnap) {
	if sn.rolledBack {
		r.logf("client registry: %s; every stored client is pending until an administrator accepts the rollback and approves it again", sn.why)
	}
	for _, q := range sn.quarantined {
		r.logf("client registry: quarantined: %s", q)
	}
	for _, w := range sn.warnings {
		r.logf("client registry: %s", w)
	}
}

// degraded says why /readyz is not green on the registry's account: a
// quarantined row or a rollback alarm (design 5.2), or "".
func (r *clientRegistry) degraded() string {
	sn := r.snap.Load()
	switch {
	case sn.rolledBack:
		return "rollback: " + sn.why
	case len(sn.quarantined) > 0:
		return fmt.Sprintf("%d row(s) quarantined", len(sn.quarantined))
	}
	return ""
}

// read loads the rows, the registry row and the file, and builds a snapshot.
func (r *clientRegistry) read() (*regSnap, error) {
	t := r.now()
	rows, _, err := r.p.load(clientRowKind, t)
	if err != nil {
		return nil, err
	}
	metas, _, err := r.p.load(registryKind, t)
	if err != nil {
		return nil, err
	}
	meta := metas[registryMetaKey]
	file, bad := readRegistryFile(r.km, r.filePath)
	res := loadStoredClients(&clientLoad{Rows: rows, Meta: meta, File: file, FileBad: bad, Key: r.km, IssuerHost: r.issuerHost, Ceiling: r.ceiling})
	sn := &regSnap{
		clients:     map[string]*regClient{},
		quarantined: map[string]string{},
		valid:       res.Valid,
		names:       map[string]string{},
		gen:         res.Generation,
		rolledBack:  res.RolledBack,
		why:         res.Why,
		updateFile:  res.UpdateFile,
		fresh:       len(rows) == 0 && meta == nil && file == nil && !bad,
		warnings:    res.Warnings,
	}
	if file != nil {
		sn.fileGen = file.Generation
	}
	for _, q := range res.Quarantined {
		sn.quarantined[q.Key] = q.Key + ": " + q.Reason
	}
	for _, lc := range res.Clients {
		b, err := blockOf(lc.storedClient)
		if err != nil {
			sn.quarantined[shown(lc.ID)] = shown(lc.ID) + ": " + err.Error()
			continue
		}
		sn.clients[lc.ID] = &regClient{block: b, row: lc.storedClient, status: lc.Effective}
		if lc.Status != clientDeleted {
			sn.live++
			sn.names[foldName(lc.Name)] = lc.ID
		}
	}
	return sn, nil
}

// blockOf is the clientBlock the rest of the provider serves a stored client
// as. A stored client is never a service client: none of the flags that open
// ssh, nfs, kerberos, wireguard or ssf is set.
func blockOf(c *storedClient) (*clientBlock, error) {
	b := &clientBlock{
		ID:              c.ID,
		Name:            c.Name,
		Scopes:          append([]string(nil), c.Scopes...),
		RedirectURIs:    append([]string(nil), c.RedirectURIs...),
		Accounts:        append([]string(nil), c.Accounts...),
		Audience:        []string{c.ID},
		Subject:         "pairwise",
		PKCE:            "required",
		RefreshLifetime: c.RefreshLifetime,
		stored:          true,
		storedAuth:      c.Auth,
		grants:          append([]string(nil), c.GrantTypes...),
		secretHash:      c.SecretHash,
		secretHashPrev:  c.SecretHashPrev,
		registeredBy:    c.CreatedBy,
	}
	if c.SecretPrevUntil > 0 {
		b.secretPrevUntil = time.Unix(c.SecretPrevUntil, 0)
	}
	if c.CreatedAt > 0 {
		b.registeredAt = time.Unix(c.CreatedAt, 0)
	}
	if c.ReviewAt > 0 {
		b.reviewAt = time.Unix(c.ReviewAt, 0)
	}
	if c.RefreshLifetime != "" {
		d, err := time.ParseDuration(c.RefreshLifetime)
		if err != nil {
			return nil, err
		}
		b.refreshTTL = d
	}
	if len(c.JWKS) > 0 {
		keys, err := loadClientKeys(string(c.JWKS), "")
		if err != nil {
			return nil, err
		}
		b.keys = keys
	}
	return b, nil
}

// foldName is the form two names are compared in: NFKC, case-folded, NFKC
// again (the order Unicode gives for caseless matching of identifiers, TR15 and
// section 3.13 of the standard), so that "Ｌab" and "lab" are one name.
func foldName(s string) string {
	return norm.NFKC.String(cases.Fold().String(norm.NFKC.String(s)))
}

// lookup is the client a request may use: active, and not past its review date.
func (r *clientRegistry) lookup(id string) (*clientBlock, error) {
	sn := r.snap.Load()
	rc, ok := sn.clients[id]
	if !ok {
		if _, q := sn.quarantined[shown(id)]; q {
			return nil, errClientQuarantined
		}
		return nil, errClientUnknown
	}
	switch rc.status {
	case clientActive:
	case clientDisabled:
		return nil, errClientDisabled
	case clientPending:
		return nil, errClientPending
	default:
		return nil, errClientGone
	}
	// A client past its review date is treated as waiting for an administrator
	// to confirm it (design 5.8).
	if !rc.block.reviewAt.IsZero() && !r.now().Before(rc.block.reviewAt) {
		return nil, errClientPending
	}
	return rc.block, nil
}

// exists says a row of the registry is there, and not a tombstone: its grants
// are kept while it is (a quarantined, pending or disabled client is not
// forgotten).
func (r *clientRegistry) exists(id string) bool {
	if rc, ok := r.snap.Load().clients[id]; ok {
		return rc.status != clientDeleted
	}
	_, q := r.snap.Load().quarantined[shown(id)]
	return q
}

// errClientChanged is a change refused because the client is not the one the
// administrator saw: deleted, or its row written since.
var errClientChanged = errors.New("the client changed since the administrator confirmed")

// fingerprint is a hash of the signed row of a client as the registry holds it
// now: any write to the row, by anybody, changes it. ok is false for a client
// that is not stored (unknown, a tombstone, quarantined).
func (r *clientRegistry) fingerprint(id string) (fp [sha256.Size]byte, ok bool) {
	sn := r.snap.Load()
	rc, there := sn.clients[id]
	raw, valid := sn.valid[id]
	if !there || !valid || rc.status == clientDeleted {
		return fp, false
	}
	return sha256.Sum256(raw), true
}

// clients lists the registry for the offline command: row, effective status.
func (r *clientRegistry) list() []*regClient {
	sn := r.snap.Load()
	out := make([]*regClient, 0, len(sn.clients))
	for _, rc := range sn.clients {
		out = append(out, rc)
	}
	return out
}

// begin is called once the lease is held: from here this process writes. It
// creates the file at generation 0 (registry creation) or rewrites a file that
// lags by one generation, when the feature is on.
func (r *clientRegistry) begin(l *lease) error {
	if l == nil {
		return errors.New("client registry: no lease to begin under")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lease = l
	// ⛔ The rows are read AGAIN now that the lease is held (design 5.2: lease,
	// then load). What was read before the lease may lack a change another
	// process committed since; serving or writing from it is a stale client or a
	// false rollback alarm.
	sn, err := r.read()
	if err != nil {
		r.lease = nil
		return fmt.Errorf("client registry: %w", err)
	}
	r.snap.Store(sn)
	r.logSnap(sn)
	if r.ceiling == nil || sn.rolledBack {
		return nil
	}
	switch {
	case sn.fresh:
		return r.writeFileLocked(0, sn.valid)
	case sn.updateFile:
		return r.writeFileLocked(sn.gen, sn.valid)
	}
	return nil
}

func (r *clientRegistry) writeFileLocked(gen uint64, rows map[string][]byte) error {
	content, err := signRegistryFile(r.km, gen, rows)
	if err != nil {
		return err
	}
	return writeRegistryFile(r.filePath, content)
}

// writableLocked says why nothing may be written, or nil.
func (r *clientRegistry) writableLocked() error {
	if r.ceiling == nil {
		return errors.New("client registration is not configured")
	}
	if r.lease == nil || !r.lease.held() {
		return errRegistryReadOnly
	}
	if r.snap.Load().rolledBack {
		return errRegistryRolled
	}
	return nil
}

// commitLocked writes the changed rows at the next generation: the rows and the
// registry row in ONE transaction, then the file. Whatever happens to the file,
// the snapshot is read again from what is stored, so that the rest of the
// provider serves what the database holds.
func (r *clientRegistry) commitLocked(puts map[string]*storedClient) error {
	sn := r.snap.Load()
	valid := make(map[string][]byte, len(sn.valid)+len(puts))
	for k, v := range sn.valid {
		valid[k] = v
	}
	var rows []rowPut
	for id, c := range puts {
		raw, err := signClientRow(r.km, c)
		if err != nil {
			return err
		}
		valid[id] = raw
		rows = append(rows, rowPut{clientRowKind, id, raw, registryExpiry})
	}
	gen := max(sn.gen, sn.fileGen) + 1
	meta, err := signRegistryMeta(r.km, gen, valid)
	if err != nil {
		return err
	}
	rows = append(rows, rowPut{registryKind, registryMetaKey, meta, registryExpiry})
	if err := r.p.putManyFenced(rows, r.lease); err != nil {
		return err
	}
	werr := r.writeFileLocked(gen, valid)
	next, rerr := r.read()
	if rerr != nil {
		// Stored, but not served until the next start; the causes may name a path
		// or database text, so they go to the log only.
		r.logf("client registry: the change is stored, but the registry could not be read back: %v", errors.Join(werr, rerr))
		return errRegistryReadBack
	}
	r.snap.Store(next)
	if werr != nil {
		// The cause names a path on the server: it goes to the log, not to the
		// error that the browser may be shown.
		r.logf("client registry: the change is stored, but the registry file could not be written (it is rewritten at the next start): %v", werr)
		return errRegistryFileNotWritten
	}
	return nil
}

// errRegistryReadBack: the change is stored but could not be read back, so it is
// not served yet. A failure, but one that has happened (see gatedAction.stored).
var errRegistryReadBack = errors.New("the change is stored, but the registry could not be read back; restart the process")

// errRegistryFileNotWritten is what commitLocked returns when the change IS
// stored and served and only the registry file beside the salt file could not be
// written. It is not a refusal: an action treats it as done, with a warning
// (errors.Is). Its text carries no path.
var errRegistryFileNotWritten = errors.New("the change is stored, but the registry file could not be written (it is rewritten at the next start)")

// newClientIn is what a registration supplies.
type newClientIn struct {
	Name            string
	Auth            string
	RedirectURIs    []string
	Scopes          []string
	Accounts        []string
	JWKS            json.RawMessage
	RefreshLifetime string
	CreatedBy       string
	// Status is active or pending; ApprovedBy is the second pair of eyes when it
	// is active (design 6.3).
	Status     string
	ApprovedBy string
	// Credential and AAGUID are the key the creator confirmed with; a pending
	// client records them so that the approval can be refused to the same key.
	Credential, AAGUID string
}

// create registers a client. The name check and the write are ONE step: two
// concurrent creates of one name, however they are spelled, leave one client.
// The secret is returned once, and not kept: the row holds its keyed hash.
func (r *clientRegistry) create(in newClientIn) (*storedClient, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.writableLocked(); err != nil {
		return nil, "", err
	}
	sn := r.snap.Load()
	if sn.live >= r.ceiling.MaxClients {
		return nil, "", fmt.Errorf("the registry holds %d clients, the most max_clients allows", sn.live)
	}
	name := strings.TrimSpace(in.Name)
	if other, taken := sn.names[foldName(name)]; taken {
		return nil, "", fmt.Errorf("the name %q is taken by %s", name, other)
	}
	idb := make([]byte, 16)
	if _, err := randRead(idb); err != nil {
		return nil, "", err
	}
	id := storedClientPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(idb))
	now := r.now()
	c := &storedClient{
		V: clientRowV, ID: id, Name: name, Status: in.Status, Source: "portal", Auth: in.Auth,
		JWKS: in.JWKS, RedirectURIs: in.RedirectURIs, Scopes: in.Scopes,
		GrantTypes: append([]string(nil), storedGrants...), PKCE: "required", Accounts: in.Accounts,
		Subject: "pairwise", RefreshLifetime: in.RefreshLifetime,
		CreatedBy: in.CreatedBy, CreatedAt: now.Unix(), UpdatedBy: in.CreatedBy, UpdatedAt: now.Unix(),
		ReviewAt: now.Add(r.ceiling.reviewAfter).Unix(),
	}
	if in.Status == clientActive {
		by := in.ApprovedBy
		c.ApprovedBy = &by
	}
	if in.Status == clientPending {
		c.markRequested(in.CreatedBy, in.Credential, now)
	}
	if in.Credential != "" {
		c.CreatedWith = &struct {
			Credential string `json:"credential"`
			AAGUID     string `json:"aaguid"`
		}{in.Credential, in.AAGUID}
	}
	var secret string
	if in.Auth == "client_secret_basic" || in.Auth == "client_secret_post" {
		var err error
		if secret, err = newClientSecret(); err != nil {
			return nil, "", err
		}
		c.SecretAlg = secretAlgV1
		c.SecretHash = hashClientSecret(r.sk, id, secret)
	}
	rs := make([]redirectURI, 0, len(c.RedirectURIs))
	for _, raw := range c.RedirectURIs {
		u, err := checkRedirectURI(raw, r.issuerHost)
		if err != nil {
			return nil, "", fmt.Errorf("redirect URI %q: %w", raw, err)
		}
		rs = append(rs, u)
	}
	c.WithinCeiling = r.ceiling.withinCeiling(rs, c.Scopes, c.Accounts)
	if c.Status == clientActive && !c.WithinCeiling {
		return nil, "", errors.New("a client outside the ceiling cannot be active at its creation")
	}
	if err := c.validate(); err != nil {
		return nil, "", err
	}
	if err := r.commitLocked(map[string]*storedClient{id: c}); err != nil {
		if errors.Is(err, errRegistryFileNotWritten) {
			// Stored and served: the caller gets the client and its one secret
			// with the error, and decides what to say.
			return c, secret, err
		}
		return nil, "", err
	}
	return c, secret, nil
}

// change applies fn to a copy of a client's row and writes it. Tombstones are
// final.
func (r *clientRegistry) change(id, by string, fn func(c *storedClient, now time.Time) error) error {
	return r.changeIf(id, by, nil, fn)
}

// changeIf is change that, given the fingerprint the administrator confirmed,
// refuses (errClientChanged) unless the row is exactly that one: the check and
// the write are one step under the registry's writer lock. A nil want checks
// nothing. Every action of the gate that writes a client passes
// gatedAction.ClientFP here.
func (r *clientRegistry) changeIf(id, by string, want *[sha256.Size]byte, fn func(c *storedClient, now time.Time) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.writableLocked(); err != nil {
		return err
	}
	rc, ok := r.snap.Load().clients[id]
	if !ok {
		return errClientUnknown
	}
	if want != nil {
		if got, ok := r.fingerprint(id); !ok || got != *want {
			return errClientChanged
		}
	}
	if rc.row.Status == clientDeleted {
		return errors.New("the client is deleted: a tombstone is final")
	}
	c := *rc.row
	now := r.now()
	if err := fn(&c, now); err != nil {
		return err
	}
	c.UpdatedBy, c.UpdatedAt = by, now.Unix()
	if err := c.validate(); err != nil {
		return err
	}
	return r.commitLocked(map[string]*storedClient{id: &c})
}

// setStatus is disable and enable (pending clients are approved by the portal).
func (r *clientRegistry) setStatus(id, by, status string) error {
	return r.setStatusIf(id, by, status, nil)
}

// setStatusIf is setStatus on the row the administrator confirmed (want, as
// changeIf takes it): a row that changed since is refused with errClientChanged.
func (r *clientRegistry) setStatusIf(id, by, status string, want *[sha256.Size]byte) error {
	return r.changeIf(id, by, want, func(c *storedClient, _ time.Time) error {
		// A pending client leaves pending by approval, rejection, expiry or
		// deletion only: a disabled pending row could be requarantined into a
		// request with another requester, which its creator could then approve.
		if c.Status == clientPending {
			return errors.New("a pending client is not served; it is approved, rejected or deleted, not disabled")
		}
		c.Status = status
		return nil
	})
}

// requarantine sets a client back to pending and forgets who approved it: an
// administrator must approve it again.
func (r *clientRegistry) requarantine(id, by string) error {
	return r.change(id, by, func(c *storedClient, now time.Time) error {
		// A request already pending keeps its requester, its key and its clock:
		// asking again would hand it to whoever asks last, and restart the seven
		// days.
		if c.Status == clientPending {
			return errAlreadyPending
		}
		c.NeverApproved = !c.approvedByAnother()
		c.Status, c.ApprovedBy, c.Revived = clientPending, nil, true
		c.markRequested(by, "", now)
		return nil
	})
}

// markRequested records who asks for the approval, with which key, and when. It
// is called on the transition into pending and nowhere else.
func (c *storedClient) markRequested(by, credential string, now time.Time) {
	c.RequestedBy, c.RequestedWith, c.RequestedAt = by, credential, now.Unix()
}

// requester is who asked for the pending approval.
func (c *storedClient) requester() string {
	if c.RequestedBy != "" {
		return c.RequestedBy
	}
	return c.UpdatedBy
}

// requestedAt is when the pending approval was asked for.
func (c *storedClient) requestedAt() time.Time {
	if c.RequestedAt != 0 {
		return time.Unix(c.RequestedAt, 0)
	}
	return time.Unix(c.UpdatedAt, 0)
}

// pendingLifetime is how long a request waits for a second administrator
// (design 6.3); an hourly sweep ends the ones older.
const pendingLifetime = 7 * 24 * time.Hour

var (
	errSelfApproval     = errors.New("a request cannot be approved or rejected by the administrator who made it, nor with the key it was made with")
	errNeedsSecondAdmin = errors.New("a client needs a second administrator to approve it, and no other current administrator exists: appoint a second administrator")
	errCreatorMustAsk   = errors.New("no second administrator ever approved this client, and its creator cannot approve a request someone else made: the creator must enable it, or a third administrator must exist")
	errNotPending       = errors.New("only a pending client can be approved or rejected")
	errAlreadyPending   = errors.New("the client is already pending: its request keeps its requester and its clock")
	errRequestExpired   = errors.New("the request waited longer than seven days and can no longer be approved: it ends at the next sweep")
	errNotDue           = errors.New("the request is not due to end")
)

// checkOtherThanRequester is errSelfApproval when by, or the key it confirmed
// with, is the requester's. The requester is the one recorded on the transition
// into pending (RequestedBy, RequestedWith), which no later write replaces. A
// request that never was approved is also the creator's, and the key it was
// created with is the creator's.
func checkOtherThanRequester(c *storedClient, by, credential string) error {
	creatorBound := !c.Revived || c.NeverApproved
	if by == c.requester() || (creatorBound && by == c.CreatedBy) {
		return errSelfApproval
	}
	if credential != "" {
		if c.RequestedWith == credential {
			return errSelfApproval
		}
		if creatorBound && c.CreatedWith != nil && c.CreatedWith.Credential == credential {
			return errSelfApproval
		}
	}
	return nil
}

// approveIf makes a pending client active: the second pair of eyes (design 6.3).
// The ceiling is looked at again, so the row records whether the client is
// inside it now, and the loader keeps an approved outside client active.
func (r *clientRegistry) approveIf(id, by, credential string, want *[sha256.Size]byte) error {
	return r.changeIf(id, by, want, func(c *storedClient, now time.Time) error {
		if c.Status != clientPending {
			return errNotPending
		}
		if err := checkOtherThanRequester(c, by, credential); err != nil {
			return err
		}
		// The seven days hold whether or not the sweep has run (fail closed).
		if now.Sub(c.requestedAt()) >= pendingLifetime {
			return errRequestExpired
		}
		// The policy rules are checked at approval as at creation (design 5.2).
		if err := (&clientBlock{Accounts: c.Accounts}).checkAccounts(true); err != nil {
			return err
		}
		rs, err := checkRedirectURIs(c.RedirectURIs, r.issuerHost)
		if err != nil {
			return err
		}
		c.WithinCeiling = r.ceiling.withinCeiling(rs, c.Scopes, c.Accounts)
		ap := by
		c.Status, c.ApprovedBy, c.NeverApproved = clientActive, &ap, false
		return nil
	})
}

// endPending ends a pending request. A row created pending (never Revived) is a tombstone; one that once worked (a rollback accepted, an
// enable that left the ceiling) goes back to disabled, so that ending a request
// never destroys a client that was serving. With other set, the administrator
// must not be the requester. It reports whether the row became a tombstone.
func (r *clientRegistry) endPending(id, by, credential string, want *[sha256.Size]byte, other bool, due func(c *storedClient, now time.Time) bool) (tombstone bool, err error) {
	err = r.changeIf(id, by, want, func(c *storedClient, now time.Time) error {
		if c.Status != clientPending {
			return errNotPending
		}
		// due is judged on the row under the lock, not on the snapshot that
		// chose it: a request ended and made again in between is not due.
		if due != nil && !due(c, now) {
			return errNotDue
		}
		if other {
			if err := checkOtherThanRequester(c, by, credential); err != nil {
				return err
			}
		}
		// A pending row with no RequestedAt was made pending by a release before
		// requests were recorded (requarantine, accept-rollback): it once served, so
		// it is a revived one and is disabled, never destroyed.
		if !c.Revived && c.RequestedAt != 0 {
			tombstoneRow(c, by, now)
			tombstone = true
			return nil
		}
		c.Status, c.ApprovedBy, c.Revived, c.NeverApproved = clientDisabled, nil, false, false
		c.SecretHashPrev, c.SecretPrevUntil = "", 0
		return nil
	})
	return tombstone, err
}

// tombstoneRow empties c into a tombstone.
func tombstoneRow(c *storedClient, by string, now time.Time) {
	c.Status, c.ApprovedBy = clientDeleted, nil
	c.SecretAlg, c.SecretHash, c.SecretHashPrev, c.SecretPrevUntil = "", "", "", 0
	c.JWKS, c.RedirectURIs = nil, nil
	c.DeletedBy, c.DeletedAt = by, now.Unix()
}

// expiredRequest is a pending client the sweep ended.
type expiredRequest struct {
	ID        string
	Tombstone bool
	// Orphaned is set when the request ended before its seven days because no
	// administrator other than its requester is left to approve it.
	Orphaned bool
}

// sweepActor is who the audit names for what the sweep does.
const sweepActor = "(sweep)"

// expirePending ends the requests that waited longer than pendingLifetime, by
// the registry's clock, and those nobody can approve any more: hasApprover says
// whether an administrator other than the requester exists. A process that does
// not hold the registry does nothing. The failures that are not a race with
// another write (a row that changed or ended meanwhile) are returned.
func (r *clientRegistry) expirePending(hasApprover func(requester string) bool) ([]expiredRequest, []error) {
	now := r.now()
	due := func(c *storedClient, now time.Time) bool {
		return now.Sub(c.requestedAt()) >= pendingLifetime || !hasApprover(c.requester())
	}
	var ids []string
	for id, rc := range r.snap.Load().clients {
		if rc.row != nil && rc.row.Status == clientPending && due(rc.row, now) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var out []expiredRequest
	var fails []error
	for _, id := range ids {
		var orphan bool
		tomb, err := r.endPending(id, sweepActor, "", nil, false, func(c *storedClient, now time.Time) bool {
			orphan = now.Sub(c.requestedAt()) < pendingLifetime
			return due(c, now)
		})
		switch {
		case err == nil:
			out = append(out, expiredRequest{id, tomb, orphan})
		case errors.Is(err, errNotPending), errors.Is(err, errNotDue), errors.Is(err, errClientUnknown):
		default:
			fails = append(fails, fmt.Errorf("%s: %w", id, err))
		}
	}
	return out, fails
}

// remove turns a client into a tombstone, which holds no secret, key or URI: an
// audit record of who deleted what, and when. Its name is free again.
func (r *clientRegistry) remove(id, by string) error {
	return r.removeIf(id, by, nil)
}

// removeIf is remove on the row the administrator confirmed (see setStatusIf).
func (r *clientRegistry) removeIf(id, by string, want *[sha256.Size]byte) error {
	return r.changeIf(id, by, want, func(c *storedClient, now time.Time) error {
		c.Status, c.ApprovedBy = clientDeleted, nil
		c.SecretAlg, c.SecretHash, c.SecretHashPrev, c.SecretPrevUntil = "", "", "", 0
		c.JWKS, c.RedirectURIs = nil, nil
		c.DeletedBy, c.DeletedAt = by, now.Unix()
		return nil
	})
}

// acceptRollback is the administrator's answer to a rollback alarm: the rows that
// are valid now become the registry at a generation above every one known, and
// every active or disabled client is pending until it is approved again, because
// a replayed row is just what a rollback may have put back.
func (r *clientRegistry) acceptRollback(by string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ceiling == nil {
		return errors.New("client registration is not configured")
	}
	if r.lease == nil || !r.lease.held() {
		return errRegistryReadOnly
	}
	sn := r.snap.Load()
	if !sn.rolledBack {
		return errors.New("the registry was not rolled back")
	}
	now := r.now()
	puts := map[string]*storedClient{}
	for id, rc := range sn.clients {
		if rc.row.Status != clientActive && rc.row.Status != clientDisabled {
			continue
		}
		c := *rc.row
		c.NeverApproved = !c.approvedByAnother()
		c.Status, c.ApprovedBy, c.UpdatedBy, c.UpdatedAt, c.Revived = clientPending, nil, by, now.Unix(), true
		c.markRequested(by, "", now)
		puts[id] = &c
	}
	// The generation moves past what the database and the file held, and the
	// snapshot's rolled-back flag is lifted for this one write.
	cp := *sn
	cp.rolledBack = false
	r.snap.Store(&cp)
	err := r.commitLocked(puts)
	if err != nil {
		// Whatever was stored is what is served: read it again rather than
		// restore a snapshot that may be older than the database.
		if next, rerr := r.read(); rerr == nil {
			r.snap.Store(next)
		} else {
			r.snap.Store(sn)
		}
	}
	return err
}

// resolveClient is the client with this ID: a configured one first, then a stored
// one. Every use of a client that outlasts a step -- an exchange that follows
// a login, a poll that follows a device grant -- asks again, because the
// administrator may have disabled or deleted it in between.
func (s *server) resolveClient(id string) (*clientBlock, error) {
	if c, ok := s.cfg.client(id); ok {
		return c, nil
	}
	if s.clients != nil && storedClientID.MatchString(id) {
		return s.clients.lookup(id)
	}
	return nil, errClientUnknown
}

// clientByID is resolveClient for the callers that only ask whether there is one.
func (s *server) clientByID(id string) (*clientBlock, bool) {
	c, err := s.resolveClient(id)
	return c, err == nil
}

// stillThere asks again about a client a step started with. A configured client
// is as it was (the configuration is read once); a stored one is looked up, and
// any failure is errClientGone.
func (s *server) stillThere(c *clientBlock) error {
	_, err := s.stillThereBlock(c)
	return err
}

// stillThereBlock is stillThere that also returns the block it found, nil for a
// block with nothing to look up.
func (s *server) stillThereBlock(c *clientBlock) (*clientBlock, error) {
	if c == nil || !c.stored {
		return nil, nil
	}
	if s.clients == nil {
		return nil, errClientGone
	}
	cur, err := s.clients.lookup(c.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errClientGone, c.ID, err)
	}
	return cur, nil
}

// stillAnswers is stillThere for a block the client has just authenticated with:
// it also asks that the secret it was given -- the current or the previous one of
// the block -- still answers. A rotation that revokes ends the secret a leak
// may have used (RFC 6749 6, OWASP ASVS V4): an exchange that authenticated with
// it before the rotation must not hand out a token after it.
func (s *server) stillAnswers(c *clientBlock) error {
	cur, err := s.stillThereBlock(c)
	if err != nil {
		return err
	}
	if cur == nil || c.secretHash == "" {
		return nil
	}
	for _, h := range []string{c.secretHash, c.secretHashPrev} {
		if h != "" && (h == cur.secretHash || h == cur.secretHashPrev) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s: its secret was replaced", errClientGone, c.ID)
}
