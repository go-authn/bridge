package app

// The stored client row (design 4, 5.2 and 5.9).
//
// A client row is AUTHORIZATION POLICY: it decides who may receive identities.
// So every row carries its own MAC, and the loader trusts nothing else:
//
//	Km  = HKDF-SHA-256(ikm = subject salt, info = "go-authn bridge client row v1")
//	mac = HMAC-SHA-256(Km, kind || 0x00 || key || 0x00 || the stored bytes before the final "mac" member)
//
// Without the salt file, someone who can write to the database cannot insert a
// client, add a key to its jwks, change its redirect URIs, or turn a disabled
// or deleted client back to active: each fails the MAC and is QUARANTINED, which
// is not a fatal error (one bad row must not stop every login in the centre) and
// not a deletion (its grants are kept, so a repaired row brings its sessions
// back).
//
// A MAC does not stop a REPLAY: a restored backup, or a writer putting back an
// old valid row, passes it. Against that the registry keeps a generation and a
// digest of all its rows, in the database and in a file beside the salt file;
// at start they must agree, or every stored client is `pending` until an
// administrator re-approves it. A missing file is not "agreed": it is a
// rollback at every generation, never silently recreated (the registry writes
// it at generation 0 when it is created).
//
// This file holds the format, the loader and the rollback check; the registry
// that serves these clients (clientregistry.go) calls them at start and after
// every change.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// clientRowKind is the kind of the bridge_state rows that hold clients, keyed
	// by client ID; registryKind the one row (key registryMetaKey) that holds the
	// registry's generation and digest.
	clientRowKind   = "client"
	registryKind    = "registry"
	registryMetaKey = "clients"

	// registryFileName sits beside subject_salt_file.
	registryFileName = "client_registry.state"

	clientRowLabel = "go-authn bridge client row v1"
	clientRowV     = 1

	// A row is a few hundred bytes plus, at most, 16 KiB of keys.
	maxClientRowBytes = 64 << 10
	maxClientJWKSLen  = 16 << 10

	// The registry as a whole is bounded before a byte is parsed: a client and
	// its tombstones are at most 2 * maxMaxClients rows.
	maxRegistryRows  = 2 * maxMaxClients
	maxRegistryBytes = 64 << 20

	// maxQuarantineReported bounds the rows the loader names: the rest is one
	// line that says how many were left out.
	maxQuarantineReported = 64

	// maxStoredRefresh is the cap on a stored client's refresh_lifetime.
	maxStoredRefresh = 30 * 24 * time.Hour

	secretAlgV1 = "hmac-sha256-v1"
)

// Statuses of a stored client.
const (
	clientActive   = "active"
	clientDisabled = "disabled"
	clientPending  = "pending"
	clientDeleted  = "deleted" // a tombstone: an audit record, with no secret, keys or URIs
)

// storedClientID is the shape of every generated client ID: bc- and 128 bits in
// lower-case base32.
var storedClientID = regexp.MustCompile(`^bc-[a-z2-7]{26}$`)

// storedClient is a client of the registry, as the row holds it.
type storedClient struct {
	V      int    `json:"v"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	// Source is "portal", or "dcr" (the phase 2 registration endpoint); the
	// field exists now so that phase 2 needs no migration.
	Source string `json:"source"`

	// Auth is the token_endpoint_auth_method: client_secret_basic,
	// client_secret_post, private_key_jwt or none.
	Auth string `json:"auth,omitempty"`
	// SecretAlg names how SecretHash was made, so that a later change does not
	// rest on the HKDF label alone. The hash is never the secret.
	SecretAlg       string          `json:"secret_alg,omitempty"`
	SecretHash      string          `json:"secret_hash,omitempty"`
	SecretHashPrev  string          `json:"secret_hash_prev,omitempty"`
	SecretPrevUntil int64           `json:"secret_prev_until"`
	JWKS            json.RawMessage `json:"jwks,omitempty"`

	RedirectURIs []string `json:"redirect_uris,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	GrantTypes   []string `json:"grant_types,omitempty"`
	PKCE         string   `json:"pkce,omitempty"`
	// Accounts are the kinds of account that may sign in: "local", "federated".
	Accounts        []string `json:"accounts,omitempty"`
	Subject         string   `json:"subject,omitempty"`
	RefreshLifetime string   `json:"refresh_lifetime,omitempty"`

	// Revived is set when a row that already existed went back to pending (an
	// enable that left the ceiling, a rollback); ending its request disables it
	// instead of tombstoning it.
	Revived bool `json:"revived,omitempty"`

	// NeverApproved is set when an enable turned a row no second administrator
	// ever approved into a request: the creator may not approve it (Revived
	// alone would lift that), and ending it still disables the row.
	NeverApproved bool `json:"never_approved,omitempty"`

	// RequestedBy, RequestedWith and RequestedAt record who asked for the
	// approval now pending, with which key, and when. They are written only on
	// the transition into pending (a creation, an enable, a rollback accepted,
	// a requarantine) and by no other write, so UpdatedBy cannot hand the
	// request back to its author. A row without them (written before) falls
	// back to UpdatedBy and UpdatedAt.
	RequestedBy   string `json:"requested_by,omitempty"`
	RequestedWith string `json:"requested_with,omitempty"`
	RequestedAt   int64  `json:"requested_at,omitempty"`

	WithinCeiling bool    `json:"within_ceiling"`
	ApprovedBy    *string `json:"approved_by"`
	CreatedBy     string  `json:"created_by"`
	CreatedAt     int64   `json:"created_at"`
	CreatedWith   *struct {
		Credential string `json:"credential"`
		AAGUID     string `json:"aaguid"`
	} `json:"created_with"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt int64  `json:"updated_at"`
	LastUsed  int64  `json:"last_used"`
	ReviewAt  int64  `json:"review_at"`
	// IATPolicy is phase 2's: the policy an initial access token carried.
	IATPolicy json.RawMessage `json:"iat_policy,omitempty"`

	// A tombstone says who deleted the client, and when.
	DeletedBy string `json:"deleted_by,omitempty"`
	DeletedAt int64  `json:"deleted_at,omitempty"`

	MAC string `json:"mac"`
}

// clientRowKey is Km, the key of every row's MAC, derived from the subject
// salt under a label of its own.
func clientRowKey(salt []byte) ([]byte, error) {
	if len(salt) < 32 {
		return nil, errors.New("the subject salt is shorter than 32 bytes")
	}
	return deriveKey(salt, clientRowLabel)
}

// macMember is how a stored row ends: its MAC is the LAST member, a fixed
// 43-character base64url text. The MAC covers the exact bytes before it, so
// nothing is re-serialised: another spelling of the same JSON (an escape, a
// space, a number written another way) is another row, and fails.
const (
	macMemberPrefix = `,"mac":"`
	macTextLen      = 43 // base64url of 32 bytes, no padding
	macMemberLen    = len(macMemberPrefix) + macTextLen + len(`"}`)
)

// splitMAC returns the bytes the MAC covers and the MAC text of a stored row.
// It refuses a row that does not end with a MAC member, and a MAC text that is
// not the strict, canonical base64url of 32 bytes (the last character of an
// unpadded base64 text has unused bits, which a lax decoder ignores).
func splitMAC(raw []byte) (covered []byte, mac string, err error) {
	if len(raw) < macMemberLen+1 || raw[0] != '{' || !bytes.HasSuffix(raw, []byte(`"}`)) {
		return nil, "", errors.New("the MAC is missing: a row ends with its MAC member")
	}
	at := len(raw) - macMemberLen
	if string(raw[at:at+len(macMemberPrefix)]) != macMemberPrefix {
		return nil, "", errors.New("the MAC is missing or not the last member of the row")
	}
	mac = string(raw[at+len(macMemberPrefix) : len(raw)-2])
	b, derr := base64.RawURLEncoding.Strict().DecodeString(mac)
	if derr != nil || len(b) != sha256.Size {
		return nil, "", errors.New("the MAC is not the canonical base64url of 32 bytes")
	}
	return raw[:at], mac, nil
}

// rowMAC covers the kind and the key, so that a valid row cannot be renamed or
// moved to another kind.
func rowMAC(km []byte, kind, key string, canon []byte) []byte {
	h := hmac.New(sha256.New, km)
	h.Write([]byte(kind))
	h.Write([]byte{0})
	h.Write([]byte(key))
	h.Write([]byte{0})
	h.Write(canon)
	return h.Sum(nil)
}

// marshalRow is how a row is written as JSON; a test replaces it to force the
// failure of a marshal.
var marshalRow = json.Marshal

// signRow marshals v, which must have a "mac" field, with its MAC set.
func signRow(km []byte, kind, key string, v any, setMAC func(string)) ([]byte, error) {
	raw, _, err := signRowMAC(km, kind, key, v, setMAC)
	return raw, err
}

// signRowMAC is signRow that also returns the MAC it wrote, so that a caller
// never has to read it back out of the bytes.
func signRowMAC(km []byte, kind, key string, v any, setMAC func(string)) ([]byte, string, error) {
	setMAC("")
	raw, err := marshalRow(v)
	if err != nil {
		return nil, "", err
	}
	empty := macMemberPrefix + `"}`
	if !bytes.HasSuffix(raw, []byte(empty)) {
		return nil, "", errors.New(`a row's "mac" field is its last`)
	}
	covered := raw[:len(raw)-len(empty)]
	mac := base64.RawURLEncoding.EncodeToString(rowMAC(km, kind, key, covered))
	return append(append([]byte{}, covered...), macMemberPrefix+mac+`"}`...), mac, nil
}

// signClientRow is what is stored for c under key c.ID.
func signClientRow(km []byte, c *storedClient) ([]byte, error) {
	if c.V == 0 {
		c.V = clientRowV
	}
	return signRow(km, clientRowKind, c.ID, c, func(m string) { c.MAC = m })
}

// verifyRow says whether raw, stored under kind and key, carries a valid MAC.
func verifyRow(km []byte, kind, key string, raw []byte) error {
	if len(raw) > maxClientRowBytes {
		return errors.New("the row is larger than the format allows")
	}
	covered, mac, err := splitMAC(raw)
	if err != nil {
		return err
	}
	got, _ := base64.RawURLEncoding.Strict().DecodeString(mac)
	if !hmac.Equal(got, rowMAC(km, kind, key, covered)) {
		return errors.New("the MAC does not match: the row was changed, or is signed with another salt")
	}
	return nil
}

// rawMAC is the MAC text of a row, without parsing its JSON.
func rawMAC(raw []byte) (string, bool) {
	_, mac, err := splitMAC(raw)
	return mac, err == nil
}

// quarantinedRow is a row the loader refused, and why. The row is kept as it
// is.
type quarantinedRow struct {
	Key    string
	Reason string
}

// loadedClient is a stored client that passed every check.
type loadedClient struct {
	*storedClient
	// Effective is the status the registry acts on: the row's, except that a
	// client outside the ceiling, or in a registry that was rolled back, is
	// pending until an administrator approves it again.
	Effective string
	// Outside says the client no longer fits the ceiling.
	Outside bool
}

// clientLoad is the loader's input.
type clientLoad struct {
	// Rows are the rows of kind "client", by key; Meta the registry row (nil when
	// there is none).
	Rows map[string][]byte
	Meta []byte
	// File is the registry file beside the salt file (nil: there is none), and
	// FileBad says it exists but cannot be trusted.
	File    *registryState
	FileBad bool
	// Key is Km. IssuerHost is the provider's own host; Ceiling the
	// client_registration block.
	Key        []byte
	IssuerHost string
	Ceiling    *clientRegistrationBlock
}

// clientLoadResult is what the loader found.
type clientLoadResult struct {
	Clients     []*loadedClient // by ID
	Quarantined []quarantinedRow
	// Warnings are policy rules a client no longer meets (a redirect URI that is
	// not canonical today, the issuer's own host). They are shown, never
	// refused: a changed issuer host must not stop every login.
	Warnings []string
	// Digest is the digest of the rows as they are, Generation the registry's
	// (0 when none), and RolledBack with Why say the registry was restored or
	// replayed.
	Digest     string
	Generation uint64
	RolledBack bool
	Why        string
	// Valid are the rows that passed their MAC, by key: the registry the digest
	// is over, and what a mutation adds to.
	Valid map[string][]byte
	// UpdateFile says the registry file lags the database (a crash between the
	// two writes, or a first start) and should be rewritten.
	UpdateFile bool
}

// registryMeta is the registry's generation and the digest of its rows, signed.
type registryMeta struct {
	Generation uint64 `json:"generation"`
	Digest     string `json:"digest"`
	MAC        string `json:"mac"`
}

// registryState is the file's copy of the same two numbers.
type registryState struct {
	Generation uint64 `json:"generation"`
	Digest     string `json:"digest"`
	MAC        string `json:"mac"`
}

// registryDigest is SHA-256 over the sorted (key, mac) pairs of all the rows.
func registryDigest(rows map[string][]byte) string {
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		mac, _ := rawMAC(rows[k])
		// A row with no readable MAC still counts, as itself.
		if mac == "" {
			s := sha256.Sum256(rows[k])
			mac = "raw:" + base64.RawURLEncoding.EncodeToString(s[:])
		}
		fmt.Fprintf(h, "%d:%s\x00%d:%s\n", len(k), k, len(mac), mac)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// signRegistryMeta is the registry row for generation gen over rows.
func signRegistryMeta(km []byte, gen uint64, rows map[string][]byte) ([]byte, error) {
	m := &registryMeta{Generation: gen, Digest: registryDigest(rows)}
	return signRow(km, registryKind, registryMetaKey, m, func(s string) { m.MAC = s })
}

// signRegistryFile is the content of the file beside the salt file.
func signRegistryFile(km []byte, gen uint64, rows map[string][]byte) ([]byte, error) {
	m := &registryState{Generation: gen, Digest: registryDigest(rows)}
	return signRow(km, "registry-file", registryFileName, m, func(s string) { m.MAC = s })
}

// registryFilePath is the file beside the subject salt file.
func (c *config) registryFilePath() string {
	return filepath.Join(filepath.Dir(c.SubjectSaltFile), registryFileName)
}

// readRegistryFile reads and checks the file: (nil, false) when there is none,
// (nil, true) when it exists and cannot be trusted.
func readRegistryFile(km []byte, path string) (st *registryState, bad bool) {
	// Lstat first: a FIFO put in its place would block the open and stall the
	// start, and nothing but a regular file is the registry file. O_NONBLOCK
	// covers the swap between the two calls.
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	if err != nil || !fi.Mode().IsRegular() {
		return nil, true
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	var raw []byte
	if err == nil {
		// One byte past the cap says "too large" to verifyRow.
		raw, err = io.ReadAll(io.LimitReader(f, maxClientRowBytes+1))
		f.Close()
	}
	// Whatever else went wrong reading it left no content with a valid MAC.
	if err := verifyRow(km, "registry-file", registryFileName, raw); err != nil {
		return nil, true
	}
	var s registryState
	if err := strictDecode(raw, &s); err != nil {
		return nil, true
	}
	return &s, false
}

// writeRegistryFile replaces the file, mode 0600, through a rename so that a
// crash leaves the old one or the new one.
func writeRegistryFile(path string, content []byte) error {
	tmp := path + ".new"
	// The file is created here, so the mode is ours (WriteFile truncates a
	// leftover of a crash and keeps its mode, which was 0600 too).
	err := os.WriteFile(tmp, content, 0o600)
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// strictDecode decodes one JSON value into v: known fields only, no data after
// it, and no object with a repeated name (RFC 8259 4: the names SHOULD be
// unique, and parsers disagree on which of two wins). Names that differ only in
// case count as repeated, because encoding/json matches fields without case.
func strictDecode(raw []byte, v any) error {
	if err := noDuplicateNames(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the value")
	}
	return nil
}

// noDuplicateNames walks the tokens of raw, at every depth.
func noDuplicateNames(raw []byte) error {
	return walkNames(json.NewDecoder(bytes.NewReader(raw)))
}

func walkNames(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			// On an error kt is nil and k empty; the error is sticky in dec, so
			// the walk of the value below returns it.
			kt, _ := dec.Token()
			k, _ := kt.(string)
			// encoding/json matches a field name under Unicode simple folding
			// (U+017F is s, U+212A is k), which strings.ToLower does not
			// reproduce. Nothing we store has a name outside ASCII, so none is
			// accepted, at any depth (the jwks included): ASCII folds the same
			// way in both.
			for _, c := range k {
				if c >= utf8.RuneSelf {
					return errors.New("an object has a name outside ASCII")
				}
			}
			folded := strings.ToLower(k)
			if seen[folded] {
				return errors.New("an object repeats a name")
			}
			seen[folded] = true
			if err := walkNames(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkNames(dec); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // the closing delimiter
	return err
}

// assessRollback decides whether the registry was rolled back or replayed:
//   - the registry row is missing or fails its MAC, while there are rows or a
//     file says there was a registry;
//   - the digest of the rows is not the one the registry row recorded (a row was
//     replaced or removed without the registry knowing);
//   - the file is untrustworthy, or its generation is higher than the
//     database's, or equal with another digest.
//
// A crash between the two writes of one mutation (the database first, then the
// file) leaves the database exactly ONE generation ahead of the file, and the
// file is then rewritten (UpdateFile). Nothing else is a crash: a database
// further ahead, or a file that is absent while the registry is past its first
// generation, is a restored or replaced file, and fails closed like a rollback.
// (No absent file is legitimate: the file exists from generation 0.)
//
// nValid is the number of rows that passed their MAC; only those are the
// registry, a row without a valid MAC is quarantined and never counts.
func assessRollback(in *clientLoad, res *clientLoadResult, nValid int) {
	rolled := func(why string) {
		if !res.RolledBack {
			res.RolledBack, res.Why = true, why
		}
	}
	var meta *registryMeta
	switch {
	case in.Meta == nil:
		if nValid > 0 {
			rolled("the registry row is missing, while client rows exist")
		}
		if in.File != nil && in.File.Generation > 0 {
			rolled(fmt.Sprintf("the registry row is missing, and the file records generation %d", in.File.Generation))
		}
	default:
		var m registryMeta
		if err := verifyRow(in.Key, registryKind, registryMetaKey, in.Meta); err != nil {
			rolled("the registry row is not valid: " + err.Error())
		} else if err := strictDecode(in.Meta, &m); err != nil {
			rolled("the registry row cannot be read")
		} else {
			meta = &m
			res.Generation = m.Generation
			if m.Digest != res.Digest {
				rolled("the client rows are not the ones the registry recorded at generation " + fmt.Sprint(m.Generation))
			}
		}
	}
	switch {
	case in.FileBad:
		rolled("the registry file beside the salt file cannot be trusted")
	case in.File != nil && meta != nil:
		switch {
		case meta.Generation < in.File.Generation:
			rolled(fmt.Sprintf("the client registry was rolled back from generation %d to %d", in.File.Generation, meta.Generation))
		case meta.Generation == in.File.Generation && meta.Digest != in.File.Digest:
			rolled(fmt.Sprintf("generation %d holds other rows than the file recorded", meta.Generation))
		case meta.Generation == in.File.Generation+1:
			res.UpdateFile = true // a crash between the two writes of one mutation
		case meta.Generation > in.File.Generation:
			rolled(fmt.Sprintf("the registry file records generation %d and the database %d: more than one write apart, which no crash explains", in.File.Generation, meta.Generation))
		}
	case in.File == nil && meta != nil:
		// There is no legitimate absent file: the registry writes it at generation
		// 0 when it is created, before its first mutation, so even generation 1 with
		// no file is a lost file or a restored database.
		rolled(fmt.Sprintf("the registry file is missing, and the database is at generation %d: a restored backup is not told from a lost file", meta.Generation))
	}
}

// loadStoredClients checks every row, quarantining the ones that fail, and
// assesses a rollback. Order of the checks of a row, as the design says: the
// MAC; that the key equals the id; that the id has the shape of a generated one;
// that the JSON decodes with known fields only; then the structure.
func loadStoredClients(in *clientLoad) *clientLoadResult {
	res := &clientLoadResult{}
	// The bounds come before any parsing or hashing: a writer of the database
	// must not make the loader read an unbounded amount. More rows than any
	// registry can hold is not a registry: nothing loads, and the alarm is up.
	//
	// Only a row whose key has the shape of a generated id counts toward the row
	// bound: a key of another shape can never be a client, and a writer must not
	// turn every client off with a heap of keyless rows. Such rows are
	// quarantined by name (the first maxQuarantineReported of them, then one line
	// with the count) and never parsed. A row of the right shape but with no
	// valid MAC still counts: nothing tells it from a client before the MAC.
	total, shaped := 0, 0
	for k, raw := range in.Rows {
		total += len(raw)
		if storedClientID.MatchString(k) {
			shaped++
		}
	}
	if shaped > maxRegistryRows || total > maxRegistryBytes {
		res.RolledBack = true
		res.Why = fmt.Sprintf("the registry holds %d rows and %d bytes; at most %d rows and %d bytes", shaped, total, maxRegistryRows, maxRegistryBytes)
		return res
	}

	keys := make([]string, 0, shaped)
	misshapen := 0
	for k := range in.Rows {
		if !storedClientID.MatchString(k) {
			if misshapen++; misshapen <= maxQuarantineReported {
				res.Quarantined = append(res.Quarantined, quarantinedRow{Key: shown(k), Reason: "the key is not the shape of a generated client ID"})
			}
			continue
		}
		keys = append(keys, k)
	}
	if misshapen > maxQuarantineReported {
		res.Quarantined = append(res.Quarantined, quarantinedRow{Key: "...", Reason: fmt.Sprintf("%d more rows whose key is not the shape of a generated client ID", misshapen-maxQuarantineReported)})
	}
	sort.Strings(keys)
	// A row is part of the registry only with a valid MAC. One without (junk
	// written by somebody with no key) is quarantined BY NAME and the others
	// stay: a writer must not turn every client off by adding a row.
	valid := make(map[string][]byte, len(keys))
	for _, key := range keys {
		raw := in.Rows[key]
		switch {
		case len(raw) > maxClientRowBytes:
			res.Quarantined = append(res.Quarantined, quarantinedRow{Key: shown(key), Reason: "the row is larger than the format allows"})
		default:
			if err := verifyRow(in.Key, clientRowKind, key, raw); err != nil {
				res.Quarantined = append(res.Quarantined, quarantinedRow{Key: shown(key), Reason: err.Error()})
				continue
			}
			valid[key] = raw
		}
	}
	res.Digest = registryDigest(valid)
	res.Valid = valid
	assessRollback(in, res, len(valid))

	for _, key := range keys {
		raw, ok := valid[key]
		if !ok {
			continue
		}
		quarantine := func(why string) {
			res.Quarantined = append(res.Quarantined, quarantinedRow{Key: shown(key), Reason: why})
		}
		var c storedClient
		if err := strictDecode(raw, &c); err != nil {
			quarantine("the row does not decode with known fields only, and no repeated name: " + err.Error())
			continue
		}
		if c.ID != key {
			quarantine("the row's key is not its id")
			continue
		}
		if !storedClientID.MatchString(key) {
			quarantine("the id is not a generated client ID (bc- and 26 base32 characters)")
			continue
		}
		if err := c.validate(); err != nil {
			quarantine(err.Error())
			continue
		}
		lc := &loadedClient{storedClient: &c, Effective: c.Status}
		if c.Status != clientDeleted {
			lc.warnings(in, res)
			if res.RolledBack && (c.Status == clientActive || c.Status == clientDisabled) {
				lc.Effective = clientPending
			}
			// The one policy rule that is refused at load: the ceiling.
			if c.Status == clientActive || c.Status == clientDisabled {
				if !lc.withinCeiling(in) {
					// A client a second administrator approved while it was outside
					// the ceiling (design 6.3) stays as approved: its row says it was
					// outside then (WithinCeiling false) and names the approver. A row
					// recorded inside the ceiling that is outside now has not been
					// seen by a second pair of eyes (design 5.2).
					approved := !c.WithinCeiling && c.approvedByAnother() && c.Status == clientActive
					if !approved {
						lc.Outside, lc.Effective = true, clientPending
					}
				}
			}
		}
		res.Clients = append(res.Clients, lc)
	}
	return res
}

// shown is a row key fit for a log line and an admin page: it comes from the
// database, so it is bounded and quoted.
func shown(key string) string {
	if len(key) > 64 {
		key = key[:64] + "..."
	}
	return fmt.Sprintf("%q", key)
}

func (c *loadedClient) withinCeiling(in *clientLoad) bool {
	rs := make([]redirectURI, 0, len(c.RedirectURIs))
	for _, raw := range c.RedirectURIs {
		// A URI that is not canonical gives the zero value: no host, which no
		// ceiling holds, so the client is outside it.
		r, _ := checkRedirectURI(raw, in.IssuerHost)
		rs = append(rs, r)
	}
	return in.Ceiling != nil && in.Ceiling.withinCeiling(rs, c.Scopes, c.Accounts)
}

// warnings records the policy rules c no longer meets.
func (c *loadedClient) warnings(in *clientLoad, res *clientLoadResult) {
	for _, raw := range c.RedirectURIs {
		if _, err := checkRedirectURI(raw, in.IssuerHost); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("client %s: a redirect URI no longer passes: %v", c.ID, err))
		}
	}
}

var (
	storedAuths   = []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"}
	storedGrants  = []string{"authorization_code", "refresh_token"}
	storedSources = []string{"portal", "dcr"}
)

// approvedByAnother is true when an administrator other than the creator
// approved the row, or the creator approved a request someone else made (a
// revival). A build before the second-administrator rule stored a
// creation inside the ceiling as active with the creator as ApprovedBy: that is
// no second pair of eyes, and validate does not refuse such a row (it served and
// must keep serving), so the invariant is read where approval is relied on.
func (c *storedClient) approvedByAnother() bool {
	if c.ApprovedBy == nil || *c.ApprovedBy == "" {
		return false
	}
	return *c.ApprovedBy != c.CreatedBy || (c.RequestedBy != "" && c.RequestedBy != *c.ApprovedBy)
}

// validate is the structure of a row whose MAC held. The MAC proves who wrote
// it, not that it is well-formed, and a later version of the provider might
// have written what this one cannot serve.
func (c *storedClient) validate() error {
	if c.V != clientRowV {
		return fmt.Errorf("row version %d; this provider reads %d", c.V, clientRowV)
	}
	if !slices.Contains([]string{clientActive, clientDisabled, clientPending, clientDeleted}, c.Status) {
		return errors.New("unknown status")
	}
	if !slices.Contains(storedSources, c.Source) {
		return errors.New("unknown source")
	}
	if n := utf8.RuneCountInString(c.Name); n < 1 || n > 64 || !utf8.ValidString(c.Name) {
		return errors.New("the name is 1 to 64 characters")
	}
	if c.CreatedAt < 0 || c.UpdatedAt < 0 || c.LastUsed < 0 || c.ReviewAt < 0 || c.SecretPrevUntil < 0 || c.DeletedAt < 0 {
		return errors.New("a negative time")
	}
	if c.Status == clientDeleted {
		// A tombstone is an audit record: nothing in it can authenticate or
		// redirect anybody.
		if c.SecretHash != "" || c.SecretHashPrev != "" || len(c.JWKS) > 0 || len(c.RedirectURIs) > 0 {
			return errors.New("a tombstone holds a secret, keys or redirect URIs")
		}
		return nil
	}
	if !slices.Contains(storedAuths, c.Auth) {
		return errors.New("unknown token_endpoint_auth_method")
	}
	if err := c.validateCredential(); err != nil {
		return err
	}
	if len(c.RedirectURIs) == 0 || len(c.RedirectURIs) > maxRedirectURIs {
		return errors.New("1 to 10 redirect URIs")
	}
	for _, r := range c.RedirectURIs {
		u, err := url.Parse(r)
		if err != nil || len(r) > maxRedirectURILen || u.Host == "" || u.Scheme != "https" {
			return errors.New("a redirect URI is not an absolute https URI (loopback is configuration-only)")
		}
	}
	if err := checkScopeList(c.Scopes); err != nil {
		return fmt.Errorf("scopes: %w", err)
	}
	for _, s := range c.Scopes {
		if !slices.Contains(registrableScopes, s) {
			return errors.New("a scope that cannot be registered from the web")
		}
	}
	// Exactly the two grants: a stored client is never a machine identity
	// (RFC 9700 4.15), whatever its row says.
	if !slices.Equal(c.GrantTypes, storedGrants) {
		return errors.New("grant_types are authorization_code and refresh_token, exactly")
	}
	if c.PKCE != "required" {
		return errors.New(`pkce is "required"`)
	}
	if c.Subject != "pairwise" {
		return errors.New(`subject is "pairwise"`)
	}
	if err := (&clientBlock{Accounts: c.Accounts}).checkAccounts(true); err != nil || c.Accounts == nil {
		return errors.New("accounts: local, federated or both")
	}
	if c.RefreshLifetime != "" {
		d, err := time.ParseDuration(c.RefreshLifetime)
		if err != nil || d <= 0 || d > maxStoredRefresh {
			return errors.New("refresh_lifetime is a duration up to 720h")
		}
	}
	return nil
}

// validateCredential checks the secret hashes or the keys the method needs, and
// that it holds nothing for another method.
func (c *storedClient) validateCredential() error {
	isHash := func(s string) bool {
		b, err := base64.RawURLEncoding.DecodeString(s)
		return err == nil && len(b) == sha256.Size
	}
	switch c.Auth {
	case "client_secret_basic", "client_secret_post":
		if c.SecretAlg != secretAlgV1 || !isHash(c.SecretHash) {
			return errors.New("no valid secret hash")
		}
		if c.SecretHashPrev != "" && !isHash(c.SecretHashPrev) {
			return errors.New("no valid previous secret hash")
		}
		if len(c.JWKS) > 0 {
			return errors.New("a secret client holds keys")
		}
	case "private_key_jwt":
		if c.SecretHash != "" || c.SecretHashPrev != "" || c.SecretAlg != "" {
			return errors.New("a key client holds a secret")
		}
		if len(c.JWKS) > maxClientJWKSLen {
			return fmt.Errorf("jwks: at most %d bytes", maxClientJWKSLen)
		}
		// The rules of a configured jwks: no private key, no oct key, no weak one.
		if _, err := loadClientKeys(string(c.JWKS), ""); err != nil {
			return fmt.Errorf("jwks: %w", err)
		}
	case "none":
		if c.SecretHash != "" || c.SecretHashPrev != "" || c.SecretAlg != "" || len(c.JWKS) > 0 {
			return errors.New("a public client holds a credential")
		}
	}
	if c.Auth != "client_secret_basic" && c.Auth != "client_secret_post" && c.SecretPrevUntil != 0 {
		return errors.New("an overlap without a secret")
	}
	// The overlap of a previous secret is at most seven days from the write that
	// began it (design 6.6: 0, 1 h, 24 h or 7 days); a row that says later was
	// not written by a rotation, and its old secret would be good for years.
	if c.SecretPrevUntil != 0 {
		began := max(c.CreatedAt, c.UpdatedAt)
		if c.SecretPrevUntil > began+maxSecretOverlap+60 {
			return errors.New("an overlap longer than the longest the design allows")
		}
	}
	return nil
}

// maxSecretOverlap is the longest overlap of a previous secret, in seconds.
const maxSecretOverlap = 7 * 24 * 3600

// clientsInRows is a convenience for callers that have only the clients.
func (r *clientLoadResult) byID(id string) *loadedClient {
	i, ok := slices.BinarySearchFunc(r.Clients, id, func(c *loadedClient, id string) int { return strings.Compare(c.ID, id) })
	if !ok {
		return nil
	}
	return r.Clients[i]
}
