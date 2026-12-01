package app

// The stored client row (design 4, 5.2 and 5.9).
//
// A client row is AUTHORIZATION POLICY: it decides who may receive identities.
// So every row carries its own MAC, and the loader trusts nothing else:
//
//	Km  = HKDF-SHA-256(ikm = subject salt, info = "go-authn bridge client row v1")
//	mac = HMAC-SHA-256(Km, kind || 0x00 || key || 0x00 || canonical JSON without "mac")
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
// administrator re-approves it.
//
// This slice holds the format, the loader and the rollback check. Nothing calls
// the loader yet: the registry that serves these clients to /authorize and the
// token endpoint is the next slice.

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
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
	return hkdf.Key(sha256.New, salt, nil, clientRowLabel, 32)
}

// canonicalRow is raw without its "mac", with sorted keys and no insignificant
// whitespace. Numbers keep their text. It is best-effort: what is not a JSON
// object, or has data after it, has no valid MAC (rawMAC reads it with
// json.Unmarshal, which refuses both), so verifyRow refuses it there.
func canonicalRow(raw []byte) (map[string]any, []byte) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	_ = dec.Decode(&m)
	delete(m, "mac")
	canon, _ := json.Marshal(m)
	return m, canon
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

// signRow marshals v, which must have a "mac" field, with its MAC set.
func signRow(km []byte, kind, key string, v any, setMAC func(string)) ([]byte, error) {
	setMAC("")
	// A value that cannot be marshalled fails at the final Marshal below.
	raw, _ := json.Marshal(v)
	_, canon := canonicalRow(raw)
	setMAC(base64.RawURLEncoding.EncodeToString(rowMAC(km, kind, key, canon)))
	return json.Marshal(v)
}

// signClientRow is what is stored for c under key c.ID.
func signClientRow(km []byte, c *storedClient) ([]byte, error) {
	if c.V == 0 {
		c.V = clientRowV
	}
	return signRow(km, clientRowKind, c.ID, c, func(m string) { c.MAC = m })
}

// verifyRow says whether raw, stored under kind and key, carries a valid MAC.
func verifyRow(km []byte, kind, key string, raw []byte) (map[string]any, error) {
	m, canon := canonicalRow(raw)
	got, _ := rawMAC(raw)
	want, _ := base64.RawURLEncoding.DecodeString(got)
	if !hmac.Equal(want, rowMAC(km, kind, key, canon)) {
		return nil, errors.New("the MAC does not match: the row was changed, or is signed with another salt")
	}
	return m, nil
}

func rawMAC(raw []byte) (string, bool) {
	var probe struct {
		MAC string `json:"mac"`
	}
	if json.Unmarshal(raw, &probe) != nil {
		return "", false
	}
	return probe.MAC, probe.MAC != ""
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
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	// Whatever else went wrong reading it left no content with a valid MAC.
	if _, err := verifyRow(km, "registry-file", registryFileName, raw); err != nil {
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

func strictDecode(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	// Data after the value never gets here: the row's MAC was read with
	// json.Unmarshal first, which refuses it.
	return dec.Decode(v)
}

// assessRollback decides whether the registry was rolled back or replayed:
//   - the registry row is missing or fails its MAC, while there are rows or a
//     file says there was a registry;
//   - the digest of the rows is not the one the registry row recorded (a row was
//     replaced or removed without the registry knowing);
//   - the file is untrustworthy, or its generation is higher than the
//     database's, or equal with another digest.
//
// A database AHEAD of the file is not one: the provider crashed between the two
// writes, and the file is rewritten (UpdateFile).
func assessRollback(in *clientLoad, res *clientLoadResult) {
	rolled := func(why string) {
		if !res.RolledBack {
			res.RolledBack, res.Why = true, why
		}
	}
	var meta *registryMeta
	switch {
	case in.Meta == nil:
		if len(in.Rows) > 0 {
			rolled("the registry row is missing, while client rows exist")
		}
		if in.File != nil && in.File.Generation > 0 {
			rolled(fmt.Sprintf("the registry row is missing, and the file records generation %d", in.File.Generation))
		}
	default:
		var m registryMeta
		if _, err := verifyRow(in.Key, registryKind, registryMetaKey, in.Meta); err != nil {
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
		case meta.Generation > in.File.Generation:
			res.UpdateFile = true
		}
	case in.File == nil && !in.FileBad && meta != nil:
		res.UpdateFile = true // a first start, or the file was lost
	}
}

// loadStoredClients checks every row, quarantining the ones that fail, and
// assesses a rollback. Order of the checks of a row, as the design says: the
// MAC; that the key equals the id; that the id has the shape of a generated one;
// that the JSON decodes with known fields only; then the structure.
func loadStoredClients(in *clientLoad) *clientLoadResult {
	res := &clientLoadResult{Digest: registryDigest(in.Rows)}
	assessRollback(in, res)

	keys := make([]string, 0, len(in.Rows))
	for k := range in.Rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		raw := in.Rows[key]
		quarantine := func(why string) {
			res.Quarantined = append(res.Quarantined, quarantinedRow{Key: shown(key), Reason: why})
		}
		if len(raw) > maxClientRowBytes {
			quarantine("the row is larger than the format allows")
			continue
		}
		m, err := verifyRow(in.Key, clientRowKind, key, raw)
		if err != nil {
			quarantine(err.Error())
			continue
		}
		if id, _ := m["id"].(string); id != key {
			quarantine("the row's key is not its id")
			continue
		}
		if !storedClientID.MatchString(key) {
			quarantine("the id is not a generated client ID (bc- and 26 base32 characters)")
			continue
		}
		var c storedClient
		if err := strictDecode(raw, &c); err != nil {
			quarantine("the row does not decode with known fields only")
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
					lc.Outside, lc.Effective = true, clientPending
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
		if err != nil || len(r) > maxRedirectURILen || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("a redirect URI is not an absolute http(s) URI")
		}
		if u.Scheme == "http" && c.Auth != "none" {
			return errors.New("a loopback redirect URI is for a public client")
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
	return nil
}

// clientsInRows is a convenience for callers that have only the clients.
func (r *clientLoadResult) byID(id string) *loadedClient {
	i, ok := slices.BinarySearchFunc(r.Clients, id, func(c *loadedClient, id string) int { return strings.Compare(c.ID, id) })
	if !ok {
		return nil
	}
	return r.Clients[i]
}
