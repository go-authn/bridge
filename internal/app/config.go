// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-authn/saml"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"golang.org/x/crypto/ssh"
)

// A config is one HCL file, or a directory of them read as one.
type config struct {
	// Issuer is this provider's name, and the URL everything else hangs
	// from: /.well-known/openid-configuration, /authorize, /saml/acs. It is
	// compared WHOLE by every relying party, so it is written once here and
	// never derived from a request's Host header.
	Issuer string `hcl:"issuer"`

	// Listen is where to answer. Loopback by default: the usual shape is a
	// TLS reverse proxy in front, and a provider that appears on every
	// interface the moment it starts is a decision somebody should make on
	// purpose.
	Listen string `hcl:"listen,optional"`

	// CertFile and KeyFile serve TLS directly, re-read when they change
	// (tls.go).
	CertFile string `hcl:"cert_file,optional"`
	KeyFile  string `hcl:"key_file,optional"`

	// ACME serves TLS with a certificate from an ACME CA instead: Let's
	// Encrypt, or GÃANT TCS (HARICA) with External Account Binding.
	ACME *acmeBlock `hcl:"acme,block"`

	// SigningKeyFile is the RSA key that signs tokens (PEM). `authn-bridge keygen`
	// writes one. It is a file, not generated at start: a key that changes
	// at every restart invalidates every token every relying party holds.
	SigningKeyFile string `hcl:"signing_key_file"`

	// RetiredSigningKeyFiles are keys that signed before the current one.
	// They sign nothing any more and stay PUBLISHED, because a verifier can
	// only check a signature whose key it can still fetch: an OpenPubkey PK
	// Token lives a day or a week, long after the ID token inside it
	// expired, and the openpubkey verifier never looks for old keys. Keep a
	// retired key here at least as long as the longest PK Token lifetime any
	// verifier allows.
	RetiredSigningKeyFiles []string `hcl:"retired_signing_key_files,optional"`

	// AccessTokenKeyFile signs access tokens instead of SigningKeyFile: a P-256
	// key, for ES256, whose signature is 86 characters where a 3072-bit RSA
	// one is 512 -- what brings a token under the 1023 characters OpenSSH
	// takes as a keyboard-interactive answer (ssh-oidc). ID tokens stay RS256.
	// `authn-bridge keygen --access-token-key` writes one. A retired one goes in
	// retired_signing_key_files like any other.
	AccessTokenKeyFile string `hcl:"access_token_key_file,optional"`

	// SubjectSaltFile holds the secret that pairwise subjects are derived
	// with. â Required, and a file: SATOSA generates one at random when it
	// is not configured, and every "sub" then changes at every restart --
	// every relying party sees everybody as a new person.
	SubjectSaltFile string `hcl:"subject_salt_file"`

	// State keeps refresh tokens and the access tokens honoured at /userinfo
	// in a database, so that a restart logs nobody out (state.go). Absent,
	// they live in memory.
	State *stateBlock `hcl:"state,block"`

	// TrustedProxies are the reverse proxies whose X-Forwarded-For is
	// believed, as addresses or prefixes (limits.go).
	TrustedProxies []string `hcl:"trusted_proxies,optional"`

	// RequestsPerMinute is how many logins, device grants and ACS posts an
	// address may start a minute: 120 by default, 0 for no limit.
	RequestsPerMinute *int `hcl:"requests_per_minute,optional"`

	// SSF is a Shared Signals transmitter: session-revoked events for
	// receivers that verify this provider's tokens on their own (ssf.go).
	SSF *ssfBlock `hcl:"ssf,block"`

	// DisabledFile keeps the people and institutions an operator has
	// disabled through the admin API. Without it the API refuses to
	// disable anybody: a restart would forget them.
	DisabledFile string `hcl:"disabled_file,optional"`

	// CertificatesFile records every SSH and X.509 certificate issued, and
	// which are revoked (certstore.go). Required with ssh_ca or x509_ca.
	CertificatesFile string `hcl:"certificates_file,optional"`

	SAML *samlBlock `hcl:"saml,block"`

	// Local is the accounts this provider holds itself, as one more place
	// people can log in (local.go). Optional, and beside saml, not instead of
	// it: saml is still required.
	Local *localBlock `hcl:"local,block"`

	// Notify is where the events about a person's passkeys go (a key added, a
	// removal requested, cancelled or done): a signed webhook, which whatever
	// sends mail for the deployment turns into the mail (account_removal.go).
	// Optional, and only with a local block.
	Notify *notifyBlock `hcl:"notify,block"`
	// Mail is the e-mail notice of a deferred passkey removal (mail.go).
	Mail *mailBlock `hcl:"mail,block"`

	// Home is the optional title and list of links on the home page (home.go).
	Home *homeBlock `hcl:"home,block"`

	// Branding is the deployment's name, logo, accent colour and support link
	// on the pages (branding.go). Absent: the neutral go-authn theme.
	Branding *brandingBlock `hcl:"branding,block"`

	Claims  *claimsBlock  `hcl:"claims,block"`
	Clients []clientBlock `hcl:"client,block"`

	// ClientRegistration is the ceiling of the clients registered from the web
	// portal. Absent, the feature is off.
	ClientRegistration *clientRegistrationBlock `hcl:"client_registration,block"`

	// SSHCA certifies SSH keys for federated people.
	SSHCA *sshCABlock `hcl:"ssh_ca,block"`

	// X509CA issues X.509 client certificates for NFS over TLS (x509ca.go).
	X509CA *x509CABlock `hcl:"x509_ca,block"`

	// Kerberos has a realm's KDC issue a TGT to a person who logged in here
	// with no password (kerberos.go).
	Kerberos *kerberosBlock `hcl:"kerberos,block"`

	// WireGuard keeps the WireGuard public keys people register, and serves
	// a gateway the signed list of them (wireguard.go).
	WireGuard *wireguardBlock `hcl:"wireguard,block"`

	// Admin serves the gRPC administration API (proto/bridge/admin/v1).
	// Absent, there is none.
	Admin *adminBlock `hcl:"admin,block"`

	// Metrics serves /healthz, /readyz and /metrics on a listener of its
	// own. Absent, there are none.
	Metrics *metricsBlock `hcl:"metrics,block"`

	// Lifetimes. The defaults are short on purpose: a bearer token is
	// whoever holds it, and the federation says nothing when somebody
	// leaves.
	CodeLifetime    string `hcl:"code_lifetime,optional"`     // 1m
	TokenLifetime   string `hcl:"token_lifetime,optional"`    // 1h
	IDTokenLifetime string `hcl:"id_token_lifetime,optional"` // 5m

	files []string
	// outsideService is set by `check`: the command runs outside the service's
	// unit, where a systemd credential cannot be resolved (mail.go).
	outsideService bool
	brand          *brand

	trustedProxies []netip.Prefix

	signingKey  *signingKey // ID tokens, and access tokens unless accessKey
	accessKey   *signingKey // access tokens: signingKey, or access_token_key_file
	retiredKeys []*signingKey
	salt        []byte
	metaCert    *x509.Certificate
	codeTTL     time.Duration
	tokenTTL    time.Duration
	idTokenTTL  time.Duration
}

// defaultMetadataMaxSize is saml.metadata_max_size when it is left out: room
// for a national federation's aggregate, a few MB, to grow more than tenfold.
const defaultMetadataMaxSize = 32 << 20

// The SAML side: who this is in the federation, and which federation.
type samlBlock struct {
	// EntityID is this SP's name in the federation. The issuer + "/saml" by
	// default.
	EntityID string `hcl:"entity_id,optional"`

	// KeyFile and CertFile: the SP's key, which IdPs encrypt assertions to.
	KeyFile  string `hcl:"key_file"`
	CertFile string `hcl:"cert_file"`

	// MetadataURL is the federation's IdP metadata:
	// https://pub.federation.renater.fr/metadata/fer/idps.xml for RENATER.
	MetadataURL string `hcl:"metadata_url"`

	// MetadataMaxSize is the largest metadata document read, in bytes: 32 MiB
	// (33554432) by default. An aggregate of many federations, such as
	// eduGAIN's (about 97 MB), needs more. Zero or less is refused.
	MetadataMaxSize *int64 `hcl:"metadata_max_size,optional"`

	// MetadataCertFile is the federation's metadata signing certificate, and
	// MetadataFingerprint its SHA-256 fingerprint as the federation
	// publishes it. â Both are required: the certificate is checked against
	// the fingerprint at every start, so a file replaced on disk is noticed
	// rather than trusted.
	MetadataCertFile    string `hcl:"metadata_cert_file"`
	MetadataFingerprint string `hcl:"metadata_fingerprint"`

	// Discovery is an external discovery service to send people to, e.g.
	// https://discovery.renater.fr/renater. Without it, this provider shows
	// its own list of IdPs.
	Discovery string `hcl:"discovery,optional"`

	// IdPs restricts login to these entity IDs. Empty is every IdP of the
	// federation. RENATER's discovery service cannot be restricted, so a
	// list here and `discovery` together are refused.
	IdPs []string `hcl:"idps,optional"`

	// Names, Descriptions and the rest go in the SP's metadata, which is
	// what gets registered with the federation.
	Names            map[string]string `hcl:"names,optional"`
	Descriptions     map[string]string `hcl:"descriptions,optional"`
	InformationURL   string            `hcl:"information_url,optional"`
	PrivacyStatement string            `hcl:"privacy_statement_url,optional"`
	Technical        string            `hcl:"technical_contact,optional"`

	// Organization, Contacts and UI are optional: left out, the metadata is
	// what it was before they existed. Each is checked at start
	// (saml.Description.Validate), so an invalid value refuses to start rather
	// than being published to a federation.
	Organization *organizationBlock `hcl:"organization,block"`
	Contacts     []contactBlock     `hcl:"contact,block"`
	UI           *uiBlock           `hcl:"ui,block"`
}

// organizationBlock is md:Organization (saml-metadata-2.0-os 2.3.2.1): all
// three maps are by language, and each needs at least one entry.
type organizationBlock struct {
	Names        map[string]string `hcl:"names"`
	DisplayNames map[string]string `hcl:"display_names"`
	URLs         map[string]string `hcl:"urls"`
}

// contactBlock is one md:ContactPerson, written after technical_contact's.
// type is technical, support, administrative, billing or other; security
// marks the REFEDS security contact and needs type "other".
type contactBlock struct {
	Type      string `hcl:"type"`
	Security  bool   `hcl:"security,optional"`
	GivenName string `hcl:"given_name,optional"`
	Email     string `hcl:"email"`
}

// uiBlock is what mdui:UIInfo holds beyond names and descriptions: logos (an
// https URL, and the width and height in pixels), and the information and
// privacy statement pages by language.
type uiBlock struct {
	Logos                []logoBlock       `hcl:"logo,block"`
	InformationURLs      map[string]string `hcl:"information_urls,optional"`
	PrivacyStatementURLs map[string]string `hcl:"privacy_statement_urls,optional"`
}

type logoBlock struct {
	URL    string `hcl:"url"`
	Width  int    `hcl:"width"`
	Height int    `hcl:"height"`
	Lang   string `hcl:"lang,optional"`
}

// description is the saml.Description this block stands for, with the
// Attributes left to the caller.
func (s *samlBlock) description() saml.Description {
	d := saml.Description{
		Names:            s.Names,
		Descriptions:     s.Descriptions,
		InformationURL:   s.InformationURL,
		PrivacyStatement: s.PrivacyStatement,
		Technical:        s.Technical,
	}
	if o := s.Organization; o != nil {
		d.Organization = &saml.Organization{Names: o.Names, DisplayNames: o.DisplayNames, URLs: o.URLs}
	}
	for _, c := range s.Contacts {
		d.Contacts = append(d.Contacts, saml.Contact{Type: c.Type, Security: c.Security, GivenName: c.GivenName, Email: c.Email})
	}
	if u := s.UI; u != nil {
		for _, l := range u.Logos {
			d.Logos = append(d.Logos, saml.Logo{URL: l.URL, Width: l.Width, Height: l.Height, Lang: l.Lang})
		}
		d.InformationURLs = u.InformationURLs
		d.PrivacyStatementURLs = u.PrivacyStatementURLs
	}
	return d
}

// The administration API's listener.
type adminBlock struct {
	// Listen is unix:///path/to/socket (mode 0600) or host:port. TCP needs
	// the three TLS files -- mutual TLS -- loopback included: every local
	// user can reach 127.0.0.1.
	Listen       string `hcl:"listen"`
	TLSCertFile  string `hcl:"tls_cert_file,optional"`
	TLSKeyFile   string `hcl:"tls_key_file,optional"`
	ClientCAFile string `hcl:"client_ca_file,optional"`
	// Reflection lets grpcurl and friends list the services. Off by default.
	Reflection bool `hcl:"reflection,optional"`
}

// The health and metrics listener.
type metricsBlock struct {
	// Listen is host:port, e.g. 127.0.0.1:9101. Never the public listener.
	Listen string `hcl:"listen"`
}

// An SSH certificate authority.
type sshCABlock struct {
	// KeyFile is the CA's private key in OpenSSH format (`authn-bridge keygen
	// --ssh-ca`). Its public half is what go-fileshare's
	// trusted_user_ca_file holds.
	KeyFile string `hcl:"key_file"`

	// Validity is how long a certificate lives: 12h by default, never
	// longer than the IdP's session when it said when that ends. Revoked
	// ones are listed in /ssh/krl until then, for servers that fetch it.
	Validity string `hcl:"validity,optional"`

	signer   ssh.Signer
	validity time.Duration
}

// The WireGuard key registry.
type wireguardBlock struct {
	// Lifetime is how long a registered key is listed: 24h by default. A
	// client registers its key again to keep it, as it would heartbeat; a
	// device that stops is dropped by every gateway when this runs out.
	Lifetime string `hcl:"lifetime,optional"`
	// MaxKeys is how many keys one person may hold at once, a device each:
	// 10 by default.
	MaxKeys int `hcl:"max_keys,optional"`

	lifetime time.Duration
}

// How what the IdP said becomes claims.
type claimsBlock struct {
	// Username is the SAML attribute that becomes preferred_username: "eppn"
	// (the default), "subject_id", "uid" or "mail". It is what a relying
	// party such as go-fileshare calls the person.
	Username string `hcl:"username,optional"`

	// Groups are the attributes that become the "groups" claim:
	// "entitlement", "scoped_affiliation", "affiliation", "is_member_of".
	// Entitlements by default.
	Groups []string `hcl:"groups,optional"`

	// TrustedGroups names, by IdP entity ID, namespaces that IdP may assert
	// groups in beyond its own scopes: a community proxy (eduTEAMS, say)
	// asserting urn:geant:eduteams.org:... for people of many institutions.
	// Each is a prefix of the value. Only read when more than one IdP may
	// log in; with exactly one, that IdP is trusted for every value.
	TrustedGroups map[string][]string `hcl:"trusted_groups,optional"`

	// oneIdP is set at load: saml { idps } lists exactly one IdP.
	oneIdP bool

	// localScope is the local block's scope, set at load, "" without one.
	localScope string
}

// One relying party.
type clientBlock struct {
	ID string `hcl:"id,label"`

	// SecretFile holds the client secret. Without one this is a PUBLIC
	// client -- a single-page app, a command-line tool -- which PKCE
	// protects in place of a secret.
	SecretFile string `hcl:"secret_file,optional"`

	// Scopes, when set, are the only scopes this client may ask for: /authorize
	// refuses any other with invalid_scope. Absent, the client may ask for every
	// scope the bridge offers (the behaviour before this field existed), gated
	// only by its own flags such as ssh_certificates.
	Scopes []string `hcl:"scopes,optional"`

	// RedirectURIs are compared EXACTLY (RFC 9700 2.1), except that a
	// loopback redirect may use any port (RFC 8252 7.3), which is how a
	// command-line tool listens.
	RedirectURIs []string `hcl:"redirect_uris,optional"`

	// PostLogoutRedirectURIs are where RP-Initiated Logout 1.0 may send the person
	// after logout (post_logout_redirect_uri): compared EXACTLY, and never any
	// other (logout.go). Absent, logout ends the session and shows a page.
	PostLogoutRedirectURIs []string `hcl:"post_logout_redirect_uris,optional"`

	// Accounts says which kind of account may sign in to this client: "local"
	// (a local account, with a passkey), "federated" (a person of a SAML
	// IdP), or both. Absent, both. Held at the authorization endpoint, where
	// a login is offered, when a login ends, and at every token issued (code,
	// refresh, device) -- see accountsRefused.
	Accounts []string `hcl:"accounts,optional"`

	// Audience is what the access token is addressed to, e.g. "fileshare".
	// The client ID when empty.
	Audience []string `hcl:"audience,optional"`

	// Subject is "public" (the same sub for every client, the default) or
	// "pairwise" (a different one per client, OIDC Core 8.1).
	Subject string `hcl:"subject,optional"`

	// Name is shown to people when they are asked to approve a device.
	Name string `hcl:"name,optional"`

	// Device lets this client use the device authorization grant (RFC 8628):
	// a command-line tool or a WebDAV client with no browser of its own shows
	// a code, and the person logs in on any other device. A client that only
	// does this needs no redirect URI.
	Device bool `hcl:"device,optional"`

	// RefreshLifetime turns on refresh tokens, and bounds them: a refresh
	// token lives this long from the LOGIN, however often it is rotated.
	// The federation is not asked again in that time, so this is how long
	// somebody who has left keeps access. Off by default.
	RefreshLifetime string `hcl:"refresh_lifetime,optional"`

	// SSHCertificates lets tokens of this client, with the "ssh" scope, have
	// an SSH public key certified by the ssh_ca block -- which is how a
	// federated person reaches go-fileshare over SFTP.
	SSHCertificates bool `hcl:"ssh_certificates,optional"`

	// The SSH certificate's profile, for this client's certificates alone
	// (sshprofile.go). Every one is optional and, left out, is the profile
	// above unchanged: the preferred_username, no permit-* extension, the
	// ssh_ca validity. Together they make the EuroHPC Federation Platform
	// SSH CA's profile; each needs ssh_certificates.
	//
	// SSHPrincipalClaim is the claim the one principal is taken from:
	// "preferred_username" (the default), "voperson_id" (EFP's CUID; the
	// SAML subject-id), "eduperson_principal_name" or "sub". The eduperson
	// ones are released by the "eduperson" scope, which the token must hold.
	SSHPrincipalClaim string `hcl:"ssh_principal_claim,optional"`
	// SSHExtensions are the OpenSSH permit-* extensions granted: permit-pty,
	// permit-user-rc, permit-port-forwarding, permit-agent-forwarding,
	// permit-X11-forwarding. None by default.
	SSHExtensions []string `hcl:"ssh_extensions,optional"`
	// SSHSourceAddress is the source-address critical option: the addresses
	// or CIDR prefixes the certificate may be used from. None by default.
	SSHSourceAddress []string `hcl:"ssh_source_address,optional"`
	// SSHValidity shortens the ssh_ca validity for this client ("1h" for
	// EFP); never longer than it.
	SSHValidity string `hcl:"ssh_validity,optional"`
	// SSHDomainGrants are the domain patterns put in GÉANT's
	// ssh-domain-grant@core.aai.geant.org extension: the hosting entities
	// the certificate is meant for.
	SSHDomainGrants []string `hcl:"ssh_domain_grants,optional"`

	// X509Certificates lets tokens of this client, with the "nfs" scope,
	// have an X.509 client certificate issued by the x509_ca block -- which
	// is how NFS over TLS (RFC 9289) names a federated person.
	X509Certificates bool `hcl:"x509_certificates,optional"`

	// KerberosTickets lets tokens of this client, with the "kerberos" scope,
	// have the realm's KDC issue a TGT for the person (the kerberos block).
	KerberosTickets bool `hcl:"kerberos_tickets,optional"`

	// AccessTokenGroups, false, leaves the person's groups out of this
	// client's access tokens. For a client whose token is pasted as an SSH
	// keyboard-interactive answer -- ssh-oidc's oidc-agent and mccli --
	// where OpenSSH reads 1023 characters and every group adds its whole
	// URN, so that nothing bounds the token's length; motley-cue reads the
	// groups at /userinfo anyway (scope groups or eduperson). A resource
	// server that decides from the token alone, go-fileshare among them,
	// needs them in it: true by default, so nil is true (tokenGroups).
	AccessTokenGroups *bool `hcl:"access_token_groups,optional"`

	// IDTokenClaims puts the claims the scopes release (profile, email,
	// eduperson) in the ID token as well as at /userinfo: for a client whose
	// ID token is itself the credential, such as opkssh, matching people by
	// email. Off by default (OIDC Core 5.4).
	IDTokenClaims bool `hcl:"id_token_claims,optional"`

	// WireGuardKeys lets tokens of this client, with the "wireguard" scope,
	// register a WireGuard public key for the person -- how a VPN client
	// such as claimward's enrols a device.
	WireGuardKeys bool `hcl:"wireguard_keys,optional"`

	// WireGuardPeers makes this confidential client a gateway: with client
	// credentials and the "wireguard_peers" scope it reads the signed list
	// of the keys registered through the clients named here.
	WireGuardPeers []string `hcl:"wireguard_peers,optional"`

	// SSFReceiver lets this confidential client get a token for the ssf
	// scope with client credentials, and poll the SSF transmitter.
	SSFReceiver bool `hcl:"ssf_receiver,optional"`

	// SSFSubjectFormat is how this receiver's events name the person:
	// "aliases" (the default), their account, acct:username, which is what
	// go-fileshare matches; or "iss_sub", this provider's issuer and the
	// public sub, one of the two formats the CAEP Interoperability Profile
	// (2.5) has transmitters send.
	SSFSubjectFormat string `hcl:"ssf_subject_format,optional"`

	// PKCE is "required" (the default): every authorization request carries
	// an S256 code_challenge. "or_nonce" lets a CONFIDENTIAL client send an
	// OpenID nonce instead, as RFC 9700 2.1.1 allows -- for relying parties,
	// certified ones among them, that protect the code with the nonce and
	// send no PKCE. A public client has no such choice (RFC 9700: MUST).
	PKCE string `hcl:"pkce,optional"`

	// JWKS or JWKSFile registers the public keys this CONFIDENTIAL client
	// authenticates with, by private_key_jwt (RFC 7523 2.2): a JWK Set, inline
	// or in a file, RS256, ES256 (P-256) or EdDSA. Instead of secret_file,
	// never with it -- a machine then holds a key and no password. Read at
	// load; a rotation is a new key added to the set and a reload.
	JWKS     string `hcl:"jwks,optional"`
	JWKSFile string `hcl:"jwks_file,optional"`

	keys        *jose.JSONWebKeySet
	secret      string
	refreshTTL  time.Duration
	sshValidity time.Duration // ssh_validity, or the ssh_ca validity

	// What a client registered from the portal knows about its registration
	// (design 5.8). A configured client has none of it. Slice 2, which loads
	// the stored rows, fills them from the row's created_by, created_at and
	// review_at; until then only tests set them.
	registeredBy string
	registeredAt time.Time
	reviewAt     time.Time

	// A stored client (clientregistry.go) is a clientBlock built from its row at
	// every lookup. stored marks it; grants is its allow-list of grant types
	// (nil for a configured client, whose set is implicit in its flags); and the
	// secret is not held: only the keyed hashes of it, current and previous
	// (secretHashPrev is accepted until secretPrevUntil).
	stored          bool
	storedAuth      string // the token_endpoint_auth_method the row records
	grants          []string
	secretHash      string
	secretHashPrev  string
	secretPrevUntil time.Time
}

// public says the client has no secret and no key: a PKCE-only client. A stored
// client with a secret hash is confidential.
func (c *clientBlock) public() bool {
	return c.secret == "" && c.secretHash == "" && c.keys == nil
}

func loadConfig(paths []string) (*config, error) { return loadConfigIn(paths, false) }

// loadConfigIn is loadConfig; outside says the command is not the service (the
// `check` subcommand), so a systemd credential that only the unit can resolve is
// reported, not failed (mailBlock.check).
func loadConfigIn(paths []string, outside bool) (*config, error) {
	files, err := hclFiles(paths)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("no configuration: give --config a file or a directory of .hcl files")
	}
	p := hclparse.NewParser()
	var bodies []*hcl.File
	for _, f := range files {
		hf, diags := p.ParseHCLFile(f)
		if diags.HasErrors() {
			return nil, diags
		}
		bodies = append(bodies, hf)
	}
	var c config
	body := hcl.MergeFiles(bodies)
	if diags := gohcl.DecodeBody(body, nil, &c); diags.HasErrors() {
		return nil, explainAccountBlocks(bodies, diags)
	}
	if c.Local != nil {
		if err := accountsPlace(c.Local.AccountsFile, paths); err != nil {
			return nil, err
		}
	}
	c.files = files
	c.outsideService = outside
	if err := c.check(); err != nil {
		// check may have opened the database before something after it was
		// refused.
		c.close()
		return nil, err
	}
	return &c, nil
}

// readAsConfiguration says which --config path would read file as
// configuration: the path itself, or a directory holding it whose *.hcl glob
// it matches. The file need not exist yet -- `local-account invite` creates
// it -- so the directory is compared, not the file. go-authn/bridge#99: the
// accounts file documented under /etc/authn-bridge was read as configuration
// once it held an account, and the bridge stopped starting.
func readAsConfiguration(file string, paths []string) (string, bool) {
	dir, err := os.Stat(filepath.Dir(file))
	if err != nil {
		return "", false
	}
	fi, ferr := os.Stat(file)
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !st.IsDir() {
			if (ferr == nil && os.SameFile(fi, st)) || filepath.Clean(p) == filepath.Clean(file) {
				return p, true
			}
			continue
		}
		if m, _ := filepath.Match("*.hcl", filepath.Base(file)); m && os.SameFile(dir, st) {
			return p, true
		}
	}
	return "", false
}

// accountsPlace refuses an accounts_file that --config would read as
// configuration (see readAsConfiguration).
func accountsPlace(accounts string, paths []string) error {
	p, ok := readAsConfiguration(accounts, paths)
	if !ok {
		return nil
	}
	return fmt.Errorf("accounts_file %q is read as configuration through --config %s (every *.hcl file of a configuration directory is), so the first account written to it would stop the bridge from starting: put it in a directory of its own, such as /etc/authn-bridge-local/accounts.hcl", accounts, p)
}

// explainAccountBlocks turns the decoding error of a configuration that holds
// account blocks -- an accounts file already sitting where --config reads --
// into one that names the file and the remedy. Otherwise it returns diags.
func explainAccountBlocks(bodies []*hcl.File, diags hcl.Diagnostics) error {
	for _, f := range bodies {
		b, ok := f.Body.(*hclsyntax.Body)
		if !ok {
			continue
		}
		for _, blk := range b.Blocks {
			if blk.Type == "account" {
				return fmt.Errorf("%s holds account blocks: it is a local accounts file, read as configuration because --config reads every *.hcl file of its directory; move it to a directory of its own, such as /etc/authn-bridge-local/accounts.hcl, and point accounts_file at it: %w", blk.TypeRange.Filename, diags)
			}
		}
	}
	return diags
}

func hclFiles(paths []string) ([]string, error) {
	var out []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		m, err := filepath.Glob(filepath.Join(p, "*.hcl"))
		if err != nil {
			return nil, err
		}
		slices.Sort(m)
		out = append(out, m...)
	}
	return out, nil
}

// nestedEntityIDs finds two entity IDs where one is the other followed by "!":
// a subject is written entity ID + "!" + identifier, so the longer of the two
// is also a subject of the shorter, and the records kept under each could not
// be told apart.
func nestedEntityIDs(ids []string) (outer, inner string, found bool) {
	for _, a := range ids {
		for _, b := range ids {
			if a != b && strings.HasPrefix(b, a+"!") {
				return a, b, true
			}
		}
	}
	return "", "", false
}

// check is everything that can be said wrong about a configuration before
// anybody tries to log in through it.
func (c *config) check() error {
	u, err := url.Parse(c.Issuer)
	if err != nil {
		return fmt.Errorf("issuer: %w", err)
	}
	// OIDC Core 2: https, no query, no fragment. A trailing slash is
	// dropped, because relying parties compare the issuer whole and half of
	// them strip it.
	if u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname())) {
		return fmt.Errorf("issuer %q: an issuer is https (http only on loopback, for testing)", c.Issuer)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return fmt.Errorf("issuer %q: no query, no fragment, and a host", c.Issuer)
	}
	c.Issuer = strings.TrimRight(c.Issuer, "/")
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return errors.New("cert_file and key_file go together")
	}
	if c.ACME != nil {
		if c.CertFile != "" {
			return errors.New("acme and cert_file: one or the other")
		}
		if err := c.ACME.check(c.Issuer); err != nil {
			return fmt.Errorf("acme: %w", err)
		}
	}
	if sc, ok := c.certConfig(func(string, ...any) {}); ok {
		if err := sc.Check(); err != nil {
			return fmt.Errorf("tls: %w", err)
		}
	}

	if c.signingKey, err = loadSigningKey(c.SigningKeyFile); err != nil {
		return fmt.Errorf("signing_key_file: %w", err)
	}
	if c.signingKey.ec != nil {
		return errors.New("signing_key_file: ID tokens are RS256 (OpenID Connect requires it, OpenPubkey needs it): an RSA key; a P-256 key goes in access_token_key_file")
	}
	c.accessKey = c.signingKey
	if c.AccessTokenKeyFile != "" {
		if c.accessKey, err = loadSigningKey(c.AccessTokenKeyFile); err != nil {
			return fmt.Errorf("access_token_key_file: %w", err)
		}
		if c.accessKey.kid == c.signingKey.kid {
			return errors.New("access_token_key_file is signing_key_file: give it a key of its own, or leave it out")
		}
	}
	for _, f := range c.RetiredSigningKeyFiles {
		k, err := loadSigningKey(f)
		if err != nil {
			return fmt.Errorf("retired_signing_key_files: %w", err)
		}
		if k.kid == c.signingKey.kid || k.kid == c.accessKey.kid {
			return fmt.Errorf("retired_signing_key_files: %s is a current signing key", f)
		}
		c.retiredKeys = append(c.retiredKeys, k)
	}
	if c.salt, err = os.ReadFile(c.SubjectSaltFile); err != nil {
		return fmt.Errorf("subject_salt_file: %w", err)
	}
	if len(c.salt) < 32 {
		return fmt.Errorf("subject_salt_file: %d bytes, where 32 are required", len(c.salt))
	}

	for name, spec := range map[string]struct {
		in  string
		def time.Duration
		out *time.Duration
	}{
		"code_lifetime":     {c.CodeLifetime, time.Minute, &c.codeTTL},
		"token_lifetime":    {c.TokenLifetime, time.Hour, &c.tokenTTL},
		"id_token_lifetime": {c.IDTokenLifetime, 5 * time.Minute, &c.idTokenTTL},
	} {
		*spec.out = spec.def
		if spec.in != "" {
			d, err := time.ParseDuration(spec.in)
			if err != nil || d <= 0 {
				return fmt.Errorf("%s = %q: a positive duration like \"1h\"", name, spec.in)
			}
			*spec.out = d
		}
	}
	// RFC 6749 4.1.2: a code lives ten minutes at most.
	if c.codeTTL > 10*time.Minute {
		return fmt.Errorf("code_lifetime = %s: an authorization code lives ten minutes at most", c.codeTTL)
	}

	if c.SAML == nil {
		return errors.New("a saml block is required: it is where people log in")
	}
	s := c.SAML
	if s.EntityID == "" {
		s.EntityID = c.Issuer + "/saml"
	}
	switch {
	case s.MetadataMaxSize == nil:
		n := int64(defaultMetadataMaxSize)
		s.MetadataMaxSize = &n
	case *s.MetadataMaxSize <= 0:
		return fmt.Errorf("saml: metadata_max_size = %d: a positive number of bytes", *s.MetadataMaxSize)
	}
	if s.MetadataCertFile == "" || s.MetadataFingerprint == "" {
		return errors.New("saml: metadata_cert_file and metadata_fingerprint are both required")
	}
	if c.metaCert, err = pinnedCert(s.MetadataCertFile, s.MetadataFingerprint); err != nil {
		return fmt.Errorf("saml: %w", err)
	}
	if s.Discovery != "" && len(s.IdPs) > 0 {
		return errors.New("saml: an external discovery service lists every IdP; with `idps` restricted, leave `discovery` out and this provider lists them itself")
	}
	if len(s.Names) == 0 {
		s.Names = map[string]string{"en": u.Host}
	}
	if err := s.description().Validate(); err != nil {
		return fmt.Errorf("saml: %w", err)
	}

	if c.Claims == nil {
		c.Claims = &claimsBlock{}
	}
	if c.Claims.Username == "" {
		c.Claims.Username = "eppn"
	}
	if _, ok := usernameAttributes[c.Claims.Username]; !ok {
		return fmt.Errorf("claims: username %q: one of eppn, subject_id, uid, mail", c.Claims.Username)
	}
	// ⛔ uid and mail are not held to the IdP's scopes (only eppn and
	// subject-id are, by go-authn/saml): with two IdPs, one names the
	// other's people -- measured, another university's IdP got a token
	// for alice@univ-example.example, and with it their SSH certificate and their
	// Kerberos principal. So only with exactly one IdP.
	// ⛔ With local accounts there are two kinds of person, and uid and mail
	// are not scoped: the IdP's uid "alice" and the local login "alice" would
	// be one name for two people, at every relying party that matches on
	// preferred_username. eppn and subject_id always contain an "@", which a
	// local login never does (loginSyntax).
	if c.Local != nil && !scopedUsername[c.Claims.Username] {
		return fmt.Errorf("claims: username = %q with a local block: a uid or a mail is not scoped, so an IdP's person could carry a local account's name; use eppn or subject_id", c.Claims.Username)
	}
	if !scopedUsername[c.Claims.Username] && len(c.SAML.IdPs) != 1 {
		return fmt.Errorf("claims: username = %q is not held to an IdP's scopes, so any IdP of the federation could name anybody: it needs saml { idps } to list exactly one IdP; with more, use eppn or subject_id", c.Claims.Username)
	}
	if c.Claims.Groups == nil {
		c.Claims.Groups = []string{"entitlement"}
	}
	for _, g := range c.Claims.Groups {
		if _, ok := groupAttributes[g]; !ok {
			return fmt.Errorf("claims: groups %q: one of entitlement, scoped_affiliation, affiliation, is_member_of", g)
		}
	}
	// ⛔ Groups decide what a person may do, at every resource server and in
	// every certificate, and the federation has hundreds of IdPs: a value is
	// kept only if the IdP that asserted it owns its namespace (groupAllowed).
	// affiliation has no namespace at all -- "staff" from one university is
	// "staff" from any -- so, like uid and mail, only with exactly one IdP.
	//
	// ⛔ Not with local accounts: then the one IdP is one of two sources, and
	// a federated value in the local accounts' namespace would be
	// indistinguishable from a local group. Its groups are held to its scopes.
	c.Claims.oneIdP = len(c.SAML.IdPs) == 1 && c.Local == nil
	ids := slices.Clone(c.SAML.IdPs)
	if c.Local != nil {
		ids = append(ids, c.localEntityID())
	}
	if a, b, ok := nestedEntityIDs(ids); ok {
		return fmt.Errorf("saml: entity ID %q begins with %q followed by \"!\", the way a subject is written (entity ID, \"!\", identifier): the two could not be told apart", b, a)
	}
	if c.Local != nil {
		c.Claims.localScope = c.Local.Scope
	}
	if c.Local != nil && slices.Contains(c.Claims.Groups, "affiliation") {
		return errors.New("claims: groups = \"affiliation\" carries no institution, so with a local block an IdP could grant any value a local account has: use scoped_affiliation")
	}
	if !c.Claims.oneIdP && slices.Contains(c.Claims.Groups, "affiliation") {
		return fmt.Errorf("claims: groups = \"affiliation\" carries no institution, so any IdP of the federation could grant any of its values: it needs saml { idps } to list exactly one IdP; with more, use scoped_affiliation")
	}

	if c.Local != nil {
		if err := c.Local.check(c); err != nil {
			return fmt.Errorf("local: %w", err)
		}
	}
	if c.Notify != nil {
		if c.Local == nil {
			return errors.New("notify: it reports on the passkeys of local accounts, and there is no local block")
		}
		if err := c.Notify.check(); err != nil {
			return fmt.Errorf("notify: %w", err)
		}
	}
	if c.Mail != nil {
		if c.Local == nil {
			return errors.New("mail: it reports on the passkeys of local accounts, and there is no local block")
		}
		c.Mail.outside = c.outsideService
		if err := c.Mail.check(); err != nil {
			return fmt.Errorf("mail: %w", err)
		}
	}
	if c.Home != nil {
		if err := c.Home.check(); err != nil {
			return fmt.Errorf("home: %w", err)
		}
	}

	if c.SSHCA != nil && c.CertificatesFile == "" {
		return fmt.Errorf("ssh_ca: %w", errNoCertStore)
	}
	if c.X509CA != nil {
		if c.CertificatesFile == "" {
			return fmt.Errorf("x509_ca: %w", errNoCertStore)
		}
		if err := c.X509CA.load(); err != nil {
			return fmt.Errorf("x509_ca: %w", err)
		}
	}
	if c.Kerberos != nil {
		if err := c.Kerberos.load(); err != nil {
			return fmt.Errorf("kerberos: %w", err)
		}
	}
	if c.SSHCA != nil {
		if err := c.SSHCA.load(); err != nil {
			return fmt.Errorf("ssh_ca: %w", err)
		}
	}
	if wg := c.WireGuard; wg != nil {
		if c.CertificatesFile == "" {
			return errors.New("wireguard: certificates_file is required: a key that is not recorded can never be taken back")
		}
		wg.lifetime = 24 * time.Hour
		if wg.Lifetime != "" {
			d, err := time.ParseDuration(wg.Lifetime)
			if err != nil || d <= 0 {
				return fmt.Errorf("wireguard: lifetime %q is not a positive duration", wg.Lifetime)
			}
			wg.lifetime = d
		}
		switch {
		case wg.MaxKeys == 0:
			wg.MaxKeys = 10
		case wg.MaxKeys < 0:
			return fmt.Errorf("wireguard: max_keys = %d", wg.MaxKeys)
		}
	}

	if a := c.Admin; a != nil {
		if !haveGRPC {
			return errors.New("admin: this binary was built with -tags nogrpc, and would start without the API the configuration asks for")
		}
		// TCP without all three TLS files -- loopback included, since every
		// local user can reach it -- unix with any of them, a relative socket
		// path, an unknown scheme: grpc-transports/control's rules.
		if err := checkAdmin(a); err != nil {
			return fmt.Errorf("admin: %w", err)
		}
	}
	if m := c.Metrics; m != nil {
		if _, _, err := net.SplitHostPort(m.Listen); err != nil {
			return fmt.Errorf("metrics: listen = %q: host:port", m.Listen)
		}
		if m.Listen == c.Listen {
			return errors.New("metrics: listen is the public listener; metrics have one of their own")
		}
	}
	if err := c.checkLimits(); err != nil {
		return err
	}
	if c.State != nil {
		if err := c.State.check(); err != nil {
			return fmt.Errorf("state: %w", err)
		}
	}
	if c.SSF != nil {
		if err := c.SSF.check(c); err != nil {
			return fmt.Errorf("ssf: %w", err)
		}
	}

	if c.ClientRegistration != nil {
		if err := c.ClientRegistration.check(c); err != nil {
			return fmt.Errorf("client_registration: %w", err)
		}
	}

	if len(c.Clients) == 0 {
		return errors.New("no client block: nobody could ask this provider for anything")
	}
	seen := map[string]bool{}
	for i := range c.Clients {
		cl := &c.Clients[i]
		if err := checkReservedID(cl.ID); err != nil {
			return fmt.Errorf("client %q: %w", cl.ID, err)
		}
		if cl.Scopes != nil {
			if err := checkScopeList(cl.Scopes); err != nil {
				return fmt.Errorf("client %q: scopes: %w", cl.ID, err)
			}
		}
		if seen[cl.ID] {
			return fmt.Errorf("client %q is declared twice", cl.ID)
		}
		seen[cl.ID] = true
		if cl.SecretFile != "" {
			b, err := os.ReadFile(cl.SecretFile)
			if err != nil {
				return fmt.Errorf("client %q: %w", cl.ID, err)
			}
			cl.secret = strings.TrimSpace(string(b))
			if len(cl.secret) < 16 {
				return fmt.Errorf("client %q: a secret of %d characters is a password somebody can guess", cl.ID, len(cl.secret))
			}
		}
		if cl.JWKS != "" || cl.JWKSFile != "" {
			if cl.SecretFile != "" {
				return fmt.Errorf("client %q: secret_file and jwks/jwks_file: a client authenticates with a secret or with a key, not both", cl.ID)
			}
			if cl.JWKS != "" && cl.JWKSFile != "" {
				return fmt.Errorf("client %q: jwks and jwks_file: give one", cl.ID)
			}
			if cl.keys, err = loadClientKeys(cl.JWKS, cl.JWKSFile); err != nil {
				return fmt.Errorf("client %q: jwks: %w", cl.ID, err)
			}
		}
		// An SSF receiver, a WireGuard gateway and a machine holding a key are
		// machines with client credentials: no person logs in through them.
		if len(cl.RedirectURIs) == 0 && !cl.Device && !cl.SSFReceiver && len(cl.WireGuardPeers) == 0 && cl.keys == nil {
			return fmt.Errorf("client %q: no redirect_uris, and not a device client", cl.ID)
		}
		if cl.RefreshLifetime != "" {
			d, err := time.ParseDuration(cl.RefreshLifetime)
			if err != nil || d <= 0 {
				return fmt.Errorf("client %q: refresh_lifetime = %q: a positive duration like \"720h\"", cl.ID, cl.RefreshLifetime)
			}
			cl.refreshTTL = d
		}
		for _, r := range cl.RedirectURIs {
			ru, err := url.Parse(r)
			if err != nil || !ru.IsAbs() || ru.Fragment != "" {
				return fmt.Errorf("client %q: redirect URI %q is not an absolute URI without a fragment", cl.ID, r)
			}
			if err := checkConfigRedirectScheme(r, ru); err != nil {
				return fmt.Errorf("client %q: redirect URI %q: %w", cl.ID, r, err)
			}
			if ru.Scheme == "http" && !loopbackHost(ru.Hostname()) {
				return fmt.Errorf("client %q: redirect URI %q: a code sent over cleartext http is a code anybody on the path has", cl.ID, r)
			}
		}
		if err := cl.checkPostLogoutURIs(); err != nil {
			return fmt.Errorf("client %q: %w", cl.ID, err)
		}
		if err := cl.checkAccounts(c.Local != nil); err != nil {
			return fmt.Errorf("client %q: %w", cl.ID, err)
		}
		if cl.SSHCertificates && c.SSHCA == nil {
			return fmt.Errorf("client %q: ssh_certificates needs an ssh_ca block", cl.ID)
		}
		if err := cl.checkSSHProfile(c.SSHCA); err != nil {
			return fmt.Errorf("client %q: %w", cl.ID, err)
		}
		if cl.X509Certificates && c.X509CA == nil {
			return fmt.Errorf("client %q: x509_certificates needs an x509_ca block", cl.ID)
		}
		if cl.KerberosTickets && c.Kerberos == nil {
			return fmt.Errorf("client %q: kerberos_tickets needs a kerberos block", cl.ID)
		}
		// ⛔ Refused rather than quietly obeyed: the SSH and X.509
		// certificates take the person's groups FROM the access token
		// (sshca.go, x509ca.go), so without them a certificate would carry
		// none, and a server authorizing by groups would refuse the person
		// with nothing anywhere saying why.
		if !cl.tokenGroups() && (cl.SSHCertificates || cl.X509Certificates) {
			return fmt.Errorf("client %q: access_token_groups = false with ssh_certificates or x509_certificates: "+
				"the certificates take the groups from the access token, and would carry none -- "+
				"use one client for the certificates and another for tokens pasted into ssh", cl.ID)
		}
		if (cl.WireGuardKeys || len(cl.WireGuardPeers) > 0) && c.WireGuard == nil {
			return fmt.Errorf("client %q: wireguard_keys and wireguard_peers need a wireguard block", cl.ID)
		}
		if len(cl.WireGuardPeers) > 0 && cl.public() {
			return fmt.Errorf("client %q: wireguard_peers is for a gateway's own confidential client; a public client has no credentials to read the list with", cl.ID)
		}
		switch cl.PKCE {
		case "":
			cl.PKCE = "required"
		case "required":
		case "or_nonce":
			if cl.public() {
				return fmt.Errorf("client %q: pkce = \"or_nonce\" is for confidential clients; a public client must use PKCE (RFC 9700 2.1.1)", cl.ID)
			}
		default:
			return fmt.Errorf("client %q: pkce = %q: \"required\" or \"or_nonce\"", cl.ID, cl.PKCE)
		}
		switch cl.SSFSubjectFormat {
		case "":
			cl.SSFSubjectFormat = "aliases"
		case "aliases", "iss_sub":
		default:
			return fmt.Errorf("client %q: ssf_subject_format = %q: \"aliases\" or \"iss_sub\"", cl.ID, cl.SSFSubjectFormat)
		}
		if cl.SSFReceiver && (c.SSF == nil || cl.public()) {
			return fmt.Errorf("client %q: ssf_receiver needs an ssf block and a secret_file", cl.ID)
		}
		switch cl.Subject {
		case "":
			cl.Subject = "public"
		case "public", "pairwise":
		default:
			return fmt.Errorf("client %q: subject %q: public or pairwise", cl.ID, cl.Subject)
		}
		if len(cl.Audience) == 0 {
			cl.Audience = []string{cl.ID}
		}
		if cl.Name == "" {
			cl.Name = cl.ID
		}
	}
	// ⛔ Two sources of Kerberos principals must never meet (#108): a machine
	// is `<client id>@<issuer host>` (machineName, kerberos.go), a local person
	// `<login>@<local scope>` (kerberosPrincipal). With the local scope set to
	// the issuer's host, client "alice" and local person "alice" would both be
	// alice@<host>, and one could be handed a ticket the realm treats as the
	// other's.
	// (The scope is already a lowercase domain, checked with the local block.)
	if c.Kerberos != nil && c.Local != nil && c.Local.Scope == c.rpID() {
		return fmt.Errorf("local scope %q is the issuer's host: with a kerberos block, a machine client and a local account "+
			"would share principals (<id>@%s) -- use another scope for local accounts", c.Local.Scope, c.rpID())
	}
	// A gateway reads the keys of the clients it names, and only of clients
	// that register keys: a name that is not one would be a gateway that
	// admits nobody and looks configured.
	for _, cl := range c.Clients {
		for _, id := range cl.WireGuardPeers {
			if src, ok := c.client(id); !ok || !src.WireGuardKeys {
				return fmt.Errorf("client %q: wireguard_peers names %q, which is not a client with wireguard_keys", cl.ID, id)
			}
		}
	}
	// The pages' face: the neutral go-authn theme unless the deployment says
	// otherwise (branding.go). A refused value is refused here, at load.
	if c.brand, err = c.Branding.build(); err != nil {
		return err
	}
	return nil
}

func (c *config) client(id string) (*clientBlock, bool) {
	for i := range c.Clients {
		if c.Clients[i].ID == id {
			return &c.Clients[i], true
		}
	}
	return nil, false
}

// pinnedCert reads a certificate and refuses it unless its SHA-256
// fingerprint is the one given, in any of the usual spellings.
func pinnedCert(file, fingerprint string) (*x509.Certificate, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", file)
	}
	sum := sha256.Sum256(blk.Bytes)
	want := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(fingerprint))
	if hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("%s is not the certificate with fingerprint %s", file, fingerprint)
	}
	return x509.ParseCertificate(blk.Bytes)
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// close releases what the configuration opened: the state database. A *sql.DB
// left open is a file Windows will not delete and a connection pool a server
// never gives back.
func (c *config) close() error {
	if c.State != nil && c.State.db != nil {
		return c.State.db.Close()
	}
	return nil
}

// tokenGroups is whether this client's access tokens carry the person's
// groups: unless access_token_groups = false says otherwise.
func (cl *clientBlock) tokenGroups() bool {
	return cl.AccessTokenGroups == nil || *cl.AccessTokenGroups
}
