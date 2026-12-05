package app

// Canonical redirect URI validation for registered clients (design 5.5).
//
// /authorize compares a redirect URI with the registered ones by exact string
// (redirectAllowed), which follows RFC 9700 2.1. Exact matching is only as safe
// as what was registered, so a registration accepts CANONICAL input only: one
// spelling per destination, none that a browser reads differently from this
// parser. The forms the security review reproduced with net/url (a host-less
// "https:account/x" that a browser resolves against the issuer itself, a
// default port, a trailing dot...) are in the fuzz corpus.

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

const (
	maxRedirectURIs     = 10
	maxRedirectURILen   = 512
	maxRedirectHostLen  = 253
	maxRedirectLabelLen = 63
)

// redirectURI is a redirect URI that passed checkRedirectURI.
type redirectURI struct {
	// Raw is the string as registered, which is also the one matched.
	Raw string
	// Host is the host alone: an ASCII name in lower case (an IDN in its
	// A-label form).
	Host string
}

// checkRedirectURIs validates a client's whole list: 1 to 10, no duplicates,
// each canonical. issuerHost is the provider's own host, which is refused.
func checkRedirectURIs(raws []string, issuerHost string) ([]redirectURI, error) {
	if len(raws) == 0 {
		return nil, errors.New("no redirect URI")
	}
	if len(raws) > maxRedirectURIs {
		return nil, fmt.Errorf("%d redirect URIs; at most %d", len(raws), maxRedirectURIs)
	}
	out := make([]redirectURI, 0, len(raws))
	seen := map[string]bool{}
	for _, raw := range raws {
		if seen[raw] {
			return nil, fmt.Errorf("redirect URI %q twice", raw)
		}
		seen[raw] = true
		r, err := checkRedirectURI(raw, issuerHost)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// checkRedirectURI accepts raw only when it is canonical and https. Every
// refusal says why, and never echoes the input.
func checkRedirectURI(raw, issuerHost string) (redirectURI, error) {
	var zero redirectURI
	if raw == "" || len(raw) > maxRedirectURILen {
		return zero, fmt.Errorf("a redirect URI is 1 to %d bytes", maxRedirectURILen)
	}
	if strings.ContainsAny(raw, "#*") {
		return zero, errors.New("a redirect URI has no fragment and no wildcard")
	}
	// u is never nil: were the refusal below skipped, the empty URL still has
	// no scheme, host or path, and every check after it refuses.
	u := &url.URL{}
	p, err := url.Parse(raw)
	if err != nil {
		return zero, errors.New("not a URI")
	}
	if p != nil {
		u = p
	}
	// "https:account/x" is Opaque, "https:/account/x" has no host, and
	// "https:///evil.example/cb" has an empty one: a browser resolves each
	// against the page's own origin, which is the issuer's. Each has an empty
	// host, which the host checks below refuse.
	if u.User != nil || strings.Contains(u.Host, "@") {
		return zero, errors.New("a redirect URI has no userinfo")
	}
	if u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return zero, errors.New("a redirect URI has no empty query and no fragment")
	}
	if u.String() != raw {
		return zero, errors.New("not canonical: it is not its own re-serialisation")
	}
	r := redirectURI{Raw: raw}
	host := u.Hostname()
	switch u.Scheme {
	case "https":
		if err := checkRedirectHost(host); err != nil {
			return zero, err
		}
		if host == strings.ToLower(strings.TrimSuffix(issuerHost, ".")) {
			return zero, errors.New("a redirect URI may not point at the provider itself")
		}
		r.Host = host
	case "http":
		// Loopback redirects (RFC 8252 7.3) are configuration-only in phase 1
		// (design 5.5, L4): on a shared node any local user can bind the port, and
		// that is a decision for an operator editing the file, not a web form.
		return zero, errors.New("a registered redirect URI is https; a loopback or http redirect is configuration-only (design 5.5)")
	default:
		return zero, errors.New("a registered redirect URI is https")
	}
	if err := checkRedirectPort(u); err != nil {
		return zero, err
	}
	if err := checkRedirectPath(u, raw); err != nil {
		return zero, err
	}
	return r, nil
}

// checkConfigRedirectScheme is the scheme rule of the configuration file: the
// scheme is "https", "http" (whose host the caller then requires to be
// loopback, RFC 8252 7.3), or a private-use scheme of a native app, which is a
// reverse domain name in lower case, so it holds a dot (RFC 8252 7.1, 8.4).
// "javascript:", "data:" and "vbscript:" have no dot and run script in the
// browser that receives the code (RFC 6749 3.1.2, RFC 9700 4.1). url.Parse
// lower-cases the scheme, so the spelling is checked on the raw text.
func checkConfigRedirectScheme(raw string, u *url.URL) error {
	if u.User != nil {
		return errors.New("a redirect URI carries no user information (RFC 3986 3.2.1): a code is sent to the host, and the text before the @ is only there to make another host look like this one")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		if !reverseDomainScheme(u.Scheme) {
			return errors.New("the scheme is https, http on a loopback host, or a private-use scheme that is a reverse domain name, such as com.example.app (RFC 8252 7.1, 8.4)")
		}
		if !strings.HasPrefix(raw, u.Scheme+":") {
			return errors.New("the scheme is spelled in lower case")
		}
		return nil
	}
	if !strings.HasPrefix(raw, u.Scheme+"://") {
		return errors.New("the scheme is spelled in lower case, followed by //")
	}
	if u.Hostname() == "" {
		return errors.New("a web redirect names a host: a code has to go somewhere")
	}
	return nil
}

// reverseDomainScheme says whether a scheme, already lower-cased by url.Parse,
// is a domain name written in reverse (RFC 8252 7.1): two or more labels
// separated by single dots, each a letter-digit-hyphen label that neither
// starts nor ends with a hyphen (RFC 1123 2.1). RFC 8252 8.4 asks for a period
// at a minimum; "a." and "a..b" hold one and are no domain name. A "+", which
// RFC 3986 3.1 lets a scheme hold, is not in a domain name either.
func reverseDomainScheme(s string) bool {
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// checkRedirectPort refuses an empty port ("h:/cb"), a default one, one with a
// leading zero or sign, and one out of range: each is another spelling of a
// destination that another spelling already names.
func checkRedirectPort(u *url.URL) error {
	hostport := u.Host
	if i := strings.LastIndex(hostport, "]"); i >= 0 {
		hostport = hostport[i+1:]
	} else if j := strings.LastIndex(hostport, ":"); j >= 0 {
		hostport = hostport[j:]
	} else {
		hostport = ""
	}
	if hostport == "" {
		return nil
	}
	p := strings.TrimPrefix(hostport, ":")
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 || p != strconv.Itoa(n) {
		return errors.New("a port is 1 to 65535, with no leading zero")
	}
	if (u.Scheme == "https" && n == 443) || (u.Scheme == "http" && n == 80) {
		return errors.New("the default port is left out, not spelled")
	}
	return nil
}

// checkRedirectPath refuses a path and query that are not in one canonical
// spelling: a path that starts with "/", no dot segment, no "//", and
// percent-encodings in upper-case hex that do not hide a dot, a slash, a
// backslash or any other unreserved character (RFC 3986 2.3, 6.2.2.2).
func checkRedirectPath(u *url.URL, raw string) error {
	path := u.EscapedPath()
	if path == "" || path[0] != '/' {
		return errors.New("a redirect URI has a path, starting with /")
	}
	if strings.Contains(path, "//") {
		return errors.New("a redirect URI path has no empty segment")
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return errors.New("a redirect URI path has no dot segment")
		}
	}
	// Whatever follows the authority: path and query.
	rest := raw[strings.Index(raw, "://")+3:]
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[i:]
	}
	// Two NULs behind it: a read of the two bytes after a "%" cannot run past
	// the end, and NUL is no hex digit.
	padded := rest + "\x00\x00"
	for i := 0; i < len(rest); i++ {
		if c := rest[i]; c != '%' {
			// url.Parse keeps a raw query as typed: a space, a control byte, a
			// non-ASCII byte or one of RFC 3986's excluded characters is no
			// canonical spelling of anything.
			if c <= 0x20 || c >= 0x7f || strings.IndexByte("\\\"<>^`{|}", c) >= 0 {
				return errors.New("a redirect URI has no space, control, non-ASCII or excluded character")
			}
			continue
		}
		if i+2 >= len(rest) {
			return errors.New("a truncated percent-encoding")
		}
		hi, lo := unhex(padded[i+1]), unhex(padded[i+2])
		if hi < 0 || lo < 0 {
			return errors.New("a malformed percent-encoding")
		}
		if isLowerHex(padded[i+1]) || isLowerHex(padded[i+2]) {
			return errors.New("percent-encodings are in upper-case hex")
		}
		b := byte(hi<<4 | lo)
		if b == '/' || b == '\\' || isUnreserved(b) || b < 0x21 || b == 0x7f {
			return errors.New("a percent-encoding of a character that needs none, or of a separator")
		}
		i += 2
	}
	return nil
}

func unhex(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	}
	return -1
}

func isLowerHex(b byte) bool { return b >= 'a' && b <= 'f' }

func isUnreserved(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

// checkRedirectHost accepts a host name only in its one canonical spelling: an
// ASCII name in lower case, labels of letters, digits and hyphens, no trailing
// dot, no IP literal in any notation a browser reads as one (127.1, 0x7f.1,
// 2130706433), and an IDN only as its A-label. "localhost" is refused.
func checkRedirectHost(h string) error {
	if len(h) > maxRedirectHostLen {
		return fmt.Errorf("a host is 1 to %d characters", maxRedirectHostLen)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return errors.New("localhost is not a host to register (RFC 8252 8.3)")
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > maxRedirectLabelLen {
			return errors.New("a host's labels are 1 to 63 characters, with no trailing dot")
		}
		if strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return errors.New("a label does not start or end with a hyphen")
		}
		for i := 0; i < len(l); i++ {
			if b := l[i]; !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return errors.New("a host is in lower-case ASCII letters, digits and hyphens; an IDN in its xn-- form")
			}
		}
	}
	// WHATWG URL: a host whose last label is a number is an IPv4 address, in
	// decimal, octal or hexadecimal, however many parts it has.
	if last := labels[len(labels)-1]; isNumberLabel(last) {
		return errors.New("a host is a name, not an IP address")
	}
	if strings.Contains(h, "xn--") {
		u, _ := idna.Lookup.ToUnicode(h)
		if a, err := idna.Lookup.ToASCII(u); err != nil || a != h {
			return errors.New("an internationalised host is registered in its canonical xn-- form")
		}
	}
	return nil
}

func isNumberLabel(l string) bool {
	digits := func(s string, hex bool) bool {
		for i := 0; i < len(s); i++ {
			b := s[i]
			if !(b >= '0' && b <= '9') && !(hex && (b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F')) {
				return false
			}
		}
		return true
	}
	if rest, ok := strings.CutPrefix(strings.ToLower(l), "0x"); ok {
		return rest == "" || digits(rest, true)
	}
	return digits(l, false)
}
