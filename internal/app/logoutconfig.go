// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"fmt"
	"net/url"
	"slices"
)

// maxPostLogoutURIs bounds a client's list, as maxRedirectURIs does.
const maxPostLogoutURIs = 10

// checkPostLogoutURIs refuses a post_logout_redirect_uris that could send a
// person somewhere a redirect URI could not be: absolute, no fragment, no
// credentials, https (or http to a loopback host), no duplicates.
func (c *clientBlock) checkPostLogoutURIs() error {
	if len(c.PostLogoutRedirectURIs) > maxPostLogoutURIs {
		return fmt.Errorf("%d post_logout_redirect_uris; at most %d", len(c.PostLogoutRedirectURIs), maxPostLogoutURIs)
	}
	for i, r := range c.PostLogoutRedirectURIs {
		u, err := url.Parse(r)
		if err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" || u.User != nil || len(r) > maxLogoutURI {
			return fmt.Errorf("post_logout_redirect_uris: %q is not an absolute URI with a host, without a fragment or credentials", r)
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname())) {
			return fmt.Errorf("post_logout_redirect_uris: %q: https only (http for a loopback host)", r)
		}
		if slices.Contains(c.PostLogoutRedirectURIs[:i], r) {
			return fmt.Errorf("post_logout_redirect_uris: %q twice", r)
		}
	}
	return nil
}

// postLogoutAllowed compares got to the client's list EXACTLY (RP-Initiated
// Logout 1.0 section 3: simple string comparison, RFC 3986 6.2.1).
func postLogoutAllowed(c *clientBlock, got string) bool {
	return c != nil && got != "" && slices.Contains(c.PostLogoutRedirectURIs, got)
}
