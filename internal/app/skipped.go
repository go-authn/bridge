// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/go-authn/saml"
)

// maxSkippedShown bounds how much of saml.Metadata.Skipped is written out: an
// aggregate of thousands of entities may have many, and it is read again at
// every refresh.
const maxSkippedShown = 20

// skippedLines is what go-authn/saml left out of the metadata, as the log and
// `check` write it: one line each, the first maxSkippedShown, then how many
// more there are. A line quotes what a federation member wrote, so whatever is
// not printable becomes a space: it must not forge a line of its own.
func skippedLines(md *saml.Metadata) []string {
	var out []string
	for i, s := range md.Skipped {
		if i == maxSkippedShown {
			out = append(out, fmt.Sprintf("and %d more", len(md.Skipped)-i))
			break
		}
		out = append(out, strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return ' '
			}
			return r
		}, s))
	}
	return out
}
