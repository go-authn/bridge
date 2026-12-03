package app

// Client registration, slice 3 (docs/design/client-registration.md, §4.1 and
// §4.2): the profile of a client name and the shape of a client ID.
//
// A client name is untrusted text that people read on the interstitial and in
// the account list, so the profile is deliberately narrow: NFC, 1 to 64
// characters, letters of ONE script (Latin, Greek or Cyrillic), ASCII digits,
// a plain space and "-_.()&'". Nothing else can be written, so control,
// bidirectional and zero-width characters, combining marks that NFC does not
// fold, and mixed-script look-alikes all fail by construction. There is no UTS
// #39 skeleton table (design 4.2): a single script stops the mixed-script
// spoof, and look-alikes inside one script (Latin "l" and "I") are met by the
// rule that the name is never shown without the redirect host and the ID.

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

const (
	maxClientNameRunes = 64
	// maxClientNameBytes bounds the input before any Unicode work: 64
	// characters of at most 4 bytes, with room for a text that NFC will shrink.
	maxClientNameBytes = 1024
)

// nameScripts are the scripts a name may be written in.
var nameScripts = []struct {
	name  string
	table *unicode.RangeTable
}{
	{"Latin", unicode.Latin},
	{"Greek", unicode.Greek},
	{"Cyrillic", unicode.Cyrillic},
}

const nameSymbols = "-_.()&'"

// normalizeClientName returns raw in NFC when it satisfies the profile, and
// an error saying which rule it breaks otherwise. The result is what is stored
// and shown; compare names with clientNameKey.
func normalizeClientName(raw string) (string, error) {
	if len(raw) > maxClientNameBytes {
		return "", fmt.Errorf("the name is over %d bytes, far beyond %d characters", maxClientNameBytes, maxClientNameRunes)
	}
	if !utf8.ValidString(raw) {
		return "", errors.New("the name is not valid UTF-8")
	}
	name := norm.NFC.String(raw)
	n := utf8.RuneCountInString(name)
	if n == 0 {
		return "", errors.New("the name is empty")
	}
	if n > maxClientNameRunes {
		return "", fmt.Errorf("the name is longer than %d characters", maxClientNameRunes)
	}
	// Compatibility forms (fullwidth, modifier letters, digraphs such as U+01C6)
	// are Latin by script yet look like, or fold to, other names: refuse them.
	if !norm.NFKC.IsNormalString(name) {
		return "", errors.New("the name holds compatibility characters (fullwidth, modifier or digraph forms)")
	}
	script := ""
	letters := 0
	var prev rune
	for i, r := range name {
		switch {
		case r == ' ':
			// A plain space between two other characters; no run of spaces.
			if i == 0 || i == len(name)-1 || prev == ' ' {
				return "", errors.New("spaces are allowed only singly, between other characters")
			}
		case r >= '0' && r <= '9', strings.ContainsRune(nameSymbols, r):
		case unicode.IsLetter(r):
			s := scriptOf(r)
			if s == "" {
				return "", fmt.Errorf("the character %q is not Latin, Greek or Cyrillic", r)
			}
			if script != "" && s != script {
				return "", fmt.Errorf("the name mixes %s and %s letters", script, s)
			}
			script = s
			letters++
		default:
			return "", fmt.Errorf("the character %q (U+%04X) is not allowed in a name", r, r)
		}
		prev = r
	}
	if letters == 0 {
		return "", errors.New("the name needs at least one letter")
	}
	return name, nil
}

// scriptOf names the allowed script that holds r, or "" when none does.
func scriptOf(r rune) string {
	for _, s := range nameScripts {
		if unicode.Is(s.table, r) {
			return s.name
		}
	}
	return ""
}

// clientNameKey is the comparison key of a name: NFKC, full Unicode case
// folding, NFKC again. NFKC also maps the compatibility forms that the profile
// refuses, so a reserved name written in fullwidth letters still matches (the
// reserved list is not profile-checked). A fresh cases.Caser per call keeps it
// safe for concurrent use (a Caser holds state).
func clientNameKey(name string) string {
	return norm.NFKC.String(cases.Fold().String(norm.NFKC.String(name)))
}

// checkClientName normalises raw and refuses it when it breaks the profile,
// when its key equals that of a reserved name, or when it equals the name of
// an existing client. existing holds the names of the configured clients, the
// stored ones and the tombstones (design 4.2: a deleted client's name stays
// reserved). It returns the NFC name to store.
func checkClientName(raw string, reserved, existing []string) (string, error) {
	name, err := normalizeClientName(raw)
	if err != nil {
		return "", err
	}
	key := clientNameKey(name)
	for _, r := range reserved {
		if clientNameKey(r) == key {
			return "", fmt.Errorf("the name %q is reserved", name)
		}
	}
	// existing is a snapshot: two concurrent registrations can both pass this
	// check. Making the check and the write one locked step belongs to the
	// store (slice 2), not to this pure function.
	for _, e := range existing {
		if clientNameKey(e) == key {
			return "", fmt.Errorf("the name %q is already taken", name)
		}
	}
	return name, nil
}

// checkStoredClientID reports whether id has the shape of a generated client
// ID. It reuses the pattern and the prefix of slice 1, so the loader and this
// check cannot drift.
func checkStoredClientID(id string) error {
	if !storedClientID.MatchString(id) {
		return fmt.Errorf("a registered client ID is %q and 26 lower-case base32 characters", storedClientPrefix)
	}
	return nil
}
