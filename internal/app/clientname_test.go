package app

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNormalizeClientNameAccepts(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"Lab wiki", "Lab wiki"},
		{"A", "A"},
		{"Wiki-2_(beta) R&D l'équipe.", "Wiki-2_(beta) R&D l'équipe."},
		{"Café", "Café"}, // NFD input comes back composed
		{"Ελληνικά 2", "Ελληνικά 2"},
		{"Привет мир", "Привет мир"},
		{strings.Repeat("a", 64), strings.Repeat("a", 64)},
	} {
		got, err := normalizeClientName(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("normalizeClientName(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestNormalizeClientNameRefuses(t *testing.T) {
	for _, tc := range []struct{ name, in, frag string }{
		{"empty", "", "empty"},
		{"too long", strings.Repeat("a", 65), "longer"},
		{"huge", strings.Repeat("a", maxClientNameBytes+1), "bytes"},
		{"largest unbounded", strings.Repeat("a", maxClientNameBytes), "longer"},
		{"bad utf8", "ab\xffc", "UTF-8"},
		{"digits only", "12345", "letter"},
		{"symbols only", "-_.", "letter"},
		{"mixed latin cyrillic", "Pаypal", "mixes"}, // Cyrillic а
		{"mixed latin greek", "Alpha α", "mixes"},
		{"fullwidth latin", "ＩＴ Ｓｅｃｕｒｉｔｙ", "compatibility"},
		{"fullwidth admin", "ＡＤＭＩＮ", "compatibility"},
		{"modifier letters", "ᴬᴰᴹᴵᴺ", "compatibility"},
		{"digraph", "Aǆ", "compatibility"},
		{"han", "漢字", "not Latin"},
		{"arabic digit", "a٣", "not allowed"},
		{"fullwidth digit", "a１", "compatibility"},
		{"tab", "a\tb", "not allowed"},
		{"newline", "a\nb", "not allowed"},
		{"nul", "a\x00b", "not allowed"},
		{"rlo", "a‮b", "not allowed"},
		{"lri", "a⁦b", "not allowed"},
		{"zwsp", "a​b", "not allowed"},
		{"zwj", "a‍b", "not allowed"},
		{"bom", string(rune(0xFEFF)) + "ab", "not allowed"},
		{"nbsp", "a b", "compatibility"},
		{"ideographic space", "a　b", "compatibility"},
		{"leading space", " ab", "spaces"},
		{"trailing space", "ab ", "spaces"},
		{"double space", "a  b", "spaces"},
		{"lone combining mark", "a̸b̸", "not allowed"}, // no precomposed form
		{"angle bracket", "<b>x</b>", "not allowed"},
		{"quote", `a"b`, "not allowed"},
		{"slash", "a/b", "not allowed"},
		{"at", "a@b", "not allowed"},
		{"emoji", "a😀", "not allowed"},
		{"private use", "a", "not allowed"},
	} {
		if got, err := normalizeClientName(tc.in); err == nil {
			t.Errorf("%s: normalizeClientName(%q) = %q; want a refusal", tc.name, tc.in, got)
		} else if !strings.Contains(err.Error(), tc.frag) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.frag)
		}
	}
}

func TestNormalizeClientNameLengthIsAfterNFC(t *testing.T) {
	// 64 composed characters written as 128 runes decomposed.
	in := strings.Repeat("é", 64)
	got, err := normalizeClientName(in)
	if err != nil || utf8.RuneCountInString(got) != 64 {
		t.Fatalf("got %q, %v; want 64 composed characters", got, err)
	}
	if _, err := normalizeClientName(in + "e"); err == nil {
		t.Fatal("65 characters after NFC were accepted")
	}
}

func TestClientNameKeyFolds(t *testing.T) {
	same := [][2]string{
		{"Lab Wiki", "lab wiki"},
		{"Straße", "STRASSE"},
		{"Café", "Café"},
		{"ΣΊΣΥΦΟΣ", "σίσυφος"},
		{"Привет", "ПРИВЕТ"},
	}
	for _, p := range same {
		if clientNameKey(p[0]) != clientNameKey(p[1]) {
			t.Errorf("keys of %q and %q differ", p[0], p[1])
		}
	}
	if clientNameKey("Lab wiki") == clientNameKey("Lab wiki 2") {
		t.Error("distinct names share a key")
	}
}

func TestCheckClientName(t *testing.T) {
	reserved := []string{"IT Security", "bridge.example.org"}
	existing := []string{"Lab wiki", "Old tool"} // the last stands for a tombstone
	got, err := checkClientName("Team chat", reserved, existing)
	if err != nil || got != "Team chat" {
		t.Fatalf("free name: %q, %v", got, err)
	}
	for _, tc := range []struct{ in, frag string }{
		{"it security", "reserved"},
		{"IT  Security", "spaces"},
		{"BRIDGE.example.ORG", "reserved"},
		{"LAB WIKI", "taken"},
		{"old tool", "taken"},
		{"", "empty"},
	} {
		if _, err := checkClientName(tc.in, reserved, existing); err == nil || !strings.Contains(err.Error(), tc.frag) {
			t.Errorf("checkClientName(%q) = %v; want an error mentioning %q", tc.in, err, tc.frag)
		}
	}
	// A reserved entry written in compatibility forms still matches its plain
	// spelling, through the NFKC key.
	if clientNameKey("ＩＴ Ｓｅｃｕｒｉｔｙ") != clientNameKey("IT Security") {
		t.Error("the NFKC key does not map fullwidth letters")
	}
	if _, err := checkClientName("it security", []string{"ＩＴ Ｓｅｃｕｒｉｔｙ"}, nil); err == nil {
		t.Error("a fullwidth reserved entry did not match")
	}
	// The reserved check sees the NFC form of what was typed.
	if _, err := checkClientName("Café", []string{"Café"}, nil); err == nil {
		t.Error("a decomposed spelling slipped past the reserved list")
	}
}

func TestCheckStoredClientID(t *testing.T) {
	const ok = "bc-5n3q7k2m9x4w8r6t1v0y3z5a7c"
	good := "bc-" + strings.Repeat("a2", 13)
	if err := checkStoredClientID(good); err != nil {
		t.Errorf("%q refused: %v", good, err)
	}
	_ = ok // contains 0 and 1, which are not base32: the design's example is refused too
	for _, id := range []string{
		"", "bc-", "BC-" + strings.Repeat("a", 26), "bc-" + strings.Repeat("a", 25),
		"bc-" + strings.Repeat("a", 27), "bc-" + strings.Repeat("A", 26),
		"bc-" + strings.Repeat("1", 26), "xbc-" + strings.Repeat("a", 26),
		good + "\n", ok,
	} {
		if err := checkStoredClientID(id); err == nil {
			t.Errorf("%q accepted", id)
		}
	}
	// The same prefix constant guards both directions.
	if err := checkReservedID(good); err == nil {
		t.Error("a generated-looking ID is allowed in the configuration")
	}
}

// FuzzClientName: the profile never panics, and whatever it accepts is in NFC,
// within bounds, stable under a second pass, and made of allowed runes only.
func FuzzClientName(f *testing.F) {
	for _, s := range []string{"Lab wiki", "Café", "Café", "a‮b", "Pаypal", "", "  ", "ß", "ΣΣ", strings.Repeat("é", 70)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		name, err := normalizeClientName(in)
		if err != nil {
			return
		}
		if n := utf8.RuneCountInString(name); n < 1 || n > maxClientNameRunes {
			t.Fatalf("accepted %q with %d characters", name, n)
		}
		again, err := normalizeClientName(name)
		if err != nil || again != name {
			t.Fatalf("not idempotent: %q -> %q, %v", name, again, err)
		}
		for _, r := range name {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x200b || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
				t.Fatalf("accepted %q holding U+%04X", name, r)
			}
		}
		if clientNameKey(name) != clientNameKey(clientNameKey(name)) {
			t.Fatalf("key of %q is not stable", name)
		}
	})
}
