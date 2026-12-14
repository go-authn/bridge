package app

import (
	"strings"
	"testing"
)

// Two entity IDs where one is the other followed by "!" are refused at load: a
// subject is entity ID + "!" + identifier, so the longer one reads as a subject
// of the shorter.
func TestConfigRefusesEntityIDsThatNestAsASubject(t *testing.T) {
	c := newConf(t)
	with := func(idps string) string {
		return c.hcl(func(s string) string {
			return strings.Replace(s, "saml {\n", "saml {\n  idps = "+idps+"\n", 1)
		})
	}
	for name, tc := range map[string]struct {
		idps    string
		refused bool
	}{
		"nested":                {`["https://idp.example.org", "https://idp.example.org!x"]`, true},
		"nested, other order":   {`["https://idp.example.org!x", "https://idp.example.org"]`, true},
		"a path is not nesting": {`["https://idp.example.org", "https://idp.example.org/x"]`, false},
		"a longer name":         {`["https://idp.example.org", "https://idp.example.org.evil.test"]`, false},
		"unrelated":             {`["https://idp.example.org", "https://other.example.net"]`, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := c.load(t, with(tc.idps))
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "begins with") {
					t.Errorf("load: %v, want a refusal naming the nested entity ID", err)
				}
				return
			}
			if err != nil {
				t.Errorf("load: %v", err)
			}
		})
	}
}

func TestNestedEntityIDsNamesBoth(t *testing.T) {
	a, b, ok := nestedEntityIDs([]string{"https://x.example.org/local", "https://y", "https://x.example.org/local!z"})
	if !ok || a != "https://x.example.org/local" || b != "https://x.example.org/local!z" {
		t.Errorf("got %q %q %v", a, b, ok)
	}
	if _, _, ok := nestedEntityIDs(nil); ok {
		t.Error("an empty list nests")
	}
}
