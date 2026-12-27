// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"io"
	"strings"
	"testing"
)

// saml.metadata_max_size is 32 MiB when left out, is what it says otherwise,
// and reaches the federation that reads the metadata.
func TestMetadataMaxSize(t *testing.T) {
	for set, want := range map[string]int64{
		"":                              33554432,
		"metadata_max_size = 1":         1,
		"metadata_max_size = 134217728": 134217728,
	} {
		c := newConf(t)
		cfg, err := c.load(t, c.hcl(func(s string) string {
			return strings.Replace(s, "saml {\n", "saml {\n  "+set+"\n", 1)
		}))
		if err != nil {
			t.Fatalf("%q: %v", set, err)
		}
		s, err := newServer(cfg, io.Discard)
		if err != nil {
			t.Fatalf("%q: %v", set, err)
		}
		if s.fed.MaxSize != want {
			t.Errorf("%q: the federation reads at most %d bytes, want %d", set, s.fed.MaxSize, want)
		}
	}
}

// Zero would be the library's own default, and a negative number refuses every
// document: neither is taken for a size.
func TestMetadataMaxSizeRefused(t *testing.T) {
	for _, set := range []string{"0", "-1"} {
		c := newConf(t)
		_, err := c.load(t, c.hcl(func(s string) string {
			return strings.Replace(s, "saml {\n", "saml {\n  metadata_max_size = "+set+"\n", 1)
		}))
		want := "saml: metadata_max_size = " + set + ": a positive number of bytes"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("metadata_max_size = %s: %v", set, err)
		}
	}
}
