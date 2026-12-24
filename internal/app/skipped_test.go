// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/saml"
	"github.com/go-authn/saml/samltest"
)

func TestSkippedLinesAreBoundedAndOnOneLine(t *testing.T) {
	md := &saml.Metadata{Skipped: []string{"a\nforged\x1b[2J\u2028é: why"}}
	if got, want := skippedLines(md), []string{"a forged [2J é: why"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	md.Skipped = nil
	for i := range maxSkippedShown {
		md.Skipped = append(md.Skipped, fmt.Sprint(i))
	}
	if got := skippedLines(md); !slices.Equal(got, md.Skipped) {
		t.Errorf("at the bound: %q", got)
	}
	md.Skipped = append(md.Skipped, "x", "y")
	got := skippedLines(md)
	if len(got) != maxSkippedShown+1 || got[maxSkippedShown] != "and 2 more" {
		t.Errorf("past the bound: %q", got)
	}
}

// What the federation's metadata has and saml leaves out reaches the operator:
// in the log, once while it does not change, in `check`, and as a number.
func TestSkippedMetadataIsReported(t *testing.T) {
	f := newFixture(t, "")
	const twice = "https://twice.example.org/idp"
	const reason = twice + ": described more than once"
	idp := func(id string, p *party) *samltest.IdP {
		return &samltest.IdP{EntityID: id, Scope: "twice.example.org", SSO: "https://twice.example.org/SSO", Name: "twice", Signer: p.samltest()}
	}
	fed := &samltest.Federation{Signer: f.fedKey.samltest(), IdPs: []*samltest.IdP{
		idp(idpEntity, f.idp), idp(twice, f.other), idp(twice, f.other),
	}}
	doc, err := fed.Metadata(24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, string(doc)) }))
	t.Cleanup(srv.Close)

	// The running provider: its log and its metrics.
	f.s.fed.URL = srv.URL
	for range 2 {
		if err := f.s.refreshMetadata(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	f.log.mu.Lock()
	logged := strings.Join(f.log.lines, "\n")
	f.log.mu.Unlock()
	for _, want := range []string{"metadata: 1 left out", "metadata: left out: " + reason} {
		if n := strings.Count(logged, want); n != 1 {
			t.Errorf("%q logged %d times in two refreshes, want 1:\n%s", want, n, logged)
		}
	}
	rec := httptest.NewRecorder()
	f.s.metricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if body := rec.Body.String(); !strings.Contains(body, "\nbridge_metadata_skipped 1\n") {
		t.Errorf("metrics do not count it:\n%s", body)
	}

	// `check`, which reads the configuration afresh.
	b, err := os.ReadFile(f.cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(f.dir, "skipped.hcl")
	if err := os.WriteFile(cfg, []byte(strings.Replace(string(b), f.metadata.URL, srv.URL, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCmd(t, "check", "--config", cfg)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := "skipped       1 left out of the metadata\n              " + reason + "\n"; !strings.Contains(out, want) {
		t.Errorf("check does not say %q:\n%s", want, out)
	}
	// Nothing left out, nothing said.
	out, err = runCmd(t, "check", "--config", f.cfgFile)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, "skipped") {
		t.Errorf("check reports a skip there is none of:\n%s", out)
	}
}
