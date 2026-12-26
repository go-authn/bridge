// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/go-net-health/endpoint"
)

// /healthz, /readyz and /metrics, on a listener of their own (the metrics
// block), never on the public one: a scraper needs no route to the login
// pages, and the internet needs none to these.
//
// The endpoints and the exposition are go-net-health/endpoint's, shared with
// go-fileshare; what is here is what this provider has to say.
//
// ⛔ No label names a person or an institution. A per-IdP counter would
// say which universities' people use this service and when, which is not
// this provider's to publish; the audit log is where individual events go.

// counters are the monotonic counts, by name and label value.
type counters struct {
	mu sync.Mutex
	m  map[string]map[string]uint64
}

func (c *counters) inc(metric, label string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]map[string]uint64{}
	}
	if c.m[metric] == nil {
		c.m[metric] = map[string]uint64{}
	}
	c.m[metric][label]++
}

func (c *counters) get(metric string) map[string]uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]uint64{}
	for l, v := range c.m[metric] {
		out[l] = v
	}
	return out
}

// counterHelp is every counter this provider keeps: its help text and the
// name of its one label ("" for none).
var counterHelp = map[string][2]string{
	"bridge_logins_total":                  {"Federated logins that reached the ACS, by outcome.", "result"},
	"bridge_tokens_issued_total":           {"Token responses, by grant type.", "grant"},
	"bridge_ssh_certificates_total":        {"SSH certificates signed.", ""},
	"bridge_x509_certificates_total":       {"X.509 client certificates issued, for NFS.", ""},
	"bridge_guard_refusals_total":          {"Logins and refresh-token requests refused by a strict disable because the record cannot link them to a person (not because they are the disabled one), by reason.", "reason"},
	"bridge_client_notify_failures_total":  {"Client changes whose notice to the other administrators did not go out.", ""},
	"bridge_client_audit_failures_total":   {"Client changes whose audit record could not be stored.", ""},
	"bridge_client_requests_expired_total": {"Pending client requests that waited seven days for a second administrator and ended.", ""},
	"bridge_state_rows_rejected_total":     {"State rows the database refuses for good, given up (not persisted), by kind of operation.", "kind"},
}

// errNotReady is /readyz's answer while no metadata is vouched for.
var errNotReady = errors.New("no federation metadata that is still valid")

func (s *server) readiness() error {
	if !s.ready() {
		return errNotReady
	}
	if s.state != nil && !s.state.healthy() {
		return errStateBehind
	}
	// Design 5.2: a registry with a quarantined row or a rollback alarm is
	// degraded, and says so where an operator looks.
	if s.clients != nil {
		if why := s.clients.degraded(); why != "" {
			return fmt.Errorf("%w: %s", errRegistryDegraded, why)
		}
	}
	return nil
}

// errRegistryDegraded is /readyz while the client registry quarantined a row or
// reads as a rollback.
var errRegistryDegraded = errors.New("the client registry is degraded")

// errStateBehind is /readyz while a revocation has not reached the database.
var errStateBehind = errors.New("a revocation has not reached the state database yet")

func (s *server) metricsHandler() http.Handler {
	return endpoint.Handler(endpoint.Options{
		Ready:      s.readiness,
		Collectors: []endpoint.Collector{endpoint.BuildInfo("bridge"), endpoint.GoRuntime, s.collect},
	})
}

// collect is this provider's families.
func (s *server) collect(w *endpoint.Writer) {
	up := 0.0
	if s.ready() {
		up = 1
	}
	w.Gauge("bridge_start_time_seconds", "When this process started, in Unix seconds.", endpoint.S(float64(s.started.Unix())))
	w.Gauge("bridge_ready", "1 while the federation's metadata is loaded and still valid.", endpoint.S(up))
	if md := s.fed.Metadata(); md != nil {
		w.Gauge("bridge_metadata_valid_until_timestamp_seconds", "When the federation stops vouching for the metadata in use.", endpoint.S(float64(md.ValidUntil.Unix())))
		w.Gauge("bridge_metadata_idps", "SAML 2.0 identity providers in the metadata in use.", endpoint.S(float64(len(md.IdPs))))
		w.Gauge("bridge_metadata_skipped", "Lines saying what was left out of the metadata in use: one per identity provider left out, and one per entity with signing certificates that do not parse, however many.", endpoint.S(float64(len(md.Skipped))))
	}
	// A failed notice of a client change is noted here, not in /readyz: the
	// provider still serves, and an endpoint that fails its readiness for a mail
	// that did not go out would take it out of rotation.
	if t := s.notifyFailedAt.Load(); t != 0 {
		w.Gauge("bridge_client_notify_last_failure_timestamp_seconds", "When a notice of a client change last failed to reach the other administrators.", endpoint.S(float64(t)))
	}
	s.fedState.mu.Lock()
	last := s.fedState.lastRefresh
	ok, failed := s.fedState.refreshes["ok"], s.fedState.refreshes["failed"]
	s.fedState.mu.Unlock()
	if !last.IsZero() {
		w.Gauge("bridge_metadata_last_refresh_timestamp_seconds", "When the metadata was last fetched successfully.", endpoint.S(float64(last.Unix())))
	}
	w.Counter("bridge_metadata_refreshes_total", "Metadata fetches, by outcome.",
		endpoint.S(float64(failed), endpoint.L("result", "failed")), endpoint.S(float64(ok), endpoint.L("result", "ok")))
	w.Gauge("bridge_logins_in_progress", "Logins gone to an IdP and not yet back, estimated: started minus answered over the last 15 minutes.", endpoint.S(float64(s.logins.inProgress(s.now()))))
	w.Gauge("bridge_devices_waiting", "Device grants waiting for their person.", endpoint.S(float64(s.devices.count())))
	w.Gauge("bridge_refresh_families", "Refresh token families alive.", endpoint.S(float64(s.families.count())))
	w.Gauge("bridge_access_tokens", "Access tokens this provider still honours at /userinfo.", endpoint.S(float64(s.issued.count())))
	people, idps := s.disabled.list(s.now())
	w.Gauge("bridge_disabled", "People and institutions disabled here, in force.",
		endpoint.S(float64(len(idps)), endpoint.L("kind", "idp")), endpoint.S(float64(len(people)), endpoint.L("kind", "person")))

	names := make([]string, 0, len(counterHelp))
	for n := range counterHelp {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		help, label := counterHelp[n][0], counterHelp[n][1]
		vals := s.counters.get(n)
		if label == "" {
			w.Counter(n, help, endpoint.S(float64(vals[""])))
			continue
		}
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		samples := make([]endpoint.Sample, 0, len(keys))
		for _, k := range keys {
			samples = append(samples, endpoint.S(float64(vals[k]), endpoint.L(label, k)))
		}
		w.Counter(n, help, samples...)
	}
}

// openMetrics opens the metrics listener before anything is served: a
// configuration that asks for it and cannot have it does not start. It
// returns nil when there is no metrics block.
func (s *server) openMetrics() (func(context.Context) error, error) {
	b := s.cfg.Metrics
	if b == nil {
		return nil, nil
	}
	ln, err := net.Listen("tcp", b.Listen)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error { return s.serveMetrics(ctx, ln) }, nil
}

func (s *server) serveMetrics(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s.metricsHandler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	s.logf("metrics on %s", ln.Addr())
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
