// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"time"
)

// The sweep of pending requests (design 6.3): a request that waited seven days
// for a second administrator ends, and the audit says so like any other change.

// clientSweepEvery is how often the sweep looks, by the clock of its ticker.
const clientSweepEvery = time.Hour

// sweepPendingClients ends the expired requests and records each one (audit,
// log, notice to the administrators). It returns how many it ended. The age is
// read from the registry's clock, so a test moves the clock, not the sweep.
func (s *server) sweepPendingClients() int {
	if s.clients == nil || s.clients.ceiling == nil {
		return 0
	}
	ended, fails := s.clients.expirePending(s.hasOtherAdmin)
	for _, err := range fails {
		s.logf("client request expiry failed: %v", err)
		s.counters.inc("bridge_client_request_expiry_failures_total", "")
	}
	for _, e := range ended {
		// Expiry ends what reject ends: the refresh families and tokens go too.
		s.revokeClient(e.ID)
		if e.Orphaned {
			s.logf("client request %s expired: no administrator other than its requester is left to approve it", e.ID)
		}
		in := &gatedAction{Admin: sweepActor, Action: "expire", Client: e.ID}
		s.recordClientChange(in)
		s.counters.inc("bridge_client_requests_expired_total", "")
	}
	return len(ended)
}

// clientSweepLoop sweeps once at start, then every hour, until ctx ends: a
// provider restarted more often than hourly still expires its requests.
func (s *server) clientSweepLoop(ctx context.Context) {
	s.sweepPendingClients()
	t := time.NewTicker(clientSweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sweepPendingClients()
		}
	}
}
