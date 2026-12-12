// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"errors"
	"fmt"
	"os/user"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/go-hamadryad/hamadryad/cobra"
)

// `authn-bridge clients list|disable|delete|requarantine|accept-rollback`
// administers the stored clients of the client_registration block, offline: it
// opens the state database itself, takes the registry lease (so it refuses
// while a running provider holds it), and records the operating-system user
// that ran it as the author of the change. A change takes effect at the
// provider's next start.
// clientsConfig loads the configuration; a test replaces it.
var clientsConfig = loadConfigIn

func newClientsCmd(configs func() []string) *cobra.Command {
	root := &cobra.Command{
		Use:   "clients",
		Short: "list, disable, delete or re-quarantine the stored (registered) clients",
		Long: `Administer the stored clients of the client_registration { } block. The
provider must not be holding the registry lease: stop it, or wait until its
lease (45 s) lapses. Every change is recorded with the operating-system user
that made it.

    authn-bridge clients list            --config /etc/authn-bridge
    authn-bridge clients disable         --config /etc/authn-bridge <client-id>
    authn-bridge clients delete          --config /etc/authn-bridge <client-id>
    authn-bridge clients requarantine    --config /etc/authn-bridge <client-id>
    authn-bridge clients accept-rollback --config /etc/authn-bridge
    authn-bridge clients audit-start     --config /etc/authn-bridge

audit-start writes the first record of the audit chain of a registry that has
none (it refuses when a record or an anchor exists). requarantine sets a client
back to pending: an administrator must approve it again. accept-rollback acknowledges that the registry file was older than the
database (a restored backup) and sets every active or disabled client to
pending.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return cmd.Help() },
	}

	// with opens the registry under the lease and runs fn; the lease is
	// released on the way out.
	with := func(cmd *cobra.Command, needLease bool, fn func(r *clientRegistry, by string) error) error {
		cfg, err := clientsConfig(configs(), true)
		if err != nil {
			return err
		}
		defer cfg.close()
		if cfg.ClientRegistration == nil {
			return errors.New("the configuration has no client_registration block")
		}
		if cfg.State == nil {
			return errors.New("the configuration has no state block: the clients are kept there")
		}
		logf := func(f string, a ...any) { fmt.Fprintf(cmd.ErrOrStderr(), f+"\n", a...) }
		p := &persister{b: cfg.State, logf: logf, count: func(string, string) {}}
		r, err := openRegistry(cfg, p, time.Now, logf)
		if err != nil {
			return err
		}
		by := "cli:unknown"
		if u, err := user.Current(); err == nil && u.Username != "" {
			by = "cli:" + u.Username
		}
		if needLease {
			l, err := acquireLease(p, time.Now)
			if err != nil {
				return err
			}
			defer l.release()
			if err := r.begin(l); err != nil {
				return err
			}
		}
		return fn(r, by)
	}

	root.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "list the stored clients, with their effective status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return with(cmd, false, func(r *clientRegistry, _ string) error {
				cs := r.list()
				sort.Slice(cs, func(i, j int) bool { return cs[i].row.ID < cs[j].row.ID })
				w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
				fmt.Fprintln(w, "ID\tNAME\tSTATUS\tAUTH")
				for _, c := range cs {
					if c.row.Status == clientDeleted {
						continue
					}
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", shown(c.row.ID), shown(c.row.Name), c.status, c.row.Auth)
				}
				return w.Flush()
			})
		},
	})
	one := func(use, short string, do func(r *clientRegistry, id, by string) error) {
		root.AddCommand(&cobra.Command{
			Use:   use + " <client-id>",
			Short: short,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return with(cmd, true, func(r *clientRegistry, by string) error {
					// As at the gate: never a change over a chain that cannot take
					// its record, and the record once the change is made.
					if err := r.audit.writable(); err != nil {
						return err
					}
					name, scopes := r.describeBefore(args[0])
					_, _, before := r.describe(args[0])
					return recordCLI(r, before, do(r, args[0], by), by, use, args[0], name, scopes, func() {
						fmt.Fprintf(cmd.ErrOrStderr(), "%s: %s, by %s\n", use, shown(args[0]), by)
					})
				})
			},
		})
	}
	one("disable", "refuse a client's tokens and logins from now on", func(r *clientRegistry, id, by string) error {
		return r.setStatus(id, by, clientDisabled)
	})
	one("delete", "delete a client (a tombstone remains as an audit record)", func(r *clientRegistry, id, by string) error {
		return r.remove(id, by)
	})
	one("requarantine", "set a client back to pending, to be approved again", func(r *clientRegistry, id, by string) error {
		return r.requarantine(id, by)
	})
	root.AddCommand(&cobra.Command{
		Use:   "accept-rollback",
		Short: "accept an older registry file; every active or disabled client becomes pending",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return with(cmd, true, func(r *clientRegistry, by string) error {
				// No check of the chain first: this is the way out of a rollback.
				_, _, before := r.describe("")
				return recordCLI(r, before, r.acceptRollback(by), by, "accept-rollback", "", "", "", func() {
					fmt.Fprintf(cmd.ErrOrStderr(), "accept-rollback: by %s\n", by)
				})
			})
		},
	})
	root.AddCommand(&cobra.Command{
		Use:   "audit-start",
		Short: "start the audit chain of a registry that has none (once)",
		Long: `Writes the signed first record of the audit chain, at the registry's current
generation. A registry that changed before the audit existed has no chain, and
a registry whose chain was removed looks the same: the provider refuses client
changes over either until an operator has looked and run this once. It refuses
when a record or an anchor exists.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return with(cmd, true, func(r *clientRegistry, by string) error {
				_, _, gen := r.describe("")
				if err := r.audit.startChain(&auditRow{Admin: by, Action: "audit-start", Credential: "cli", Addr: "cli", Generation: gen}); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "audit-start: by %s\n", by)
				return nil
			})
		},
	})
	return root
}

// recordCLI leaves the audit row of an offline change. When the change failed
// after the registry moved to a new generation (its file could not be written:
// the change is stored and takes effect), the row is written all the same, so
// the chain is not left one generation behind, and both errors are returned.
func recordCLI(r *clientRegistry, before uint64, doErr error, by, action, id, name, scopes string, done func()) error {
	if _, _, after := r.describe(id); doErr != nil && after == before {
		return doErr
	}
	if err := r.auditCLI(by, action, id, name, scopes); err != nil {
		if doErr != nil {
			return errors.Join(doErr, fmt.Errorf("its audit record could not be stored: %w", err))
		}
		return fmt.Errorf("the change was made, but its audit record could not be stored: %w", err)
	}
	if doErr != nil {
		return doErr
	}
	done()
	return nil
}
