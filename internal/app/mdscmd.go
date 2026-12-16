// SPDX-License-Identifier: BSD-3-Clause

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/go-authn/fido/mds"
	"github.com/go-hamadryad/hamadryad/cobra"
)

// mdsLoad reads the FIDO metadata blob of dir, verified (signature chain
// pinned to the GlobalSign root, CRLs, nextUpdate). Without fetch only the
// cache is read, so nothing leaves the host; with it, a cache that does not
// verify is replaced by a download. A variable so that tests give it a blob
// signed by their own root.
var mdsLoad = func(ctx context.Context, dir string, fetch bool) (*mds.Blob, error) {
	c := &mds.Client{Dir: dir, Options: mds.Options{Now: time.Now}}
	if !fetch {
		c.Fetch = func(string) ([]byte, error) {
			return nil, errors.New("no verified cached FIDO metadata in " + dir + " (--fetch downloads it)")
		}
	}
	return c.Load(ctx, false)
}

// mdsStatus is the CURRENT status of e (the latest status report, MDS 3.1.3:
// "The latest StatusReport entry MUST reflect the current status") and the
// first status of the whole history that this service treats as compromised,
// "" when none. A compromised report refuses a model however old it is
// (attest.go, mdsCompromised).
func mdsStatus(e *mds.Entry) (current, compromised string) {
	if n := len(e.StatusReports); n > 0 {
		current = e.StatusReports[n-1].Status
	}
	for _, r := range e.StatusReports {
		if mdsCompromised[r.Status] {
			return current, r.Status
		}
	}
	return current, ""
}

// oneLine is s with every control character (a newline would end the comment
// of an --hcl line inside a block the operator pastes) replaced by a space.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return ' '
		}
		return r
	}, s)
}

// newMDSAAGUIDsCmd is `authn-bridge mds-aaguids --match <word>`: the AAGUIDs of
// the verified FIDO metadata whose description (or AAGUID) contains word, with
// their certification level and status, to choose the models of
// local { admin_aaguids } from. It is read-only.
func newMDSAAGUIDsCmd(out io.Writer) *cobra.Command {
	var match, dir string
	var fetch, hcl bool
	cmd := &cobra.Command{
		Use:   "mds-aaguids --match <word>",
		Short: "list the authenticator models of the FIDO metadata that match a description (to choose admin_aaguids)",
		Long: `Lists the AAGUIDs of the verified FIDO MDS3 blob that match --match (a
case-insensitive part of the description or the AAGUID), with the description,
the CURRENT certification level and the status. It reads the cache of mds_dir
(default ` + defaultMDSDir + `) and verifies it again; --fetch downloads the blob
when there is no verified cache. Nothing is written except by --fetch, which
stores it as the user who runs the command and so refuses unless that user owns
mds_dir: run it as the service user, never as root. Verifying the cache may
refresh the CRLs it depends on when they are stale.

--hcl prints a block to paste into the local block: one commented AAGUID per
model. A model the metadata reports compromised or revoked is printed
commented out, since this service would refuse it anyway.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(match) == "" {
				return errors.New("--match is required: a part of the model's description, such as \"YubiKey Bio\"")
			}
			dir := orDefault(dir, defaultMDSDir)
			// ⛔ A download is stored as the user who runs it: refused unless that
			// user owns the directory, or the service could not refresh it later.
			if fetch {
				if p := mdsDirProblem(dir, os.Getuid()); p != "" {
					return errors.New("--fetch refused: " + p)
				}
			}
			b, err := mdsLoad(cmd.Context(), dir, fetch)
			if err != nil {
				return fmt.Errorf("the FIDO metadata: %w", err)
			}
			es := b.Search(match)
			slices.SortFunc(es, func(a, c *mds.Entry) int {
				return strings.Compare(a.Description()+a.AAGUID, c.Description()+c.AAGUID)
			})
			o := cmd.OutOrStdout()
			now := time.Now()
			if hcl {
				fmt.Fprintln(o, "admin_aaguids = [")
				for _, e := range es {
					cur, bad := mdsStatus(e)
					lv := e.CertificationLevel(now)
					note := fmt.Sprintf("%s, certification %s, status %s", oneLine(e.Description()), lv, orDefault(cur, "none"))
					if bad != "" {
						fmt.Fprintf(o, "  # REFUSED (%s) %q, # %s\n", bad, e.AAGUID, note)
						continue
					}
					fmt.Fprintf(o, "  %q, # %s\n", e.AAGUID, note)
				}
				fmt.Fprintln(o, "]")
			} else {
				tw := tabwriter.NewWriter(o, 0, 8, 2, ' ', 0)
				fmt.Fprintln(tw, "AAGUID\tDESCRIPTION\tCERTIFICATION\tSTATUS")
				for _, e := range es {
					cur, bad := mdsStatus(e)
					st := orDefault(cur, "none")
					if bad != "" {
						st = bad + " (refused)"
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.AAGUID, e.Description(), e.CertificationLevel(now), st)
				}
				if err := tw.Flush(); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "%d model(s) match %q; FIDO metadata no. %d, valid until %s\n", len(es), match, b.No, b.NextUpdate().Format(time.RFC3339))
			if len(es) == 0 {
				return fmt.Errorf("no model of the FIDO metadata matches %q", match)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&match, "match", "", "a part of the description (or AAGUID) to look for, e.g. \"YubiKey Bio\" (required)")
	cmd.Flags().StringVar(&dir, "mds-dir", "", "where the metadata is cached (default "+defaultMDSDir+")")
	cmd.Flags().BoolVar(&fetch, "fetch", false, "download the metadata when there is no verified cache")
	cmd.Flags().BoolVar(&hcl, "hcl", false, "print an admin_aaguids = [ ... ] block to paste, each model commented with its description and certification")
	cmd.SetOut(out)
	return cmd
}

// adminAAGUIDWarnings are the entries of admin_aaguids that the metadata blob
// does not list, or lists with a compromised status or (when minCert is set) a
// current certification below it: a key of such a model cannot be enrolled and
// no longer signs in.
func adminAAGUIDWarnings(b *mds.Blob, aaguids []string, minCert mds.Level, now time.Time) []string {
	var w []string
	for _, a := range aaguids {
		e := b.Lookup(a)
		if e == nil {
			w = append(w, fmt.Sprintf("admin_aaguids: %s is not in the FIDO metadata (no key of this model can be proved)", a))
			continue
		}
		if _, bad := mdsStatus(e); bad != "" {
			w = append(w, fmt.Sprintf("admin_aaguids: %s (%s) has status %s in the FIDO metadata: it is refused", a, e.Description(), bad))
			continue
		}
		if minCert > mds.LevelNone {
			if got := e.CertificationLevel(now); got < minCert {
				w = append(w, fmt.Sprintf("admin_aaguids: %s (%s) is certified %s, below admin_min_certification %s: it is refused", a, e.Description(), got, minCert))
			}
		}
	}
	return w
}
