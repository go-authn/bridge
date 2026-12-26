// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package app

import (
	"fmt"
	"os"
	"syscall"
)

// mdsDirProblem says why `mds-aaguids --fetch`, run as uid, must not write
// dir: the service stores its own refreshes of the blob there, and a directory
// or file made by another user (root, typically) leaves it unable to store them,
// so the blob it verifies is discarded and every administrator is refused when
// the cached one expires. "" when dir exists and uid owns it.
func mdsDirProblem(dir string, uid int) string {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Sprintf("%s cannot be read (%v): create it owned by the service user and run this command as that user", dir, err)
	}
	return mdsOwnerProblem(dir, fi, uid)
}

// mdsOwnerProblem judges what stat said of dir. An owner that cannot be read is
// a problem, never an acceptance: nothing then shows the service can write there.
func mdsOwnerProblem(dir string, fi os.FileInfo, uid int) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		return fmt.Sprintf("%s is not a directory whose owner can be read", dir)
	}
	if int(st.Uid) != uid {
		return fmt.Sprintf("%s is owned by uid %d and this command runs as uid %d: run it as the service user (for example `sudo -u <user> authn-bridge mds-aaguids --fetch ...`), so that the service can keep refreshing the metadata", dir, st.Uid, uid)
	}
	return ""
}
