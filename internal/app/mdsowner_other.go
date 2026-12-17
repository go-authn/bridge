// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix

package app

import (
	"fmt"
	"os"
)

// mdsDirProblem: there is no owner to compare on this platform (the service
// runs on unix), but a directory that cannot be read is refused all the same.
func mdsDirProblem(dir string, uid int) string {
	if _, err := os.Stat(dir); err != nil {
		return fmt.Sprintf("%s cannot be read (%v): create it owned by the service user and run this command as that user", dir, err)
	}
	return ""
}
