// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package app

import (
	"os"
	"testing"
)

// Only a unix directory has an owner to compare.
func TestMDSDirProblemRefusesADirectoryOfAnotherUser(t *testing.T) {
	if p := mdsDirProblem(t.TempDir(), os.Getuid()+1); p == "" {
		t.Error("a directory of another user was accepted")
	}
}
