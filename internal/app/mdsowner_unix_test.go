// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package app

import (
	"io/fs"
	"os"
	"strings"
	"testing"
)

// ownerless is a directory whose file system reports no owner.
type ownerless struct{ fs.FileInfo }

func (ownerless) Sys() any { return nil }

func TestMDSDirProblemRefusesAnOwnerItCannotRead(t *testing.T) {
	dir := t.TempDir()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p := mdsOwnerProblem(dir, fi, os.Getuid()); p != "" {
		t.Fatalf("control: the caller's own directory was refused: %s", p)
	}
	if p := mdsOwnerProblem(dir, ownerless{fi}, os.Getuid()); !strings.Contains(p, "owner can be read") {
		t.Errorf("a directory without a readable owner: got %q", p)
	}
}

// Only a unix directory has an owner to compare.
func TestMDSDirProblemRefusesADirectoryOfAnotherUser(t *testing.T) {
	if p := mdsDirProblem(t.TempDir(), os.Getuid()+1); p == "" {
		t.Error("a directory of another user was accepted")
	}
}
