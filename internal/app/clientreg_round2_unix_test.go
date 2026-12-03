//go:build unix

package app

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// N4: a FIFO where the file belongs must not stall the start.
func TestAFifoInPlaceOfTheRegistryFileDoesNotBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, registryFileName)
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("no fifo here:", err)
	}
	km := testKm(t)
	done := make(chan bool, 1)
	go func() {
		_, bad := readRegistryFile(km, path)
		done <- bad
	}()
	select {
	case bad := <-done:
		if !bad {
			t.Error("a FIFO was read as no file")
		}
	case <-time.After(5 * time.Second):
		// Unblock the stuck open so the goroutine does not outlive the test.
		if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		t.Fatal("reading a FIFO blocked")
	}
	// A directory, too.
	d := filepath.Join(t.TempDir(), registryFileName)
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, bad := readRegistryFile(km, d); !bad {
		t.Error("a directory was read as no file")
	}
}
