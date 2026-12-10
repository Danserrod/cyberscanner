package main

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestScanLockReleasesWhileADuplicatedDescriptorIsOpen(t *testing.T) {
	t.Parallel()
	store := historyStore{path: filepath.Join(t.TempDir(), "historial.db")}
	first, err := store.lockScan()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	duplicate, err := unix.FcntlInt(first.file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(duplicate)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := store.lockScan()
	if err != nil {
		t.Fatalf("El bloqueo anterior siguió activo por el descriptor duplicado: %v", err)
	}
	defer second.Close()
}
