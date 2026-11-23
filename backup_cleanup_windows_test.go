package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestRemoveBackupFileWaitsForTemporarySharingViolation(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "copia-temporal.db")
	if err := os.WriteFile(path, []byte("datos de prueba"), 0o600); err != nil {
		t.Fatal(err)
	}
	filename, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(filename, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		windows.CloseHandle(handle)
		t.Fatalf("el bloqueo simulado no produjo un error de uso compartido: %v", err)
	}

	released := make(chan error, 1)
	timer := time.AfterFunc(60*time.Millisecond, func() { released <- windows.CloseHandle(handle) })
	defer timer.Stop()
	err = removeBackupFile(path)
	if closeErr := <-released; closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("la copia temporal sigue presente: %v", err)
	}
}
