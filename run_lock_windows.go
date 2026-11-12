package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func lockScanFile(file *os.File) error {
	var location windows.Overlapped
	err := windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &location)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return errScanBusy
	}
	if err != nil {
		return fmt.Errorf("bloquear el historial para iniciar un escaneo: %w", err)
	}
	return nil
}
