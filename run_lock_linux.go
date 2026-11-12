package main

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func lockScanFile(file *os.File) error {
	err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return errScanBusy
	}
	if err != nil {
		return fmt.Errorf("bloquear el historial para iniciar un escaneo: %w", err)
	}
	return nil
}
