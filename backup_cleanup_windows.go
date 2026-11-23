package main

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func removeBackupFile(path string) error {
	for _, wait := range [...]time.Duration{25, 50, 100, 200} {
		err := os.Remove(path)
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		time.Sleep(wait * time.Millisecond)
	}
	return os.Remove(path)
}
