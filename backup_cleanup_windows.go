package main

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func removeBackupFile(path string) error {
	return retryBackupFileOperation(func() error { return os.Remove(path) }, false)
}

func replaceBackupMetadataFile(source, target string) error {
	// Windows puede devolver acceso denegado mientras otra instancia lee el nombre.
	return retryBackupFileOperation(func() error { return os.Rename(source, target) }, true)
}

func retryBackupFileOperation(operation func() error, retryAccessDenied bool) error {
	for _, wait := range [...]time.Duration{25, 50, 100, 200} {
		err := operation()
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) &&
			!(retryAccessDenied && errors.Is(err, windows.ERROR_ACCESS_DENIED)) {
			return err
		}
		time.Sleep(wait * time.Millisecond)
	}
	return operation()
}
