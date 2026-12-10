package main

import (
	"context"
	"errors"
	"fmt"
	"os"
)

var errFileLocked = errors.New("el archivo está bloqueado")

type scanLock struct {
	file *os.File
}

func (lock *scanLock) Close() error {
	// Un descriptor duplicado durante el arranque de otro proceso puede sobrevivir al cierre local.
	return errors.Join(unlockFile(lock.file), lock.file.Close())
}

func (store *historyStore) lockScan() (*scanLock, error) {
	file, err := os.OpenFile(store.path+".escaneo.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("abrir el control de escaneos: %w", err)
	}
	if err := tryFileLock(file); err != nil {
		file.Close()
		if errors.Is(err, errFileLocked) {
			return nil, errScanBusy
		}
		return nil, fmt.Errorf("bloquear el historial para iniciar un escaneo: %w", err)
	}
	return &scanLock{file: file}, nil
}

func (store *historyStore) recoverScansOnStartup(ctx context.Context) error {
	lock, err := store.lockScan()
	if err == errScanBusy {
		return nil
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	return store.markInterruptedScans(ctx)
}
