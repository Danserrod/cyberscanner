package main

import (
	"context"
	"fmt"
	"os"
)

func (store *historyStore) lockScan() (*os.File, error) {
	file, err := os.OpenFile(store.path+".escaneo.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("abrir el control de escaneos: %w", err)
	}
	if err := lockScanFile(file); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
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
