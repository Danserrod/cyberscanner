package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func (recovery *browserRecovery) exportZIP(ctx context.Context, id, destination string) error {
	if _, err := os.Lstat(destination); err == nil {
		return fmt.Errorf("el archivo de destino ya existe: %s", destination)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	path, cleanup, err := recovery.snapshot(ctx, id)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := checkHistoryBackup(ctx, path, nil); err != nil {
		return err
	}
	backup, err := os.Open(path)
	if err != nil {
		return err
	}
	defer backup.Close()
	pending, err := os.CreateTemp(filepath.Dir(destination), "cyberscanner-export-*.pendiente")
	if err != nil {
		return err
	}
	defer func() {
		pending.Close()
		if err := removeBackupFile(pending.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la exportación pendiente: %v", err)
		}
	}()
	if err := writeHistoryBackupZip(ctx, pending, backup); err != nil {
		return err
	}
	if err := errors.Join(pending.Sync(), pending.Close()); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := installNewBackupFile(pending.Name(), destination); err != nil {
		return fmt.Errorf("guardar el ZIP: %w", err)
	}
	return nil
}
