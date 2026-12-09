package main

import (
	"context"
	"io"
	"os"
)

func (recovery *browserRecovery) exportZIP(ctx context.Context, id, destination string) error {
	if err := checkExportDestination(destination); err != nil {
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
	return writeNewExportFile(ctx, destination, func(output io.Writer) error {
		return writeHistoryBackupZip(ctx, output, backup)
	})
}
