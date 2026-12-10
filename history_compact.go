package main

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var errHistoryCompactionBusy = errors.New("El historial está ocupado. Cierra las otras operaciones y vuelve a compactarlo.")

type historyCompaction struct {
	SchemaVersion     int            `json:"schema_version"`
	Compacted         bool           `json:"compacted"`
	CheckpointPending bool           `json:"wal_checkpoint_pending"`
	Before            historyStorage `json:"before"`
	After             historyStorage `json:"after"`
}

func compactHistory(ctx context.Context, directory string) (historyCompaction, error) {
	result := historyCompaction{SchemaVersion: 1}
	store, err := openHistoryForMaintenance(ctx, directory)
	if err != nil {
		return result, err
	}
	defer store.db.Close()
	result.Before, err = store.storage(ctx)
	if err != nil {
		return result, fmt.Errorf("medir el historial antes de compactarlo: %w", err)
	}
	if result.Before.ReusableBytes == 0 && result.Before.WALBytes == 0 {
		result.After = result.Before
		return result, nil
	}
	if result.Before.ReusableBytes > 0 {
		// SQLite reconstruye y confirma la base sin sustituir el archivo manualmente.
		if _, err := store.db.ExecContext(ctx, "VACUUM"); err != nil {
			if historyBusy(err) {
				return result, errHistoryCompactionBusy
			}
			return result, fmt.Errorf("compactar el historial: %w", err)
		}
		result.Compacted = true
	}

	// La compactación ya se confirmó. La comprobación final tiene su propio plazo.
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	// Un lector puede conservar su instantánea. Deja tiempo para medir el WAL pendiente.
	if _, err := store.db.ExecContext(finish, "PRAGMA busy_timeout=500"); err != nil {
		return result, fmt.Errorf("configurar la espera del WAL después de compactar: %w", err)
	}
	var busy, frames, checkpointed int
	err = store.db.QueryRowContext(finish, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &checkpointed)
	if err != nil && !historyBusy(err) {
		return result, fmt.Errorf("comprobar la consolidación del WAL después de compactar: %w", err)
	}
	result.CheckpointPending = busy != 0 || err != nil
	result.After, err = store.storage(finish)
	if err != nil {
		return result, fmt.Errorf("medir el historial después de compactarlo: %w", err)
	}
	return result, nil
}
