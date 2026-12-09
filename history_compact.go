package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

type historyCompaction struct {
	SchemaVersion     int            `json:"schema_version"`
	Compacted         bool           `json:"compacted"`
	CheckpointPending bool           `json:"wal_checkpoint_pending"`
	Before            historyStorage `json:"before"`
	After             historyStorage `json:"after"`
}

func compactHistory(ctx context.Context, directory string) (historyCompaction, error) {
	result := historyCompaction{SchemaVersion: 1}
	path, err := filepath.Abs(filepath.Join(directory, historyFilename))
	if err != nil {
		return result, err
	}
	db, err := sql.Open("sqlite", historyMaintenanceDSN(path))
	if err != nil {
		return result, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var schema int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return result, fmt.Errorf("abrir el historial para compactarlo: %w", err)
	}
	if schema != historySchemaVersion {
		return result, errors.New("Abre el historial con esta versión de CyberScanner para actualizarlo antes de compactarlo.")
	}
	store := historyStore{db: db, path: path}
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
		if _, err := db.ExecContext(ctx, "VACUUM"); err != nil {
			var sqliteError *sqlite.Error
			if errors.As(err, &sqliteError) && (sqliteError.Code()&0xff == sqlite3.SQLITE_BUSY || sqliteError.Code()&0xff == sqlite3.SQLITE_LOCKED) {
				return result, errors.New("El historial está ocupado. Cierra las otras operaciones y vuelve a compactarlo.")
			}
			return result, fmt.Errorf("compactar el historial: %w", err)
		}
		result.Compacted = true
	}

	// La compactación ya se confirmó. La comprobación final tiene su propio plazo.
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	var busy, frames, checkpointed int
	if err := db.QueryRowContext(finish, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &checkpointed); err != nil {
		return result, fmt.Errorf("comprobar la consolidación del WAL después de compactar: %w", err)
	}
	result.CheckpointPending = busy != 0
	result.After, err = store.storage(finish)
	if err != nil {
		return result, fmt.Errorf("medir el historial después de compactarlo: %w", err)
	}
	return result, nil
}
