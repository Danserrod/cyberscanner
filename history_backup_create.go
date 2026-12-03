package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

const historyBackupManifest = "SHA256SUMS"

func createHistoryBackup(ctx context.Context, sourceDir, destination string) (backupVerification, error) {
	if err := ctx.Err(); err != nil {
		return backupVerification{}, err
	}
	source, err := filepath.Abs(filepath.Join(sourceDir, historyFilename))
	if err != nil {
		return backupVerification{}, err
	}
	info, err := os.Stat(source)
	if err != nil {
		return backupVerification{}, fmt.Errorf("leer el historial: %w", err)
	}
	if !info.Mode().IsRegular() {
		return backupVerification{}, errors.New("el historial no es un archivo SQLite")
	}
	return saveHistoryBackup(ctx, destination, func(pending string) error {
		// El historial de origen se abre en modo lectura. SQLite escribe la instantánea en otra carpeta.
		db, err := sql.Open("sqlite", historyReadOnlyDSN(source))
		if err != nil {
			return err
		}
		defer db.Close()
		if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, pending); err != nil {
			return fmt.Errorf("crear una instantánea del historial: %w", err)
		}
		return nil
	})
}

func saveHistoryBackup(ctx context.Context, destination string, snapshot func(string) error) (backupVerification, error) {
	if err := ctx.Err(); err != nil {
		return backupVerification{}, err
	}
	destination, err := filepath.Abs(destination)
	if err != nil {
		return backupVerification{}, err
	}
	if err := os.Mkdir(destination, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return backupVerification{}, errors.New("la carpeta de destino ya existe. Elige una carpeta nueva")
		}
		return backupVerification{}, fmt.Errorf("crear la carpeta de la copia: %w", err)
	}

	pending := filepath.Join(destination, "copia.pendiente")
	manifest := filepath.Join(destination, historyBackupManifest)
	manifestCreated := false
	saved := false
	defer func() {
		if err := removeBackupFile(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar el archivo temporal de la copia: %v", err)
		}
		if saved {
			return
		}
		if manifestCreated {
			if err := removeBackupFile(manifest); err != nil && !errors.Is(err, os.ErrNotExist) {
				log.Printf("CyberScanner: retirar el manifiesto de una copia incompleta: %v", err)
			}
		}
		if err := os.Remove(destination); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la carpeta de la copia incompleta: %v", err)
		}
	}()

	if err := snapshot(pending); err != nil {
		return backupVerification{}, err
	}
	details, err := verifyHistoryBackupFile(ctx, pending, "", false)
	if err != nil {
		return backupVerification{}, err
	}
	line := details.SHA256 + "  " + historyFilename + "\n"
	manifestFile, err := os.OpenFile(manifest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return backupVerification{}, fmt.Errorf("crear el manifiesto SHA-256: %w", err)
	}
	manifestCreated = true
	_, writeErr := manifestFile.WriteString(line)
	if err := errors.Join(writeErr, manifestFile.Close()); err != nil {
		return backupVerification{}, fmt.Errorf("guardar el manifiesto SHA-256: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return backupVerification{}, err
	}
	if err := installNewBackupFile(pending, filepath.Join(destination, historyFilename)); err != nil {
		return backupVerification{}, fmt.Errorf("guardar la copia del historial: %w", err)
	}
	saved = true
	return details, nil
}
