package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
)

const historyBackupManifest = "SHA256SUMS"

func createHistoryBackup(ctx context.Context, sourceDir, destination string) (backupVerification, error) {
	if err := ctx.Err(); err != nil {
		return backupVerification{}, err
	}
	source, err := openHistoryBackupSource(sourceDir)
	if err != nil {
		return backupVerification{}, err
	}
	defer source.db.Close()
	return saveHistoryBackup(ctx, destination, func(pending string) error {
		if err := writeHistorySnapshot(ctx, source.db, pending); err != nil {
			return fmt.Errorf("crear una instantánea del historial: %w", err)
		}
		return nil
	})
}

func createHistoryBackupZip(ctx context.Context, sourceDir, destination string) error {
	return writeHistoryBackupZipFile(ctx, destination, func(directory string) (string, func(), error) {
		source, err := openHistoryBackupSource(sourceDir)
		if err != nil {
			return "", nil, err
		}
		defer source.db.Close()
		path, cleanup, err := historySnapshotIn(ctx, source.db, directory)
		if err != nil {
			return "", nil, fmt.Errorf("crear una instantánea del historial: %w", err)
		}
		return path, cleanup, nil
	})
}

func writeHistoryBackupZipFile(ctx context.Context, destination string, snapshot func(string) (string, func(), error)) error {
	if !isHistoryBackupZipName(destination) {
		return errors.New("Indica un archivo nuevo con la extensión .zip para guardar la copia.")
	}
	destination, err := filepath.Abs(destination)
	if err != nil {
		return fmt.Errorf("resolver el destino de la copia ZIP: %w", err)
	}
	return writeNewExportFile(ctx, destination, func(output io.Writer) error {
		path, cleanup, err := snapshot(filepath.Dir(destination))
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
		return writeHistoryBackupZip(ctx, output, backup)
	})
}

func openHistoryBackupSource(sourceDir string) (*historyStore, error) {
	source, err := filepath.Abs(filepath.Join(sourceDir, historyFilename))
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(source)
	if err != nil {
		return nil, fmt.Errorf("leer el historial: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("el historial no es un archivo SQLite")
	}
	db, err := sql.Open("sqlite", historyReadOnlyDSN(source))
	if err != nil {
		return nil, err
	}
	return &historyStore{db: db, path: source}, nil
}

func saveLocalHistoryBackup(ctx context.Context, directory string) (recoveryIndexEntry, error) {
	if err := ctx.Err(); err != nil {
		return recoveryIndexEntry{}, err
	}
	source, err := openHistoryBackupSource(directory)
	if err != nil {
		return recoveryIndexEntry{}, err
	}
	defer source.db.Close()
	recovery := browserRecovery{root: filepath.Join(filepath.Dir(source.path), "recuperaciones")}
	id, err := recovery.saveFullHistory(ctx, source)
	if err != nil {
		return recoveryIndexEntry{}, err
	}
	entry, err := recovery.find(id)
	if err != nil {
		return recoveryIndexEntry{}, err
	}
	return entry.indexEntry(), nil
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
	if err := syncBackupFile(pending); err != nil {
		return backupVerification{}, fmt.Errorf("sincronizar la copia del historial: %w", err)
	}
	line := details.SHA256 + "  " + historyFilename + "\n"
	manifestFile, err := os.OpenFile(manifest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return backupVerification{}, fmt.Errorf("crear el manifiesto SHA-256: %w", err)
	}
	manifestCreated = true
	if _, err := manifestFile.WriteString(line); err != nil {
		manifestFile.Close()
		return backupVerification{}, fmt.Errorf("guardar el manifiesto SHA-256: %w", err)
	}
	if err := errors.Join(manifestFile.Sync(), manifestFile.Close()); err != nil {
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

func syncBackupFile(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}
