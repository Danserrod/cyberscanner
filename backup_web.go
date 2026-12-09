package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const backupTransferTimeout = 5 * time.Minute

// Las operaciones sobre una copia pueden requerir más tiempo que una respuesta HTML.
func extendBackupTransfer(w http.ResponseWriter, upload bool) {
	controller := http.NewResponseController(w)
	deadline := time.Now().Add(backupTransferTimeout)
	if upload {
		_ = controller.SetReadDeadline(deadline)
	}
	_ = controller.SetWriteDeadline(deadline)
}

func (a *app) viewBackup(w http.ResponseWriter, r *http.Request) {
	a.renderBackup(w, r, http.StatusOK, "")
}

func (a *app) backupWriteError(w http.ResponseWriter, r *http.Request, err error) {
	if !historyStorageFull(err) {
		serverError(w, err)
		return
	}
	log.Printf("CyberScanner: guardar la copia temporal del historial: %v", err)
	a.renderBackup(w, r, http.StatusInsufficientStorage, "No hay espacio suficiente en el volumen de la carpeta temporal para crear la copia.")
}

func (a *app) downloadHistoryBackup(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	extendBackupTransfer(w, false)
	path, cleanup, err := temporaryHistorySnapshot(r.Context(), a.history.db)
	if err != nil {
		a.backupWriteError(w, r, err)
		return
	}
	defer cleanup()
	name := "CyberScanner-historial-" + time.Now().UTC().Format(recoveryDate) + ".db"
	sendHistoryBackup(w, r.Context(), path, name, r.PostForm.Get("formato") == "zip")
}

func temporaryHistorySnapshot(ctx context.Context, db *sql.DB) (string, func(), error) {
	return historySnapshotIn(ctx, db, "")
}

func historySnapshotIn(ctx context.Context, db *sql.DB, directory string) (string, func(), error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if directory == "" {
		directory = os.TempDir()
	}
	directory, err := filepath.Abs(directory)
	if err != nil {
		return "", nil, fmt.Errorf("resolver el destino de la instantánea: %w", err)
	}
	temp, err := os.CreateTemp(directory, "cyberscanner-historial-*.db")
	if err != nil {
		return "", nil, err
	}
	path := temp.Name()
	cleanup := func() {
		if err := removeBackupFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la copia temporal del historial: %v", err)
		}
	}
	if err := temp.Close(); err != nil {
		cleanup()
		return "", nil, err
	}

	if err := writeHistorySnapshot(ctx, db, path); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

func writeHistorySnapshot(ctx context.Context, db *sql.DB, path string) error {
	// SQLite genera una instantánea consistente aunque otras instancias usen el historial.
	_, err := db.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}

func sendHistoryBackup(w http.ResponseWriter, ctx context.Context, path, name string, asZip bool) {
	backup, err := os.Open(path)
	if err != nil {
		serverError(w, err)
		return
	}
	defer backup.Close()
	if asZip {
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+strings.TrimSuffix(name, ".db")+`.zip"`)
		if err := writeHistoryBackupZip(ctx, w, backup); err != nil && ctx.Err() == nil {
			log.Printf("CyberScanner: enviar el ZIP del historial: %v", err)
		}
		return
	}
	info, err := backup.Stat()
	if err != nil {
		serverError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	if _, err := io.Copy(w, backup); err != nil {
		log.Printf("CyberScanner: enviar la copia del historial: %v", err)
	}
}

func writeHistoryBackupZip(ctx context.Context, destination io.Writer, backup io.Reader) error {
	archive := zip.NewWriter(destination)
	entry, err := archive.CreateHeader(&zip.FileHeader{Name: historyFilename, Method: zip.Store})
	if err != nil {
		return err
	}
	digest := sha256.New()
	if _, err := io.Copy(io.MultiWriter(entry, digest), contextReader{ctx: ctx, input: backup}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	manifest := fmt.Sprintf("%x  %s\n", digest.Sum(nil), historyFilename)
	if err := writeZipFile(archive, historyBackupManifest, []byte(manifest)); err != nil {
		return err
	}
	return archive.Close()
}
