package main

import (
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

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
	temp, err := os.CreateTemp("", "cyberscanner-historial-*.db")
	if err != nil {
		a.backupWriteError(w, r, err)
		return
	}
	path := temp.Name()
	defer func() {
		if err := removeBackupFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la copia temporal del historial: %v", err)
		}
	}()
	if err := temp.Close(); err != nil {
		a.backupWriteError(w, r, err)
		return
	}

	// SQLite genera una instantánea consistente aunque otras instancias usen el historial.
	if _, err := a.history.db.ExecContext(r.Context(), `VACUUM INTO ?`, path); err != nil {
		a.backupWriteError(w, r, err)
		return
	}
	backup, err := os.Open(path)
	if err != nil {
		serverError(w, err)
		return
	}
	defer backup.Close()
	info, err := backup.Stat()
	if err != nil {
		serverError(w, err)
		return
	}

	name := "CyberScanner-historial-" + time.Now().UTC().Format("20060102T150405Z") + ".db"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	if _, err := io.Copy(w, backup); err != nil {
		log.Printf("CyberScanner: enviar la copia del historial: %v", err)
	}
}
