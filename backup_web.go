package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

func (a *app) viewBackup(w http.ResponseWriter, _ *http.Request) {
	renderPage(w, http.StatusOK, "backup.html", a.csrfKey)
}

func (a *app) downloadHistoryBackup(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	temp, err := os.CreateTemp("", "cyberscanner-historial-*.db")
	if err != nil {
		serverError(w, err)
		return
	}
	path := temp.Name()
	defer os.Remove(path)
	if err := temp.Close(); err != nil {
		serverError(w, err)
		return
	}

	// SQLite genera una instantánea consistente aunque otras instancias usen el historial.
	if _, err := a.history.db.ExecContext(r.Context(), `VACUUM INTO ?`, path); err != nil {
		serverError(w, err)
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
