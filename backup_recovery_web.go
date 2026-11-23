package main

import (
	"errors"
	"io"
	"log"
	"net/http"
)

const maxBackupUpload = 256 << 20

type backupPage struct {
	CSRF, Error      string
	RestoreAvailable bool
	Busy             bool
	Entries          []recoveryEntry
	Active           *recoveryEntry
	OpenURL          string
	RecoveredDBSize  string
	Storage          *historyStorage
}

func (a *app) renderBackup(w http.ResponseWriter, r *http.Request, status int, message string) {
	page := backupPage{CSRF: a.csrfKey, Error: message, RestoreAvailable: a.recovery != nil}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		storage, err := a.history.storage(r.Context())
		if err == nil {
			page.Storage = &storage
		} else if r.Context().Err() == nil {
			log.Printf("CyberScanner: consultar el uso del historial: %v", err)
		}
	}
	if a.recovery != nil {
		if a.recovery.mu.TryLock() {
			if a.recovery.active != nil {
				page.Active = &a.recovery.active.entry
				page.OpenURL = a.recovery.active.app.launchURL()
			}
			entries, err := a.recovery.entries()
			a.recovery.mu.Unlock()
			if err != nil {
				log.Printf("CyberScanner: leer las recuperaciones: %v", err)
				if page.Error == "" {
					page.Error = "No se pudo leer la carpeta de recuperaciones."
				}
			}
			page.Entries = entries
			if len(entries) > 0 {
				var totalBytes int64
				for _, entry := range entries {
					totalBytes += entry.DBBytes
				}
				page.RecoveredDBSize = formatByteSize(totalBytes)
			}
		} else {
			page.Busy = true
		}
	}
	renderPage(w, status, "backup.html", page)
}

func (a *app) restoreBackupInBrowser(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > maxBackupUpload {
		a.recoveryResult(w, r, &http.MaxBytesError{Limit: maxBackupUpload})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupUpload)
	parts, err := r.MultipartReader()
	if err != nil {
		a.renderBackup(w, r, http.StatusBadRequest, "Selecciona un archivo de copia del historial.")
		return
	}
	csrf, err := parts.NextPart()
	if err != nil || csrf.FormName() != "csrf" {
		http.Error(w, "La solicitud no es válida. Recarga la página.", http.StatusForbidden)
		return
	}
	token, err := io.ReadAll(io.LimitReader(csrf, 128))
	if err != nil || !sameToken(string(token), a.csrfKey) {
		http.Error(w, "La solicitud no es válida. Recarga la página.", http.StatusForbidden)
		return
	}
	file, err := parts.NextPart()
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) || errors.Is(err, io.ErrUnexpectedEOF) {
			a.recoveryResult(w, r, err)
			return
		}
		a.renderBackup(w, r, http.StatusBadRequest, "Selecciona un archivo de copia del historial.")
		return
	}
	if file.FormName() != "copia" || file.FileName() == "" {
		a.renderBackup(w, r, http.StatusBadRequest, "Selecciona un archivo de copia del historial.")
		return
	}
	a.recoveryResult(w, r, a.recovery.restore(r.Context(), file))
}

func (a *app) openRecoveredHistory(w http.ResponseWriter, r *http.Request) {
	if a.checkForm(w, r) {
		a.recoveryResult(w, r, a.recovery.open(r.Context(), r.PostForm.Get("copia")))
	}
}

func (a *app) closeRecoveredHistory(w http.ResponseWriter, r *http.Request) {
	if a.checkForm(w, r) {
		a.recoveryResult(w, r, a.recovery.closeSession())
	}
}

func (a *app) recoveryResult(w http.ResponseWriter, r *http.Request, err error) {
	var limit *http.MaxBytesError
	switch {
	case err == nil:
		http.Redirect(w, r, "/historial/copia", http.StatusSeeOther)
	case errors.As(err, &limit):
		a.renderBackup(w, r, http.StatusRequestEntityTooLarge, "La carga supera 256 MiB. Usa la opción de terminal para abrir esta copia.")
	case errors.Is(err, io.ErrUnexpectedEOF):
		a.renderBackup(w, r, http.StatusBadRequest, "La carga de la copia quedó incompleta. Selecciona el archivo y vuelve a intentarlo.")
	case errors.Is(err, errInvalidHistoryBackup):
		a.renderBackup(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, errRecoveryBusy), errors.Is(err, errRecoveryOpen):
		a.renderBackup(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, errRecoveryMissing):
		a.renderBackup(w, r, http.StatusNotFound, err.Error())
	case errors.Is(err, errRecoverySaved):
		log.Printf("CyberScanner: abrir una copia guardada: %v", err)
		a.renderBackup(w, r, http.StatusInternalServerError, errRecoverySaved.Error())
	case historyStorageFull(err):
		log.Printf("CyberScanner: guardar la recuperación: %v", err)
		a.renderBackup(w, r, http.StatusInsufficientStorage, recoveryStorageFullMessage)
	default:
		log.Printf("CyberScanner: recuperar el historial: %v", err)
		a.renderBackup(w, r, http.StatusInternalServerError, "No se pudo recuperar la copia. Consulta la terminal.")
	}
}
