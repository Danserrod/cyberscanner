package main

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxBackupUpload    = 256 << 20
	maxBackupMultipart = maxBackupUpload + (64 << 10)
	recoveriesPerPage  = 25
)

var (
	errInvalidEvidenceOption = errors.New("La opción de comprobar evidencias no es válida.")
	errInvalidIndexOption    = errors.New("La opción de comprobar el índice de equipos no es válida.")
)
var errZipUploadStorageFull = errors.New("No hay espacio suficiente en el volumen de la carpeta temporal para leer el ZIP.")

type backupUpload struct {
	data     io.Reader
	filename string
	options  restoreOptions
}

// La copia SQLite sigue entrando como flujo. Solo el ZIP necesita un archivo temporal para leer su directorio.
func (upload *backupUpload) prepare(ctx context.Context) (func(), error) {
	if !isHistoryBackupZipName(upload.filename) {
		return func() {}, nil
	}
	buffered := bufio.NewReader(upload.data)
	upload.data = buffered
	if header, _ := buffered.Peek(len(sqliteBackupHeader)); string(header) == sqliteBackupHeader {
		return func() {}, nil
	}
	temp, err := os.CreateTemp("", "cyberscanner-carga-*.zip")
	if err != nil {
		return nil, zipUploadWriteError(err)
	}
	cleanup := func() {
		temp.Close()
		if err := removeBackupFile(temp.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("CyberScanner: retirar la carga ZIP temporal: %v", err)
		}
	}
	size, err := io.Copy(temp, contextReader{ctx: ctx, input: buffered})
	if err != nil {
		cleanup()
		return nil, zipUploadWriteError(err)
	}
	database, digest, err := readHistoryBackupZip(temp, size, upload.options.expectedHash)
	if err != nil {
		cleanup()
		return nil, err
	}
	upload.data, upload.options.expectedHash = database, digest
	return func() {
		database.Close()
		cleanup()
	}, nil
}

func zipUploadWriteError(err error) error {
	if historyStorageFull(err) {
		return errors.Join(errZipUploadStorageFull, err)
	}
	return err
}

type backupPage struct {
	CSRF, Error      string
	Verified         *backupVerification
	VerifiedRecovery string
	RestoreAvailable bool
	Busy             bool
	Entries          []recoveryEntry
	RecoveryQuery    string
	RecoveryMatches  int
	RecoveryTotal    int
	RecoveryPage     int
	RecoveryPages    int
	RecoveryPrevious string
	RecoveryNext     string
	Active           *recoveryEntry
	OpenURL          string
	RecoveredDBSize  string
	SavedRecoveryID  string
	NamedRecoveryID  string
	Storage          *historyStorageView
	Retention        retentionPage
}

func (a *app) renderBackup(w http.ResponseWriter, r *http.Request, status int, message string) {
	a.renderBackupResult(w, r, status, message, nil, "")
}

func (a *app) renderBackupResult(w http.ResponseWriter, r *http.Request, status int, message string, verified *backupVerification, recoveryID string) {
	days, err := a.history.suggestedRetentionDays(r.Context())
	if err != nil {
		days = defaultRetentionDays
	}
	page := backupPage{
		CSRF: a.csrfKey, Error: message, Verified: verified, VerifiedRecovery: recoveryID, RestoreAvailable: a.recovery != nil,
		Retention: retentionPage{Days: strconv.Itoa(days), MaxDays: maxRetentionDays},
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if status == http.StatusOK {
			status = a.viewRetention(r, &page.Retention)
		}
		storage, err := a.history.storage(r.Context())
		if err == nil {
			view := storage.view()
			page.Storage = &view
		} else if r.Context().Err() == nil {
			log.Printf("CyberScanner: consultar el uso del historial: %v", err)
		}
	}
	if a.recovery != nil {
		if a.recovery.mu.TryLock() {
			if a.recovery.active != nil {
				activeEntry := a.recovery.active.entry
				activeEntry.Label = readRecoveryLabel(activeEntry.Folder)
				page.Active = &activeEntry
				page.OpenURL = a.recovery.active.app.launchURL()
			}
			entries, err := a.recovery.entries()
			if err != nil {
				log.Printf("CyberScanner: leer las recuperaciones: %v", err)
				if page.Error == "" {
					page.Error = "No se pudo leer la carpeta de recuperaciones."
				}
			}
			if err := page.showRecoveryEntries(r, entries); err != nil && status == http.StatusOK {
				page.Error, status = err.Error(), http.StatusBadRequest
			}
			a.recovery.mu.Unlock()
		} else {
			page.Busy = true
		}
	}
	renderPage(w, status, "backup.html", page)
}

func (page *backupPage) showRecoveryEntries(r *http.Request, entries []recoveryEntry) error {
	if len(entries) == 0 {
		return nil
	}
	query := r.URL.Query()
	savedID := ""
	namedID := ""
	if r.Method == http.MethodGet {
		savedID = query.Get("guardada")
		namedID = query.Get("nombrada")
	}
	var totalBytes int64
	for _, entry := range entries {
		totalBytes += entry.DBBytes
	}
	page.RecoveredDBSize = formatByteSize(totalBytes)
	page.RecoveryTotal = len(entries)
	selected, err := readHistoryPage(query.Get("pagina-copias"))
	term := query.Get("q-copia")
	if r.Method == http.MethodPost {
		term = r.PostForm.Get("q-copia")
	}
	if savedID != "" || namedID != "" {
		term = ""
	}
	term, queryErr := parseRecoveryQuery(term)
	if queryErr != nil {
		err = queryErr
	}
	if term != "" {
		matches := matchRecoveryEntries(entries, strings.ToLower(term))
		if page.VerifiedRecovery != "" && !slices.ContainsFunc(matches, func(entry recoveryEntry) bool {
			return entry.ID == page.VerifiedRecovery
		}) {
			term = ""
		} else {
			entries = matches
		}
	}
	page.RecoveryQuery = term
	page.RecoveryMatches = len(entries)
	if len(entries) == 0 {
		return err
	}
	page.RecoveryPages = 1 + (len(entries)-1)/recoveriesPerPage
	selected = min(selected, page.RecoveryPages)
	for index, entry := range entries {
		if entry.ID == savedID {
			page.SavedRecoveryID = entry.ID
			selected = 1 + index/recoveriesPerPage
		}
		if entry.ID == namedID {
			page.NamedRecoveryID = entry.ID
			selected = 1 + index/recoveriesPerPage
		}
		if entry.ID == page.VerifiedRecovery {
			selected = 1 + index/recoveriesPerPage
		}
	}
	page.RecoveryPage = selected
	start := (selected - 1) * recoveriesPerPage
	page.Entries = entries[start:min(start+recoveriesPerPage, len(entries))]
	if term == "" {
		for index := range page.Entries {
			entry := &page.Entries[index]
			entry.loadMetadata()
		}
	}
	query.Del("guardada")
	query.Del("nombrada")
	if term == "" {
		query.Del("q-copia")
	} else {
		query.Set("q-copia", term)
	}
	link := func(number int) string {
		query.Set("pagina-copias", strconv.Itoa(number))
		return "/historial/copia?" + query.Encode() + "#copias-recuperadas"
	}
	if selected > 1 {
		page.RecoveryPrevious = link(selected - 1)
	}
	if selected < page.RecoveryPages {
		page.RecoveryNext = link(selected + 1)
	}
	return err
}

func matchRecoveryEntries(entries []recoveryEntry, term string) []recoveryEntry {
	var matches []recoveryEntry
	for _, entry := range entries {
		entry.loadMetadata()
		if entry.matchesQuery(term) {
			matches = append(matches, entry)
		}
	}
	return matches
}

func (a *app) restoreBackupInBrowser(w http.ResponseWriter, r *http.Request) {
	a.restoreUploadedBackup(w, r, true)
}

func (a *app) saveBackupInBrowser(w http.ResponseWriter, r *http.Request) {
	a.restoreUploadedBackup(w, r, false)
}

func (a *app) saveFullHistoryInBrowser(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	extendBackupTransfer(w, false)
	id, err := a.recovery.saveFullHistory(r.Context(), a.history)
	if err != nil {
		a.recoveryResult(w, r, err)
		return
	}
	http.Redirect(w, r, recoverySavedLink(id), http.StatusSeeOther)
}

func (a *app) restoreUploadedBackup(w http.ResponseWriter, r *http.Request, openNow bool) {
	if upload := a.readBackupUpload(w, r); upload != nil {
		upload.options.issueLimit = webEvidenceIssueLimit
		id, err := a.recovery.restore(r.Context(), upload, openNow)
		if err == nil && !openNow {
			http.Redirect(w, r, recoverySavedLink(id), http.StatusSeeOther)
			return
		}
		if errors.Is(err, errRecoveryBusy) || errors.Is(err, errRecoveryOpen) {
			// La carga ya está acotada. Termina de leerla sin guardarla para poder responder con el conflicto completo.
			_, _ = io.Copy(io.Discard, contextReader{ctx: r.Context(), input: r.Body})
		}
		a.recoveryResult(w, r, err)
	}
}

func recoverySavedLink(id string) string {
	return "/historial/copia?guardada=" + url.QueryEscape(id) + "#copia-" + id
}

type backupVerificationReceipt struct {
	SchemaVersion int                `json:"schema_version"`
	VerifiedAtUTC time.Time          `json:"verified_at_utc"`
	Result        string             `json:"result"`
	RecoveryID    string             `json:"recovery_id,omitempty"`
	Verification  backupVerification `json:"verification"`
}

func newBackupVerificationReceipt(details backupVerification, recoveryID string) backupVerificationReceipt {
	result := "structural_only"
	if details.HostIndex != nil {
		result = "verified"
	}
	if details.Evidence != nil {
		result = "verified"
		if details.Evidence.Unrecorded != 0 {
			result = "unrecorded_fingerprints"
		}
	}
	if details.HasIssues() {
		result = "discrepancies"
	}
	return backupVerificationReceipt{
		SchemaVersion: 1,
		VerifiedAtUTC: time.Now().UTC(),
		Result:        result,
		RecoveryID:    recoveryID,
		Verification:  details,
	}
}

func downloadBackupVerification(w http.ResponseWriter, details backupVerification, recoveryID string) {
	receipt := newBackupVerificationReceipt(details, recoveryID)
	data, err := json.Marshal(receipt)
	if err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	downloadJSON(w, "acta-verificacion-copia.json", append(data, '\n'))
}

func (a *app) showBackupVerification(w http.ResponseWriter, r *http.Request, details backupVerification, recoveryID string) {
	if r.URL.Query().Get("formato") == "json" {
		downloadBackupVerification(w, details, recoveryID)
		return
	}
	status := http.StatusOK
	if details.HasIssues() {
		status = http.StatusUnprocessableEntity
	}
	a.renderBackupResult(w, r, status, "", &details, recoveryID)
}

func (a *app) verifyBackupInBrowser(w http.ResponseWriter, r *http.Request) {
	upload := a.readBackupUpload(w, r)
	if upload == nil {
		return
	}
	cleanup, err := upload.prepare(r.Context())
	var details backupVerification
	if err == nil {
		defer cleanup()
		details, err = verifyHistoryBackupFromReader(r.Context(), upload.data, backupVerificationOptions{
			expectedHash:  upload.options.expectedHash,
			checkEvidence: upload.options.checkEvidence || r.URL.Query().Get("evidencias") == "1",
			indexMode:     upload.options.indexMode,
			issueLimit:    webEvidenceIssueLimit,
		})
	}
	switch {
	case err == nil:
		a.showBackupVerification(w, r, details, "")
	case historyStorageFull(err):
		log.Printf("CyberScanner: preparar la copia para verificar: %v", err)
		a.renderBackup(w, r, http.StatusInsufficientStorage, "No hay espacio suficiente en el volumen de la carpeta temporal para verificar la copia.")
	default:
		var limit *http.MaxBytesError
		if errors.As(err, &limit) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, errInvalidHistoryBackup) ||
			errors.Is(err, errBackupHashMismatch) || errors.Is(err, errInvalidBackupManifest) || errors.Is(err, zip.ErrChecksum) {
			a.recoveryResult(w, r, err)
			return
		}
		log.Printf("CyberScanner: verificar la copia: %v", err)
		a.renderBackup(w, r, http.StatusInternalServerError, "No se pudo verificar la copia. Consulta la terminal.")
	}
}

func (a *app) readBackupUpload(w http.ResponseWriter, r *http.Request) *backupUpload {
	if r.ContentLength > maxBackupMultipart {
		a.recoveryResult(w, r, &http.MaxBytesError{Limit: maxBackupUpload})
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupMultipart)
	parts, err := r.MultipartReader()
	if err != nil {
		a.renderBackup(w, r, http.StatusBadRequest, "Selecciona un archivo de copia del historial.")
		return nil
	}
	csrf, err := parts.NextPart()
	if err != nil || csrf.FormName() != "csrf" {
		http.Error(w, "La solicitud no es válida. Recarga la página.", http.StatusForbidden)
		return nil
	}
	token, err := io.ReadAll(io.LimitReader(csrf, 128))
	if err != nil || !sameToken(string(token), a.csrfKey) {
		http.Error(w, "La solicitud no es válida. Recarga la página.", http.StatusForbidden)
		return nil
	}
	extendBackupTransfer(w, true)
	file, options, err := backupFilePart(parts)
	if err != nil {
		// Con la sesión validada, termina la carga acotada para entregar el error completo.
		_, _ = io.Copy(io.Discard, contextReader{ctx: r.Context(), input: r.Body})
		var limit *http.MaxBytesError
		if errors.As(err, &limit) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, errInvalidBackupHash) ||
			errors.Is(err, errInvalidEvidenceOption) || errors.Is(err, errInvalidIndexOption) {
			a.recoveryResult(w, r, err)
			return nil
		}
		a.renderBackup(w, r, http.StatusBadRequest, "Selecciona un archivo de copia del historial.")
		return nil
	}
	if file.FormName() != "copia" || file.FileName() == "" {
		_, _ = io.Copy(io.Discard, contextReader{ctx: r.Context(), input: r.Body})
		a.renderBackup(w, r, http.StatusBadRequest, "Selecciona un archivo de copia del historial.")
		return nil
	}
	return &backupUpload{
		data: http.MaxBytesReader(w, file, maxBackupUpload), filename: file.FileName(), options: options,
	}
}

func backupFilePart(parts *multipart.Reader) (*multipart.Part, restoreOptions, error) {
	var options restoreOptions
	part, err := parts.NextPart()
	if err != nil {
		return nil, options, err
	}
	if part.FormName() == "sha256" {
		raw, err := io.ReadAll(io.LimitReader(part, 65))
		if err != nil {
			return nil, options, err
		}
		if len(raw) > 64 {
			return nil, options, errInvalidBackupHash
		}
		options.expectedHash, err = parseBackupHash(string(raw))
		if err != nil {
			return nil, options, err
		}
		part, err = parts.NextPart()
		if err != nil {
			return nil, options, err
		}
	}
	if part.FormName() == "comprobar_evidencias" {
		if err := readBackupCheckbox(part, errInvalidEvidenceOption); err != nil {
			return nil, options, err
		}
		options.checkEvidence = true
		part, err = parts.NextPart()
		if err != nil {
			return nil, options, err
		}
	}
	if part.FormName() == "comprobar_indice" {
		value, err := io.ReadAll(io.LimitReader(part, 4))
		if err != nil {
			return nil, options, err
		}
		if part.FileName() != "" {
			return nil, options, errInvalidIndexOption
		}
		options.indexMode, err = parseBackupIndexMode(string(value))
		if err != nil {
			return nil, options, err
		}
		part, err = parts.NextPart()
	}
	return part, options, err
}

func parseBackupIndexMode(value string) (backupIndexMode, error) {
	switch value {
	case "":
		return backupIndexNone, nil
	case "1":
		return backupIndexMetadata, nil
	case "xml":
		return backupIndexFromXML, nil
	default:
		return backupIndexNone, errInvalidIndexOption
	}
}

func readBackupCheckbox(part *multipart.Part, invalid error) error {
	value, err := io.ReadAll(io.LimitReader(part, 2))
	if err != nil {
		return err
	}
	if string(value) != "1" || part.FileName() != "" {
		return invalid
	}
	return nil
}

func (a *app) openRecoveredHistory(w http.ResponseWriter, r *http.Request) {
	if a.checkForm(w, r) {
		a.recoveryResult(w, r, a.recovery.open(r.Context(), r.PostForm.Get("copia")))
	}
}

func (a *app) renameRecoveredHistory(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	id := r.PostForm.Get("copia")
	err := a.recovery.rename(id, r.PostForm.Get("anterior"), r.PostForm.Get("nombre"))
	if err != nil {
		a.recoveryResult(w, r, err)
		return
	}
	http.Redirect(w, r, "/historial/copia?nombrada="+url.QueryEscape(id)+"#copia-"+id, http.StatusSeeOther)
}

func (a *app) downloadRecoveredHistory(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	extendBackupTransfer(w, false)
	id := r.PostForm.Get("copia")
	path, cleanup, err := a.recovery.snapshot(r.Context(), id)
	if err != nil {
		a.snapshotRecoveryError(w, r, err)
		return
	}
	defer cleanup()
	if err := checkHistoryBackup(r.Context(), path, nil); err != nil {
		a.recoveryResult(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sendHistoryBackup(w, r.Context(), path, "CyberScanner-recuperacion-"+id+".db", true)
}

func (a *app) verifyRecoveredHistory(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	mode, err := parseBackupIndexMode(r.PostForm.Get("comprobar_indice"))
	if err != nil || len(r.PostForm["comprobar_indice"]) > 1 {
		a.recoveryResult(w, r, errInvalidIndexOption)
		return
	}
	extendBackupTransfer(w, false)
	id := r.PostForm.Get("copia")
	verified, err := a.recovery.verify(r.Context(), id, backupVerificationOptions{indexMode: mode, issueLimit: webEvidenceIssueLimit})
	if err != nil {
		a.snapshotRecoveryError(w, r, err)
		return
	}
	a.showBackupVerification(w, r, verified, id)
}

func (a *app) snapshotRecoveryError(w http.ResponseWriter, r *http.Request, err error) {
	if historyStorageFull(err) {
		a.backupWriteError(w, r, err)
		return
	}
	a.recoveryResult(w, r, err)
}

func (a *app) closeRecoveredHistory(w http.ResponseWriter, r *http.Request) {
	if a.checkForm(w, r) {
		a.recoveryResult(w, r, a.recovery.closeSession())
	}
}

func (a *app) downloadRecoveryIndex(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	if !a.recovery.mu.TryLock() {
		a.recoveryResult(w, r, errRecoveryBusy)
		return
	}
	extendBackupTransfer(w, false)
	csv := strings.HasSuffix(r.URL.Path, ".csv")
	document, err := a.recovery.exportRecoveryIndex(r.Context(), r.PostForm.Get("q-copia"), csv)
	a.recovery.mu.Unlock()
	if err != nil {
		a.recoveryResult(w, r, err)
		return
	}
	if csv {
		downloadAttachment(w, "copias-recuperadas.csv", "text/csv; charset=utf-8", document)
		return
	}
	downloadJSON(w, "copias-recuperadas.json", document)
}

func (a *app) recoveryResult(w http.ResponseWriter, r *http.Request, err error) {
	var limit *http.MaxBytesError
	var verificationError *restoreVerificationError
	switch {
	case err == nil:
		http.Redirect(w, r, "/historial/copia", http.StatusSeeOther)
	case errors.As(err, &limit):
		a.renderBackup(w, r, http.StatusRequestEntityTooLarge, "La carga supera 256 MiB. Usa la opción de terminal para abrir esta copia.")
	case errors.Is(err, io.ErrUnexpectedEOF):
		a.renderBackup(w, r, http.StatusBadRequest, "La carga de la copia quedó incompleta. Selecciona el archivo y vuelve a intentarlo.")
	case errors.Is(err, errInvalidEvidenceOption), errors.Is(err, errInvalidIndexOption), errors.Is(err, errInvalidRecoveryLabel), errors.Is(err, errInvalidRecoveryQuery):
		a.renderBackup(w, r, http.StatusBadRequest, err.Error())
	case errors.As(err, &verificationError):
		a.renderBackupResult(w, r, http.StatusUnprocessableEntity, err.Error(), &verificationError.verification, "")
	case errors.Is(err, errInvalidHistoryBackup), errors.Is(err, errInvalidBackupHash), errors.Is(err, errBackupHashMismatch),
		errors.Is(err, errInvalidBackupManifest):
		a.renderBackup(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, zip.ErrChecksum):
		a.renderBackup(w, r, http.StatusUnprocessableEntity, "El ZIP no supera la comprobación de integridad.")
	case errors.Is(err, errRecoveryBusy), errors.Is(err, errRecoveryOpen), errors.Is(err, errRecoveryRenamed):
		a.renderBackup(w, r, http.StatusConflict, err.Error())
	case errors.Is(err, errRecoveryMissing):
		a.renderBackup(w, r, http.StatusNotFound, err.Error())
	case errors.Is(err, errRecoverySaved):
		log.Printf("CyberScanner: abrir una copia guardada: %v", err)
		a.renderBackup(w, r, http.StatusInternalServerError, errRecoverySaved.Error())
	case errors.Is(err, errZipUploadStorageFull):
		a.renderBackup(w, r, http.StatusInsufficientStorage, errZipUploadStorageFull.Error())
	case historyStorageFull(err):
		log.Printf("CyberScanner: guardar la recuperación: %v", err)
		a.renderBackup(w, r, http.StatusInsufficientStorage, recoveryStorageFullMessage)
	default:
		log.Printf("CyberScanner: recuperar el historial: %v", err)
		a.renderBackup(w, r, http.StatusInternalServerError, "No se pudo recuperar la copia. Consulta la terminal.")
	}
}
