package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

const retentionRemovalPath = "/historial/copia/caducidad/retirar"

var errRetentionRemovalChanged = errors.New("La selección cambió. Vuelve a revisar los registros antes de confirmar.")

type retentionRemovalPage struct {
	Totals                                                retentionTotals
	Day, Review, Back, Archive, CSRF, Confirmation, Error string
	Excluded                                              []string
	CanSave                                               bool
	SavedCopy                                             string
}

func (a *app) retentionConfirmation(selection retentionSelection, archiveKey string) string {
	return a.retentionProof("retirar-caducidad", selection, archiveKey)
}

func (a *app) retentionSavedProof(selection retentionSelection, archiveKey, copyID string) string {
	return a.retentionProof("copia-caducidad", selection, archiveKey+"\n"+copyID)
}

func (a *app) retentionProof(purpose string, selection retentionSelection, value string) string {
	mac := hmac.New(sha256.New, []byte(a.csrfKey))
	io.WriteString(mac, purpose+"\n")
	io.WriteString(mac, selection.query().Encode())
	io.WriteString(mac, "\n"+value)
	return hex.EncodeToString(mac.Sum(nil))
}

func readRetentionRemoval(query url.Values) (retentionSelection, string, error) {
	if query.Get("corte") == "" {
		return retentionSelection{}, "", errRetentionRemovalChanged
	}
	selection, err := readRetentionSelection(query, time.Now())
	if err != nil {
		return selection, "", err
	}
	key, err := readRetentionArchiveKey(query.Get("seleccion"))
	if err != nil {
		return selection, "", errRetentionRemovalChanged
	}
	return selection, key, nil
}

func (a *app) reviewRetentionRemoval(w http.ResponseWriter, r *http.Request) {
	selection, key, err := readRetentionRemoval(r.URL.Query())
	if err != nil {
		retentionRemovalError(w, selection, http.StatusUnprocessableEntity, err, "")
		return
	}
	savedCopy := a.retentionSavedCopyLink(r, selection, key)
	preview, err := a.history.retentionPreview(r.Context(), selection, 1)
	if err != nil {
		if errors.Is(err, errRetentionUnknownExclusion) {
			retentionRemovalError(w, selection, http.StatusConflict, err, savedCopy)
			return
		}
		serverError(w, err)
		return
	}
	if preview.ArchiveKey != key {
		retentionRemovalError(w, selection, http.StatusConflict, errRetentionRemovalChanged, savedCopy)
		return
	}
	query := selection.query()
	query.Set("seleccion", key)
	renderPage(w, http.StatusOK, "retention-remove.html", retentionRemovalPage{
		Totals: preview.retentionTotals, Day: preview.Cutoff, Excluded: selection.Excluded,
		Review: retentionRemovalPath + "?" + query.Encode(), Back: selection.pageLink(1),
		Archive: "/historial/copia/caducidad.db?" + query.Encode(),
		CSRF:    a.csrfKey, Confirmation: a.retentionConfirmation(selection, key),
		CanSave: a.recovery != nil, SavedCopy: savedCopy,
	})
}

func (a *app) retentionSavedCopyLink(r *http.Request, selection retentionSelection, key string) string {
	if a.recovery == nil {
		return ""
	}
	query := r.URL.Query()
	id := query.Get("copia")
	if !isRecoveryName(id) || !sameToken(query.Get("copia_revisionada"), a.retentionSavedProof(selection, key, id)) {
		return ""
	}
	if !a.recovery.mu.TryLock() {
		return ""
	}
	defer a.recovery.mu.Unlock()
	if _, err := a.recovery.find(id); err != nil {
		return ""
	}
	return "/historial/copia?guardada=" + url.QueryEscape(id) + "#copia-" + id
}

func (a *app) confirmRetentionRemoval(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	selection, key, err := readRetentionRemoval(r.URL.Query())
	if err != nil {
		retentionRemovalError(w, selection, http.StatusUnprocessableEntity, err, "")
		return
	}
	if r.PostForm.Get("confirmar") != "si" ||
		!sameToken(r.PostForm.Get("revision"), a.retentionConfirmation(selection, key)) {
		retentionRemovalError(w, selection, http.StatusUnprocessableEntity, errors.New("Abre la revisión y confirma la retirada de los registros."), "")
		return
	}
	if err := a.history.removeRetentionSelection(r.Context(), selection, key); err != nil {
		switch {
		case errors.Is(err, errRetentionRemovalChanged), errors.Is(err, errRetentionUnknownExclusion):
			retentionRemovalError(w, selection, http.StatusConflict, err, "")
		case historyStorageFull(err):
			retentionRemovalError(w, selection, http.StatusInsufficientStorage, errors.New(historyWriteSpaceMessage), "")
		default:
			serverError(w, err)
		}
		return
	}
	query := selection.query()
	query.Set("retirada", "1")
	http.Redirect(w, r, "/historial/copia?"+query.Encode()+"#resultado-caducidad", http.StatusSeeOther)
}

func retentionRemovalError(w http.ResponseWriter, selection retentionSelection, status int, err error, savedCopy string) {
	back := "/historial/copia#caducidad"
	if selection.Days > 0 {
		back = selection.pageLink(1)
	}
	renderPage(w, status, "retention-remove.html", retentionRemovalPage{Back: back, Error: err.Error(), SavedCopy: savedCopy})
}

func (store *historyStore) removeRetentionSelection(ctx context.Context, selection retentionSelection, expectedKey string) error {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := selection.checkExclusions(ctx, tx, ""); err != nil {
		return err
	}

	// Las bajas conservan la selección original aunque cambien las relaciones entre informes y ejecuciones.
	const selected = "CREATE TEMP TABLE retention_removal AS "
	cutoff := selection.Cutoff.UnixMilli()
	if _, err := tx.ExecContext(ctx, selected+retentionCandidates+"SELECT "+archiveCandidateColumns+" FROM candidates",
		cutoff, selection.exclusionsJSON()); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+archiveCandidateColumns+" FROM retention_removal ORDER BY is_report, id")
	if err != nil {
		return err
	}
	_, key, err := fingerprintArchiveCandidates(rows, cutoff)
	if err != nil {
		return err
	}
	if key == "" || !sameToken(key, expectedKey) {
		return errRetentionRemovalChanged
	}
	for _, query := range []string{
		"DELETE FROM scan_runs WHERE id IN (SELECT id FROM retention_removal WHERE is_report = 0)",
		"DELETE FROM imports WHERE id IN (SELECT id FROM retention_removal WHERE is_report = 1)",
		"DROP TABLE retention_removal",
	} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return tx.Commit()
}
