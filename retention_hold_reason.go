package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxRetentionHoldReason = 240

var (
	errInvalidRetentionHoldReason = errors.New("Escribe hasta 240 caracteres para el motivo de la protección.")
	errChangedRetentionHoldReason = errors.New("La protección o su motivo cambiaron. Revisa la lista antes de volver a guardar.")
)

func parseRetentionHoldReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if !utf8.ValidString(reason) || utf8.RuneCountInString(reason) > maxRetentionHoldReason ||
		strings.ContainsFunc(reason, unicode.IsControl) {
		return "", errInvalidRetentionHoldReason
	}
	return reason, nil
}

func (store *historyStore) setRetentionHoldReason(ctx context.Context, id, kind string, protectedAt int64, previous, reason string) error {
	column, _ := retentionHoldReference(kind)
	if column == "" {
		return errUnknownRetentionHold
	}
	reason, err := parseRetentionHoldReason(reason)
	if err != nil {
		return err
	}
	result, err := store.db.ExecContext(ctx, "UPDATE retention_holds SET reason = ? WHERE "+column+
		" = ? AND protected_at = ? AND reason = ?", reason, id, protectedAt, previous)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err == nil && changed == 0 {
		return errChangedRetentionHoldReason
	}
	return err
}

func (a *app) editRetentionHoldReason(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	page, err := readHistoryPage(r.PostForm.Get("pagina"))
	if err != nil {
		a.renderRetentionHolds(w, r, http.StatusBadRequest, 1, err.Error())
		return
	}
	term, err := parseRetentionHoldQuery(r.URL.Query().Get("q"))
	if err != nil {
		a.renderRetentionHolds(w, r, http.StatusUnprocessableEntity, page, err.Error())
		return
	}
	id, kind := r.PostForm.Get("id"), r.PostForm.Get("tipo")
	stamp, err := strconv.ParseInt(r.PostForm.Get("desde"), 10, 64)
	if err != nil || !retentionIDPattern.MatchString(id) {
		a.renderRetentionHolds(w, r, http.StatusBadRequest, page, "Selecciona una protección y vuelve a intentarlo.")
		return
	}
	err = a.history.setRetentionHoldReason(r.Context(), id, kind, stamp, r.PostForm.Get("anterior"), r.PostForm.Get("motivo"))
	switch {
	case errors.Is(err, errInvalidRetentionHoldReason):
		a.renderRetentionHolds(w, r, http.StatusUnprocessableEntity, page, err.Error())
	case errors.Is(err, errChangedRetentionHoldReason):
		a.renderRetentionHolds(w, r, http.StatusConflict, page, err.Error())
	case errors.Is(err, errUnknownRetentionHold):
		a.renderRetentionHolds(w, r, http.StatusNotFound, page, err.Error())
	case historyStorageFull(err):
		a.renderRetentionHolds(w, r, http.StatusInsufficientStorage, page, historyWriteSpaceMessage)
	case err != nil:
		serverError(w, err)
	default:
		query := retentionHoldsQuery(term, page)
		query.Set("motivo", "guardado")
		http.Redirect(w, r, retentionHoldsPath+"?"+query.Encode()+"#motivo-"+kind+"-"+id, http.StatusSeeOther)
	}
}
