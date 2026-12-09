package main

import (
	"errors"
	"net/http"
	"path/filepath"
)

type historyCompactionPage struct {
	CSRF, Error   string
	Before, After historyStorageView
	Result        *historyCompaction
}

func (a *app) reviewHistoryCompaction(w http.ResponseWriter, r *http.Request) {
	storage, err := a.history.storage(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	renderPage(w, http.StatusOK, "history-compaction.html", historyCompactionPage{CSRF: a.csrfKey, Before: storage.view()})
}

func (a *app) compactHistoryInBrowser(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	extendBackupTransfer(w, false)
	result, err := compactHistory(r.Context(), filepath.Dir(a.history.path))
	page := historyCompactionPage{CSRF: a.csrfKey}
	switch {
	case err == nil:
		page.Result = &result
		page.Before, page.After = result.Before.view(), result.After.view()
		renderPage(w, http.StatusOK, "history-compaction.html", page)
	case errors.Is(err, errHistoryCompactionBusy):
		page.Error = err.Error()
		renderPage(w, http.StatusConflict, "history-compaction.html", page)
	case historyStorageFull(err):
		page.Error = "No hay espacio suficiente para compactar el historial."
		renderPage(w, http.StatusInsufficientStorage, "history-compaction.html", page)
	default:
		serverError(w, err)
	}
}
