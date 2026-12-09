package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
)

const webHostIndexIssueLimit = 100

func (issue hostIndexIssue) ReportURL() string {
	return "/informes/" + url.PathEscape(issue.ReportID) + "/evidencias"
}

type hostIndexRebuildPage struct {
	CSRF, Error string
	Result      *hostIndexRebuild
}

func (a *app) rebuildHostIndexInBrowser(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	extendBackupTransfer(w, false)
	result, err := rebuildHostIndex(r.Context(), filepath.Dir(a.history.path), true)
	page := hostIndexRebuildPage{CSRF: a.csrfKey}
	var evidence *hostIndexRebuildEvidenceError
	switch {
	case err == nil:
		page.Result = &result
		renderPage(w, http.StatusOK, "host-index-rebuild.html", page)
	case errors.As(err, &evidence):
		page.Error = fmt.Sprintf("La reconstrucción se detuvo al comprobar el XML del informe %s. %v", evidence.id, evidence.cause)
		renderPage(w, http.StatusUnprocessableEntity, "host-index-rebuild.html", page)
	case historyBusy(err):
		page.Error = "El historial está ocupado. Cierra las otras operaciones y vuelve a reconstruir el índice."
		renderPage(w, http.StatusConflict, "host-index-rebuild.html", page)
	case historyStorageFull(err):
		page.Error = historyWriteSpaceMessage
		renderPage(w, http.StatusInsufficientStorage, "host-index-rebuild.html", page)
	case r.Context().Err() == nil:
		serverError(w, err)
	}
}

func (issue hostIndexIssue) XMLProblemLabel() string {
	switch issue.XMLProblem {
	case "missing":
		return "XML ausente"
	case "unrecorded":
		return "XML sin huella registrada"
	case "changed":
		return "XML con huella distinta"
	case "invalid":
		return "XML ilegible"
	case "over_limit":
		return "XML por encima del límite de lectura"
	default:
		return ""
	}
}

func (a *app) auditHostHistoryIndex(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	references := r.PostForm["referencia"]
	fromXML := len(references) == 1 && references[0] == "xml"
	if len(references) != 0 && !fromXML {
		http.Error(w, "Selecciona una referencia válida para comprobar el índice.", http.StatusBadRequest)
		return
	}
	extendBackupTransfer(w, false)
	audit, err := auditHistoryHostIndex(r.Context(), filepath.Dir(a.history.path), webHostIndexIssueLimit, fromXML)
	if err != nil {
		serverError(w, err)
		return
	}
	if r.URL.Query().Get("formato") == "json" {
		data, err := json.Marshal(audit)
		if err != nil {
			serverError(w, err)
			return
		}
		downloadJSON(w, "auditoria-seguimiento-equipos.json", append(data, '\n'))
		return
	}
	status := http.StatusOK
	if audit.HasIssues() {
		status = http.StatusUnprocessableEntity
	}
	renderPage(w, status, "host-index-audit.html", struct {
		hostIndexAudit
		CSRF string
	}{hostIndexAudit: audit, CSRF: a.csrfKey})
}
