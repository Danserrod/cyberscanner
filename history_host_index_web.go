package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
)

const webHostIndexIssueLimit = 100

func (issue hostIndexIssue) ReportURL() string {
	return "/informes/" + url.PathEscape(issue.ReportID) + "/evidencias"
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
