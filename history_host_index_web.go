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

func (a *app) auditHostHistoryIndex(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	extendBackupTransfer(w, false)
	audit, err := auditHistoryHostIndex(r.Context(), filepath.Dir(a.history.path), webHostIndexIssueLimit, false)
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
