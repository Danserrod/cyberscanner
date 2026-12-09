package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
)

type historyEvidenceAudit struct {
	SchemaVersion int                  `json:"schema_version"`
	HistorySchema int                  `json:"history_schema_version"`
	Evidence      *backupEvidenceCheck `json:"evidence"`
}

func auditHistoryEvidence(ctx context.Context, directory string, issueLimit int) (historyEvidenceAudit, error) {
	store, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return historyEvidenceAudit{}, err
	}
	defer store.db.Close()
	result, err := inspectStoredEvidence(ctx, store.db, historySchemaVersion, issueLimit)
	if err != nil {
		return historyEvidenceAudit{}, err
	}
	return historyEvidenceAudit{SchemaVersion: 1, HistorySchema: historySchemaVersion, Evidence: result}, nil
}

func (issue backupEvidenceIssue) RecordURL() string {
	if issue.Kind == "partial_xml" {
		return "/escaneos/" + url.PathEscape(issue.ID)
	}
	return "/informes/" + url.PathEscape(issue.ID) + "/evidencias"
}

func (a *app) auditCurrentHistory(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	extendBackupTransfer(w, false)
	report, err := auditHistoryEvidence(r.Context(), filepath.Dir(a.history.path), webEvidenceIssueLimit)
	if err != nil {
		serverError(w, err)
		return
	}
	switch r.URL.Query().Get("formato") {
	case "json":
		data, err := json.Marshal(report)
		if err != nil {
			serverError(w, err)
			return
		}
		downloadJSON(w, "auditoria-evidencias.json", append(data, '\n'))
		return
	case "csv":
		data, err := report.csv()
		if err != nil {
			serverError(w, err)
			return
		}
		downloadAttachment(w, "auditoria-evidencias.csv", "text/csv; charset=utf-8", data)
		return
	}
	status := http.StatusOK
	if report.Evidence.HasIssues() {
		status = http.StatusUnprocessableEntity
	}
	renderPage(w, status, "history-audit.html", report.Evidence)
}
