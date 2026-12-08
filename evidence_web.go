package main

import (
	"errors"
	"mime"
	"net/http"
	"strconv"
)

type evidencePage struct {
	Entry         historyEntry
	XML, HTML     evidenceFingerprint
	HasDiagnostic bool
	Hold          retentionHoldControl
}

func respondArtifactError(w http.ResponseWriter, r *http.Request, err error) bool {
	if !isArtifactError(err) {
		return respondLookupError(w, r, err)
	}
	view := struct{ ID, Message string }{r.PathValue("id"), err.Error()}
	renderPage(w, http.StatusConflict, "artifact-error.html", view)
	return true
}

func (page evidencePage) CanDownload() bool {
	return page.problem() == nil
}

func (page evidencePage) CanDownloadJSON() bool {
	return page.XML.check(true) == nil
}

func (page evidencePage) CanOpenHTML() bool {
	return page.HTML.check(false) == nil
}

func (page evidencePage) problem() error {
	if err := page.XML.check(true); err != nil {
		return err
	}
	return page.HTML.check(false)
}

func (evidence storedEvidence) verification() evidencePage {
	return evidencePage{
		Entry:         evidence.Entry,
		XML:           artifactFingerprint(evidence.Original, evidence.XMLSHA256),
		HTML:          artifactFingerprint(evidence.Report, evidence.HTMLSHA256),
		HasDiagnostic: evidence.Diagnostic.Available(),
	}
}

func (a *app) viewEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, err := a.history.evidence(r.Context(), r.PathValue("id"), true)
	if respondLookupError(w, r, err) {
		return
	}
	page := evidence.verification()
	page.Hold, err = a.retentionHoldControl(r.Context(), page.Entry.ID, "informe")
	if err != nil {
		serverError(w, err)
		return
	}
	renderPage(w, http.StatusOK, "evidence.html", page)
}

func (a *app) downloadEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, err := a.history.evidence(r.Context(), r.PathValue("id"), true)
	if respondLookupError(w, r, err) {
		return
	}
	if respondArtifactError(w, r, evidence.verification().problem()) {
		return
	}
	archive, err := createEvidenceZip(evidence, r.URL.Query().Get("diagnostico") == "1")
	if errors.Is(err, errInvalidInventory) {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	downloadZip(w, "evidencias-"+evidence.Entry.ID+".zip", archive)
}

func (a *app) downloadReportJSON(w http.ResponseWriter, r *http.Request) {
	a.downloadReportData(w, r, "json", "application/json", storedEvidence.reportJSON)
}

func (a *app) downloadReportData(w http.ResponseWriter, r *http.Request, extension, contentType string, encode func(storedEvidence) ([]byte, error)) {
	evidence, err := a.history.evidence(r.Context(), r.PathValue("id"), false)
	if respondLookupError(w, r, err) {
		return
	}
	data, err := encode(evidence)
	switch {
	case isArtifactError(err):
		respondArtifactError(w, r, err)
	case errors.Is(err, errInvalidInventory):
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
	case err != nil:
		serverError(w, err)
	default:
		downloadAttachment(w, "inventario-"+evidence.Entry.ID+"."+extension, contentType, data)
	}
}

func downloadJSON(w http.ResponseWriter, filename string, data []byte) {
	downloadAttachment(w, filename, "application/json", data)
}

func downloadAttachment(w http.ResponseWriter, filename, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Write(data)
}

func downloadZip(w http.ResponseWriter, filename string, archive []byte) {
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
		"filename": filename,
	}))
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	w.Write(archive)
}
