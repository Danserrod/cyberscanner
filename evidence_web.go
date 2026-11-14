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
}

type evidenceFingerprint struct {
	Saved, Actual string
}

func (fingerprint evidenceFingerprint) Changed() bool {
	return fingerprint.Saved != "" && fingerprint.Saved != fingerprint.Actual
}

func (page evidencePage) CanDownload() bool {
	return page.XML.Saved == page.XML.Actual && !page.HTML.Changed()
}

func (evidence storedEvidence) verification() evidencePage {
	return evidencePage{
		Entry:         evidence.Entry,
		XML:           evidenceFingerprint{Saved: evidence.XMLSHA256, Actual: sha256Hex(evidence.Original)},
		HTML:          evidenceFingerprint{Saved: evidence.HTMLSHA256, Actual: sha256Hex(evidence.Report)},
		HasDiagnostic: evidence.Diagnostic.Available(),
	}
}

func (a *app) viewEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, err := a.history.evidence(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	renderPage(w, http.StatusOK, "evidence.html", evidence.verification())
}

func (a *app) downloadEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, err := a.history.evidence(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	if !evidence.verification().CanDownload() {
		http.Error(w, "Algún archivo guardado no coincide con su huella original.", http.StatusConflict)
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

func downloadZip(w http.ResponseWriter, filename string, archive []byte) {
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
		"filename": filename,
	}))
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	w.Write(archive)
}
