package main

import (
	"errors"
	"mime"
	"net/http"
	"strconv"
)

type evidencePage struct {
	Entry      historyEntry
	SavedHash  string
	ActualHash string
	Matches    bool
}

func (a *app) viewEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, err := a.history.evidence(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	actual := sha256Hex(evidence.Original)
	renderPage(w, http.StatusOK, "evidence.html", evidencePage{
		Entry: evidence.Entry, SavedHash: evidence.XMLSHA256,
		ActualHash: actual, Matches: actual == evidence.XMLSHA256,
	})
}

func (a *app) downloadEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, err := a.history.evidence(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	if sha256Hex(evidence.Original) != evidence.XMLSHA256 {
		http.Error(w, "El XML guardado no coincide con su huella original.", http.StatusConflict)
		return
	}
	archive, err := createEvidenceZip(evidence)
	if errors.Is(err, errInvalidInventory) {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
		"filename": "evidencias-" + evidence.Entry.ID + ".zip",
	}))
	w.Header().Set("Content-Length", strconv.Itoa(len(archive)))
	w.Write(archive)
}
