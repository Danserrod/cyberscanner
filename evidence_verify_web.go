package main

import (
	"errors"
	"net/http"
)

type evidenceZipPage struct {
	CSRF, Filename, Error string
	Result                *evidenceZipCheck
}

func (a *app) viewEvidenceZipCheck(w http.ResponseWriter, _ *http.Request) {
	renderPage(w, http.StatusOK, "evidence-verify.html", evidenceZipPage{CSRF: a.csrfKey})
}

func (a *app) verifyEvidenceZip(w http.ResponseWriter, r *http.Request) {
	page := evidenceZipPage{CSRF: a.csrfKey}
	const uploadLimit = maxEvidenceZipUpload + (64 << 10)
	if r.ContentLength > uploadLimit {
		page.Error = "El archivo supera el límite de 20 MiB."
		renderPage(w, http.StatusRequestEntityTooLarge, "evidence-verify.html", page)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, uploadLimit)
	if err := r.ParseMultipartForm(64 << 10); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			page.Error = "El archivo supera el límite de 20 MiB."
			renderPage(w, http.StatusRequestEntityTooLarge, "evidence-verify.html", page)
			return
		}
		page.Error = "Selecciona un ZIP de evidencias."
		renderPage(w, http.StatusBadRequest, "evidence-verify.html", page)
		return
	}
	defer r.MultipartForm.RemoveAll()
	if !sameToken(r.PostForm.Get("csrf"), a.csrfKey) {
		http.Error(w, "La solicitud no es válida. Recarga la página.", http.StatusForbidden)
		return
	}
	file, header, err := r.FormFile("archivo")
	if err != nil {
		page.Error = "Selecciona un ZIP de evidencias."
		renderPage(w, http.StatusBadRequest, "evidence-verify.html", page)
		return
	}
	defer file.Close()
	page.Filename = sourceName(header.Filename)
	if header.Size > maxEvidenceZipUpload {
		page.Error = "El archivo supera el límite de 20 MiB."
		renderPage(w, http.StatusRequestEntityTooLarge, "evidence-verify.html", page)
		return
	}
	result, err := checkEvidenceZip(r.Context(), file, header.Size)
	if r.Context().Err() != nil {
		return
	}
	if err != nil {
		page.Error = err.Error()
		renderPage(w, http.StatusUnprocessableEntity, "evidence-verify.html", page)
		return
	}
	page.Result = &result
	renderPage(w, http.StatusOK, "evidence-verify.html", page)
}
