package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"unicode/utf8"
)

const (
	profileDocumentFormat  = "cyberscanner-profile"
	profileDocumentVersion = 1
	maxProfileDocument     = 8 << 10
)

type profileDocument struct {
	Format          string `json:"format"`
	Version         int    `json:"version"`
	Name            string `json:"name"`
	Ports           string `json:"ports"`
	TimeoutSeconds  int    `json:"timeout_seconds"`
	ReadGreeting    bool   `json:"read_greeting"`
	ReadCertificate bool   `json:"read_certificate"`
}

func encodeProfileDocument(profile scanProfile) ([]byte, error) {
	doc := profileDocument{
		Format: profileDocumentFormat, Version: profileDocumentVersion,
		Name: profile.Name, Ports: profile.Ports, TimeoutSeconds: profile.EffectiveTimeout(),
		ReadGreeting: profile.ReadGreeting, ReadCertificate: profile.ReadCertificate,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func downloadProfile(w http.ResponseWriter, profile scanProfile) {
	data, err := encodeProfileDocument(profile)
	if err != nil {
		serverError(w, err)
		return
	}
	download(w, "CyberScanner-perfil.json", data)
}

func readProfileDocument(data []byte) (scanProfile, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var doc profileDocument
	if !utf8.Valid(data) || decoder.Decode(&doc) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return scanProfile{}, errors.New("El archivo debe contener un solo perfil de CyberScanner en JSON con campos conocidos.")
	}
	if doc.Format != profileDocumentFormat || doc.Version != profileDocumentVersion {
		return scanProfile{}, errors.New("El formato o la versión del perfil no son compatibles.")
	}
	timeout, err := parseScanTimeout(strconv.Itoa(doc.TimeoutSeconds))
	if err != nil {
		return scanProfile{}, err
	}
	profile := scanProfile{Name: doc.Name, Ports: doc.Ports, TimeoutSeconds: timeout,
		ReadGreeting: doc.ReadGreeting, ReadCertificate: doc.ReadCertificate}
	if err := profile.validate(); err != nil {
		return scanProfile{}, err
	}
	return profile, nil
}

func (a *app) importProfile(w http.ResponseWriter, r *http.Request) {
	const tooLarge = "El perfil supera el límite de 8 KiB."
	const missing = "Selecciona un archivo JSON de perfil."
	r.Body = http.MaxBytesReader(w, r.Body, maxProfileDocument+(8<<10))
	if err := r.ParseMultipartForm(maxProfileDocument + (8 << 10)); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			a.renderProfiles(w, r, http.StatusRequestEntityTooLarge, profilesPage{Error: tooLarge})
		} else {
			a.renderProfiles(w, r, http.StatusBadRequest, profilesPage{Error: missing})
		}
		return
	}
	defer r.MultipartForm.RemoveAll()
	if !sameToken(r.PostForm.Get("csrf"), a.csrfKey) {
		http.Error(w, "La solicitud no es válida. Recarga la página.", http.StatusForbidden)
		return
	}
	file, header, err := r.FormFile("archivo")
	if err != nil {
		a.renderProfiles(w, r, http.StatusBadRequest, profilesPage{Error: missing})
		return
	}
	defer file.Close()
	if header.Size > maxProfileDocument {
		a.renderProfiles(w, r, http.StatusRequestEntityTooLarge, profilesPage{Error: tooLarge})
		return
	}
	data, err := io.ReadAll(file)
	if err != nil {
		serverError(w, err)
		return
	}
	profile, err := readProfileDocument(data)
	if err != nil {
		a.renderProfiles(w, r, http.StatusUnprocessableEntity, profilesPage{Error: err.Error()})
		return
	}
	a.renderProfiles(w, r, http.StatusOK, profilesPage{Form: profile, Imported: true})
}
