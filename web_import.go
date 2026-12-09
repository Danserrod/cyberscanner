package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"strconv"
)

const (
	maxImportBatch = 8
	maxImportBody  = maxImportBatch*maxXMLSize + (64 << 10)
)

var (
	errImportUnreadable = errors.New("No se pudo leer el archivo seleccionado.")
	errImportTooLarge   = errors.New("El archivo supera el límite de 4 MiB.")
)

type xmlImport struct {
	name string
	read func() ([]byte, error)
}

func (a *app) importXML(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxImportBody)
	// El cuerpo ya está acotado. Mantener el lote en memoria evita usar el
	// volumen temporal cuando varios XML válidos suman más de 4 MiB.
	if err := r.ParseMultipartForm(maxImportBody); err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			a.renderHome(w, r, http.StatusRequestEntityTooLarge, "La carga supera el límite total de 32 MiB de XML.")
			return
		}
		a.renderHome(w, r, http.StatusBadRequest, "Selecciona un archivo XML de Nmap.")
		return
	}
	defer r.MultipartForm.RemoveAll()
	if !sameToken(r.PostForm.Get("csrf"), a.csrfKey) {
		http.Error(w, "La solicitud de importación no es válida. Recarga la página.", http.StatusForbidden)
		return
	}

	files := r.MultipartForm.File["xml"]
	switch {
	case len(files) == 0:
		a.renderHome(w, r, http.StatusBadRequest, "Selecciona un archivo XML de Nmap.")
	case len(files) > maxImportBatch:
		a.renderHome(w, r, http.StatusRequestEntityTooLarge, "Selecciona hasta "+strconv.Itoa(maxImportBatch)+" archivos XML.")
	case len(files) == 1:
		data, err := readImportFile(files[0])
		if err != nil {
			a.renderImportError(w, r, err)
			return
		}
		a.saveImport(w, r, sourceName(files[0].Filename), data)
	default:
		inputs := make([]xmlImport, 0, len(files))
		for _, file := range files {
			inputs = append(inputs, xmlImport{
				name: sourceName(file.Filename),
				read: func() ([]byte, error) { return readImportFile(file) },
			})
		}
		if _, err := a.history.saveImportBatch(r.Context(), inputs); err != nil {
			a.renderImportError(w, r, err)
			return
		}
		http.Redirect(w, r, "/?importados="+strconv.Itoa(len(files))+"#historial", http.StatusSeeOther)
	}
}

func readImportFile(header *multipart.FileHeader) ([]byte, error) {
	if header.Size > maxXMLSize {
		return nil, errImportTooLarge
	}
	file, err := header.Open()
	if err != nil {
		return nil, errImportUnreadable
	}
	defer file.Close()
	return readImportXML(file)
}

func readImportXML(file io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(file, maxXMLSize+1))
	if err != nil {
		return nil, errImportUnreadable
	}
	if len(data) > maxXMLSize {
		return nil, errImportTooLarge
	}
	return data, nil
}

func (store *historyStore) saveImportBatch(ctx context.Context, files []xmlImport) ([]historyEntry, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	entries := make([]historyEntry, 0, len(files))
	for _, file := range files {
		data, err := file.read()
		if err != nil {
			return nil, fmt.Errorf("%s · %w", file.name, err)
		}
		report, err := compileReport(file.name, data, nil)
		if err != nil {
			return nil, fmt.Errorf("%s · %w", file.name, err)
		}
		if err := saveHistoryEntry(ctx, tx, report.entry, report.xmlHash, data, report.html); err != nil {
			return nil, err
		}
		entries = append(entries, report.entry)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (a *app) renderImportError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errInvalidInventory):
		a.renderHome(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, errImportUnreadable):
		a.renderHome(w, r, http.StatusBadRequest, err.Error())
	case errors.Is(err, errImportTooLarge):
		a.renderHome(w, r, http.StatusRequestEntityTooLarge, err.Error())
	case historyStorageFull(err):
		log.Printf("CyberScanner: registrar la importación: %v", err)
		a.renderHome(w, r, http.StatusInsufficientStorage, historyWriteSpaceMessage)
	default:
		serverError(w, err)
	}
}
