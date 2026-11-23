package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEvidenceZipVerification(t *testing.T) {
	t.Parallel()
	sample := []evidenceFile{{evidenceReportName, []byte("Informe de prueba")}, {evidenceXMLName, exampleXML}}
	verified, err := zipEvidence(sample)
	if err != nil {
		t.Fatal(err)
	}
	result, err := checkEvidenceZip(bytes.NewReader(verified), int64(len(verified)))
	if err != nil || !result.Valid || len(result.Files) != 2 {
		t.Fatalf("verificación de un ZIP válido: %+v (%v)", result, err)
	}

	makeArchive := func(files []evidenceFile) []byte {
		t.Helper()
		var archive bytes.Buffer
		writer := zip.NewWriter(&archive)
		for _, file := range files {
			if err := writeZipFile(writer, file.name, file.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return archive.Bytes()
	}
	entries := []evidenceFile{
		{evidenceManifestName, []byte(strings.ToUpper(sha256Hex(sample[0].data)) + "  " + sample[0].name + "\r\n" +
			sha256Hex(sample[1].data) + "  " + sample[1].name + "\r\n")},
		{sample[0].name, []byte("Informe actualizado")},
		{"otro.txt", []byte("fichero añadido")},
	}
	changed := makeArchive(entries)
	result, err = checkEvidenceZip(bytes.NewReader(changed), int64(len(changed)))
	if err != nil || result.Valid || len(result.Files) != 3 {
		t.Fatalf("verificación de diferencias: %+v (%v)", result, err)
	}
	if result.Files[0].Status != "Huella distinta" || result.Files[0].Actual != sha256Hex(entries[1].data) ||
		result.Files[1].Status != "Falta en el ZIP" || result.Files[2].Status != "Sin huella en el manifiesto" {
		t.Fatalf("estados inesperados: %+v", result.Files)
	}
	for _, test := range []struct {
		name  string
		files []evidenceFile
		want  error
	}{
		{"sin manifiesto", entries[1:], errEvidenceManifestMissing},
		{"contenido repetido", append(append([]evidenceFile{}, entries...), entries[1]), errEvidenceZipEntry},
		{"manifiesto vacío", []evidenceFile{{evidenceManifestName, []byte("\n")}}, errEvidenceManifestInvalid},
		{"manifiesto con entradas repetidas", []evidenceFile{{evidenceManifestName, bytes.Repeat(entries[0].data, 2)}}, errEvidenceManifestInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			archive := makeArchive(test.files)
			if _, err := checkEvidenceZip(bytes.NewReader(archive), int64(len(archive))); !errors.Is(err, test.want) {
				t.Fatalf("error inesperado: %v", err)
			}
		})
	}
}

func TestEvidenceZipVerificationInBrowser(t *testing.T) {
	t.Parallel()
	history, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	call := localTestHandler(a)
	const path = "/evidencias/verificar"
	assertResponse(t, call(http.MethodGet, path, nil).Result(), http.StatusOK, "Verificar ZIP de evidencias")

	archive, err := zipEvidence([]evidenceFile{{incompleteSummaryName, []byte("{}\n")}})
	if err != nil {
		t.Fatal(err)
	}
	send := func(cookie bool, csrf string, content []byte) *http.Response {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("csrf", csrf); err != nil {
			t.Fatal(err)
		}
		file, err := writer.CreateFormFile("archivo", "mis-evidencias.zip")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "http://"+a.host+path, &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		if cookie {
			request.AddCookie(&http.Cookie{Name: a.cookieName, Value: a.sessionKey})
		}
		response := httptest.NewRecorder()
		a.handler().ServeHTTP(response, request)
		return response.Result()
	}
	assertResponse(t, send(false, a.csrfKey, archive), http.StatusUnauthorized)
	assertResponse(t, send(true, "distinto", archive), http.StatusForbidden)
	assertResponse(t, send(true, a.csrfKey, []byte("archivo dañado")), http.StatusUnprocessableEntity, errEvidenceNotZip.Error())
	assertResponse(t, send(true, a.csrfKey, archive), http.StatusOK,
		"Todos los archivos coinciden", "mis-evidencias.zip", "ejecucion.json")
	if entries, err := history.reportPage(t.Context(), historyFilter{}, 1); err != nil || entries.Total != 0 {
		t.Fatalf("la comprobación cambió el historial: %v (%v)", entries, err)
	}
}
