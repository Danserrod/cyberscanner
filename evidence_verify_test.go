package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	result, err := checkEvidenceZip(t.Context(), bytes.NewReader(verified), int64(len(verified)))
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
	result, err = checkEvidenceZip(t.Context(), bytes.NewReader(changed), int64(len(changed)))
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
			if _, err := checkEvidenceZip(t.Context(), bytes.NewReader(archive), int64(len(archive))); !errors.Is(err, test.want) {
				t.Fatalf("error inesperado: %v", err)
			}
		})
	}
}

type interruptedEvidenceZip struct {
	*bytes.Reader
	cancel                 context.CancelFunc
	offset                 int64
	interrupted            bool
	readsAfterCancellation int
}

func (archive *interruptedEvidenceZip) ReadAt(data []byte, offset int64) (int, error) {
	if archive.interrupted {
		archive.readsAfterCancellation++
	}
	n, err := archive.Reader.ReadAt(data, offset)
	if offset == archive.offset {
		archive.interrupted = true
		archive.cancel()
	}
	return n, err
}

func TestEvidenceZipVerificationStopsDuringRead(t *testing.T) {
	t.Parallel()
	dummy := make([]byte, 256<<10)
	rand.New(rand.NewSource(20261126)).Read(dummy)
	data, err := zipEvidence([]evidenceFile{{"datos-ficticios.bin", dummy}})
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(data))
	raw, err := zip.NewReader(bytes.NewReader(data), size)
	if err != nil {
		t.Fatal(err)
	}
	offset, err := raw.File[0].DataOffset()
	if err != nil || raw.File[0].Name != "datos-ficticios.bin" {
		t.Fatalf("ubicar los datos dentro del ZIP: %d (%v)", offset, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader := &interruptedEvidenceZip{Reader: bytes.NewReader(data), cancel: cancel, offset: offset}
	result, err := checkEvidenceZip(ctx, reader, size)
	if !errors.Is(err, context.Canceled) || result.Valid || len(result.Files) != 0 {
		t.Fatalf("la verificación cancelada devolvió %+v (%v)", result, err)
	}
	if !reader.interrupted || reader.readsAfterCancellation != 0 {
		t.Fatalf("la verificación siguió leyendo %d veces", reader.readsAfterCancellation)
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

	archive, err := zipEvidence([]evidenceFile{{runSummaryName, []byte("{}\n")}})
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

func TestEvidenceCLIUsesBrowserArchiveAndManifest(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	directory := t.TempDir()
	history, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	app := newApp(history, "127.0.0.1:8080")
	id, err := app.persistReport(ctx, "Informe de terminal", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "evidencias.zip")
	export := evidenceCLIOptions{ExportID: id, OutputPath: path}
	var output bytes.Buffer
	if valid, err := export.write(ctx, &output, directory); err != nil || !valid {
		t.Fatalf("no se exportaron las evidencias: %v", err)
	}
	created, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	response := localTestHandler(app)(http.MethodGet, "/informes/"+id+"/evidencias.zip", nil)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), created) {
		t.Fatal("el ZIP desde terminal difiere del ZIP del navegador")
	}
	if valid, err := export.write(ctx, &output, directory); valid || !errors.Is(err, os.ErrExist) {
		t.Fatalf("la exportación reutilizó el destino: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(created, after) {
		t.Fatal("la segunda solicitud cambió las evidencias ya exportadas")
	}

	verify := evidenceCLIOptions{VerifyPath: path}
	if valid, err := verify.write(ctx, &output, ""); err != nil || !valid {
		t.Fatalf("no se verificó el ZIP exportado: %v", err)
	}
	var report evidenceZipCheck
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || !report.Valid || len(report.Files) != 3 {
		t.Fatalf("resultado JSON inesperado: %+v (%v)", report, err)
	}

	var modified bytes.Buffer
	writer := zip.NewWriter(&modified)
	if err := writeZipFile(writer, evidenceManifestName, []byte(sha256Hex(exampleXML)+"  "+evidenceXMLName+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := writeZipFile(writer, evidenceXMLName, []byte("XML de prueba modificado")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	changed := filepath.Join(filepath.Dir(path), "modificado.zip")
	if err := os.WriteFile(changed, modified.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	verify.VerifyPath = changed
	if valid, err := verify.write(ctx, &output, ""); err != nil || valid ||
		!strings.Contains(output.String(), "Huella distinta") {
		t.Fatalf("no se informó la huella discordante: %s (%v)", output.String(), err)
	}
}
