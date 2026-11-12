package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEvidenceDownloadFromHistory(t *testing.T) {
	t.Parallel()
	history, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	call := localTestHandler(a)
	id, err := a.persistReport(t.Context(), "ejemplo.xml", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := "/informes/" + id
	guest := httptest.NewRecorder()
	a.handler().ServeHTTP(guest, httptest.NewRequest(http.MethodGet, "http://"+a.host+base+"/evidencias.zip", nil))
	assertResponse(t, guest.Result(), http.StatusUnauthorized)
	assertResponse(t, call(http.MethodGet, "/informes/desconocido/evidencias", nil).Result(), http.StatusNotFound)
	assertResponse(t, call(http.MethodGet, "/", nil).Result(), http.StatusOK, base+"/evidencias")
	assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK,
		"El XML coincide con la huella guardada", base+"/evidencias.zip", sha256Hex(exampleXML))

	response := call(http.MethodGet, base+"/evidencias.zip", nil)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("respuesta de descarga inesperada: %d %v", response.Code, response.Header())
	}
	media, params, err := mime.ParseMediaType(response.Header().Get("Content-Disposition"))
	if err != nil || media != "attachment" || params["filename"] != "evidencias-"+id+".zip" {
		t.Fatalf("nombre de descarga inesperado: %s, %v (%v)", media, params, err)
	}
	files := readTestZip(t, response.Body.Bytes())
	if len(files) != 4 || !bytes.Equal(files["nmap/resultado.xml"], exampleXML) {
		t.Fatal("el paquete debe incluir los cuatro archivos y conservar el XML byte a byte")
	}
	report, err := history.report(t.Context(), id)
	if err != nil || !bytes.Equal(files["informe.html"], report) {
		t.Fatalf("el informe exportado debe coincidir con el guardado: %v", err)
	}
	var summary evidenceSummary
	if err := json.Unmarshal(files["evidencias.json"], &summary); err != nil {
		t.Fatal(err)
	}
	if summary.SchemaVersion != 1 || summary.ReportID != id || summary.OpenPortCount != 3 || len(summary.Hosts) != 2 ||
		summary.ScanStartedAt.IsZero() || summary.OriginalXMLSHA256 != sha256Hex(exampleXML) ||
		len(summary.Hosts[0].Ports) == 0 || summary.Hosts[0].Ports[0].Service.Name != "ssh" {
		t.Fatalf("inventario JSON inesperado: %+v", summary)
	}
	var expected strings.Builder
	for _, name := range []string{"informe.html", "nmap/resultado.xml", "evidencias.json"} {
		fmt.Fprintf(&expected, "%x  %s\n", sha256.Sum256(files[name]), name)
	}
	if string(files["hashes.sha256"]) != expected.String() {
		t.Errorf("manifiesto inesperado: %s", files["hashes.sha256"])
	}
	modified := append(append([]byte(nil), exampleXML...), []byte("\n<!-- archivo modificado -->\n")...)
	if _, err := history.db.ExecContext(t.Context(), `UPDATE imports SET original_xml = ? WHERE id = ?`, modified, id); err != nil {
		t.Fatal(err)
	}
	page := assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK,
		"El XML ha cambiado", sha256Hex(exampleXML), sha256Hex(modified))
	if strings.Contains(page, "Descargar ZIP") {
		t.Error("se ofreció una descarga cuando el XML ya no coincidía")
	}
	assertResponse(t, call(http.MethodGet, base+"/evidencias.zip", nil).Result(), http.StatusConflict, "no coincide")
}

func readTestZip(t *testing.T, archive []byte) map[string][]byte {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte, len(reader.File))
	for _, file := range reader.File {
		entry, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(entry)
		entry.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[file.Name] = data
	}
	return files
}
