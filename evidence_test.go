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
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestEvidenceDiagnosticIsOptIn(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	code := 0
	job := scanJob{ID: "prueba-diagnostico", Spec: spec, State: "en curso", StartedAt: time.Now().UTC()}
	if err := history.beginScan(ctx, job, ""); err != nil {
		t.Fatal(err)
	}
	job.State, job.FinishedAt = "completado", job.StartedAt.Add(time.Second)
	job.Diagnostic = scanDiagnostic{ExitCode: &code, Output: "Aviso ficticio de Nmap", Truncated: true}
	id, err := a.persistReport(ctx, "Escaneo de prueba", exampleXML, &job)
	if err != nil {
		t.Fatal(err)
	}
	route := "/informes/" + id + "/evidencias"
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK,
		`name="diagnostico" value="1"`, "Incluir diagnóstico de Nmap")
	saved, err := history.report(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, optional := range []bool{false, true} {
		path := route + ".zip"
		if optional {
			path += "?diagnostico=1"
		}
		response := call(http.MethodGet, path, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("descarga fallida: %d %s", response.Code, response.Body)
		}
		files := readTestZip(t, response.Body.Bytes())
		assertEvidenceReportLinks(t, files, saved)
		var summary evidenceSummary
		if err := json.Unmarshal(files["evidencias.json"], &summary); err != nil {
			t.Fatal(err)
		}
		diagnostic, hasDiagnostic := files["nmap/diagnostico.txt"]
		hasLink := bytes.Contains(files["informe.html"], []byte(`href="nmap/diagnostico.txt" download`))
		if !optional {
			if hasDiagnostic || hasLink || summary.Diagnostic != nil {
				t.Fatal("el ZIP predeterminado incluye el diagnóstico")
			}
			continue
		}
		if !hasDiagnostic || string(diagnostic) != "Aviso ficticio de Nmap\n" || !hasLink ||
			summary.Diagnostic == nil || summary.Diagnostic.ExitCode == nil || *summary.Diagnostic.ExitCode != 0 ||
			!summary.Diagnostic.Truncated || summary.Diagnostic.File != "nmap/diagnostico.txt" {
			t.Fatalf("diagnóstico exportado: %+v, archivo %q", summary.Diagnostic, diagnostic)
		}
		if !bytes.Contains(files["hashes.sha256"], []byte(sha256Hex(diagnostic)+"  nmap/diagnostico.txt\n")) {
			t.Fatal("faltó la huella SHA-256 del diagnóstico")
		}
	}
	if _, err := history.db.ExecContext(ctx, `UPDATE scan_runs SET diagnostic = '', diagnostic_truncated = 0 WHERE id = ?`, job.ID); err != nil {
		t.Fatal(err)
	}
	response := call(http.MethodGet, route+".zip?diagnostico=1", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("descarga de ejecución sin mensajes: %d %s", response.Code, response.Body)
	}
	files := readTestZip(t, response.Body.Bytes())
	var summary evidenceSummary
	if err := json.Unmarshal(files["evidencias.json"], &summary); err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 || summary.Diagnostic == nil || summary.Diagnostic.ExitCode == nil ||
		*summary.Diagnostic.ExitCode != 0 || summary.Diagnostic.File != "" {
		t.Fatalf("diagnóstico sin mensajes inesperado: %+v", summary.Diagnostic)
	}
}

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
	if page := call(http.MethodGet, base+"/evidencias", nil).Body.String(); strings.Contains(page, `name="diagnostico"`) {
		t.Fatal("se ofreció el diagnóstico para un XML importado")
	}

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
	if err != nil {
		t.Fatal(err)
	}
	assertEvidenceReportLinks(t, files, report)
	assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK,
		"El HTML coincide con la huella guardada", sha256Hex(report))
	var summary evidenceSummary
	if err := json.Unmarshal(files["evidencias.json"], &summary); err != nil {
		t.Fatal(err)
	}
	if summary.SchemaVersion != 1 || summary.ReportID != id || summary.OpenPortCount != 3 || len(summary.Hosts) != 2 ||
		summary.Execution != nil ||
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
	modifiedHTML := []byte("<p>Informe modificado</p>")
	if _, err := history.db.ExecContext(t.Context(), `UPDATE imports SET report_html = ? WHERE id = ?`, modifiedHTML, id); err != nil {
		t.Fatal(err)
	}
	page := assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK,
		"El XML coincide con la huella guardada", "El HTML ha cambiado", sha256Hex(report), sha256Hex(modifiedHTML))
	if strings.Contains(page, "Descargar ZIP") {
		t.Error("se ofreció una descarga cuando el HTML ya no coincidía")
	}
	assertResponse(t, call(http.MethodGet, base+"/evidencias.zip", nil).Result(), http.StatusConflict, "no coincide")
	assertResponse(t, call(http.MethodGet, base, nil).Result(), http.StatusConflict, "no coincide", "Ver evidencias")
	assertResponse(t, call(http.MethodGet, base+"/descargar", nil).Result(), http.StatusConflict, "no coincide")
	if _, err := history.db.ExecContext(t.Context(), `UPDATE imports SET report_html = x'' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK,
		"El informe HTML no está disponible", "El XML coincide con la huella guardada")
	assertResponse(t, call(http.MethodGet, base, nil).Result(), http.StatusConflict, errArtifactMissing.Error())
	assertResponse(t, call(http.MethodGet, base+"/informe.pdf", nil).Result(), http.StatusOK)
	if _, err := history.db.ExecContext(t.Context(), `UPDATE imports SET report_html = ? WHERE id = ?`, report, id); err != nil {
		t.Fatal(err)
	}
	modified := append(append([]byte(nil), exampleXML...), []byte("\n<!-- archivo modificado -->\n")...)
	if _, err := history.db.ExecContext(t.Context(), `UPDATE imports SET original_xml = ? WHERE id = ?`, modified, id); err != nil {
		t.Fatal(err)
	}
	page = assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK,
		"El XML ha cambiado", sha256Hex(exampleXML), sha256Hex(modified))
	if strings.Contains(page, "Descargar ZIP") {
		t.Error("se ofreció una descarga cuando el XML ya no coincidía")
	}
	assertResponse(t, call(http.MethodGet, base+"/evidencias.zip", nil).Result(), http.StatusConflict, "no coincide")
	assertResponse(t, call(http.MethodGet, base+"/xml", nil).Result(), http.StatusConflict, "no coincide")
	assertResponse(t, call(http.MethodGet, base+"/informe.pdf", nil).Result(), http.StatusConflict, "no coincide")
	other, err := a.persistReport(t.Context(), "Para comparar.xml", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{"base": {id}, "comparado": {other}}
	assertResponse(t, call(http.MethodGet, "/comparar?"+query.Encode(), nil).Result(), http.StatusConflict, "no coincide")
	assertResponse(t, call(http.MethodGet, "/historial/equipo?ip=192.0.2.10", nil).Result(), http.StatusOK,
		"Informes que no se pudieron leer o verificar: 1", "Para comparar.xml")
	if _, err := history.db.ExecContext(t.Context(), `UPDATE imports SET original_xml = x'' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK, "El XML original no está disponible")
	assertResponse(t, call(http.MethodGet, base+"/evidencias.zip", nil).Result(), http.StatusConflict, errArtifactMissing.Error())
}

func TestEvidenceMigrationFromVersion3(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	history, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	id, err := a.persistReport(ctx, "anterior.xml", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	report, err := history.report(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// Esquema utilizado por la versión pública v0.1.0-rc.2.
	dropHistoryIndexes(t, history.db)
	if _, err := history.db.ExecContext(ctx, `ALTER TABLE imports DROP COLUMN observed_at; ALTER TABLE imports DROP COLUMN host_search;
		ALTER TABLE imports DROP COLUMN html_sha256; ALTER TABLE scan_runs DROP COLUMN exit_code;
		ALTER TABLE scan_runs DROP COLUMN diagnostic; ALTER TABLE scan_runs DROP COLUMN diagnostic_truncated;
		ALTER TABLE imports DROP COLUMN greeting_services; ALTER TABLE scan_profiles DROP COLUMN read_greeting;
		ALTER TABLE scan_runs DROP COLUMN read_greeting; ALTER TABLE scan_profiles DROP COLUMN read_certificate;
		ALTER TABLE scan_runs DROP COLUMN read_certificate; ALTER TABLE scan_runs DROP COLUMN invocation; ALTER TABLE scan_profiles DROP COLUMN timeout_seconds; ALTER TABLE scan_runs DROP COLUMN partial_xml_sha256; ALTER TABLE scan_profiles DROP COLUMN edit_revision; ALTER TABLE scan_profiles DROP COLUMN modified_at; DROP TABLE scan_settings; DROP TABLE report_host_terms; DROP TABLE retention_holds; PRAGMA user_version = 3`); err != nil {
		t.Fatal(err)
	}
	if err := history.db.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.db.Close()
	call := localTestHandler(newApp(upgraded, "127.0.0.1:8080"))
	base := "/informes/" + id
	assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK,
		"El XML coincide con la huella guardada", "anterior al registro de la huella del HTML", "Descargar ZIP")
	response := call(http.MethodGet, base+"/evidencias.zip", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("descarga del informe anterior: %d %s", response.Code, response.Body)
	}
	files := readTestZip(t, response.Body.Bytes())
	assertEvidenceReportLinks(t, files, report)
	if !bytes.Equal(files["nmap/resultado.xml"], exampleXML) ||
		!strings.Contains(string(files["hashes.sha256"]), sha256Hex(files["informe.html"])+"  informe.html\n") {
		t.Fatal("el ZIP migrado debe conservar el XML y verificar la copia exportada del HTML")
	}
}

func assertEvidenceReportLinks(t *testing.T, files map[string][]byte, saved []byte) {
	t.Helper()
	exported := files["informe.html"]
	before, section, found := bytes.Cut(exported, []byte("    <section class=\"panel\" aria-labelledby=\"evidence-files-title\">"))
	if !found {
		t.Fatal("el informe del ZIP debe contener una sección de evidencias")
	}
	links, after, found := bytes.Cut(section, []byte("    </section>\n"))
	if !found || !bytes.Equal(bytes.Join([][]byte{before, after}, nil), saved) {
		t.Fatal("el informe del ZIP solo debe diferir del guardado en la sección de evidencias")
	}
	for _, name := range []string{"nmap/resultado.xml", "evidencias.json", "hashes.sha256"} {
		if _, exists := files[name]; !exists || !bytes.Contains(links, []byte(`href="`+name+`" download`)) {
			t.Errorf("falta el archivo del ZIP o su enlace relativo: %s", name)
		}
	}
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
