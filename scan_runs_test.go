package main

import (
	"bytes"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestScanRunJSONMatchesWebAndOmitsUnknownEndTime(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	directory := t.TempDir()
	store, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	const recent = "2026-11-14"
	start := time.Date(2026, time.November, 14, 10, 0, 0, 0, time.UTC)
	active := scanJob{ID: "activa", Spec: spec, State: "en curso", StartedAt: start}
	done := scanJob{ID: "finalizada", Spec: spec, State: "en curso", StartedAt: start.Add(-time.Minute)}
	for _, job := range []scanJob{active, done} {
		if err := store.beginScan(ctx, job, ""); err != nil {
			t.Fatal(err)
		}
	}
	done.State, done.FinishedAt = "cancelado", done.StartedAt.Add(time.Second)
	if err := store.finishScan(ctx, done, []byte("<nmaprun>")); err != nil {
		t.Fatal(err)
	}

	options := scanRunCLIOptions{List: true, Target: "127.0.0.1", From: recent, To: recent}
	var output bytes.Buffer
	if err := options.write(ctx, &output, directory); err != nil {
		t.Fatal(err)
	}
	query := url.Values{"objetivo": {"127.0.0.1"}, "desde": {recent}, "hasta": {recent}, "formato": {"json"}}
	call := localTestHandler(newApp(store, "127.0.0.1:8080"))
	response := call(http.MethodGet, "/escaneos?"+query.Encode(), nil).Result()
	if body := assertResponse(t, response, http.StatusOK); body != output.String() {
		t.Fatal("la descarga web y la consulta JSON difieren")
	}
	var document scanRunListDocument
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if document.SchemaVersion != 1 || document.Total != 2 || document.Matched != 2 ||
		document.Page != 1 || document.Pages != 1 || len(document.Runs) != 2 {
		t.Fatalf("listado inesperado: %s", output.String())
	}
	current, finished := document.Runs[0], document.Runs[1]
	if current.ID != active.ID || current.DurationMillis != nil || !current.FinishedAt.IsZero() ||
		finished.ID != done.ID || finished.DurationMillis == nil || *finished.DurationMillis != 1000 ||
		finished.EvidenceBytes != int64(len("<nmaprun>")) || !finished.HasPartialXML {
		t.Fatalf("información de ejecución incorrecta: %s", output.String())
	}
	output.Reset()
	options.CSV = true
	if err := options.write(ctx, &output, directory); err != nil {
		t.Fatal(err)
	}
	query.Set("formato", "csv")
	csvResponse := call(http.MethodGet, "/escaneos?"+query.Encode(), nil)
	if csvResponse.Code != http.StatusOK || csvResponse.Header().Get("Content-Type") != "text/csv; charset=utf-8" ||
		csvResponse.Body.String() != output.String() {
		t.Fatalf("la descarga web y la terminal difieren: %d", csvResponse.Code)
	}
	records, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(output.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 3 || records[1][0] != active.ID || records[1][6] != "" || records[1][7] != "" ||
		records[2][0] != done.ID || records[2][7] != "1000" || records[2][9] != "true" {
		t.Fatalf("el CSV perdió tiempos o evidencias: %v (%v)", records, err)
	}
}

func TestScanHistoryFiltersAndEvidence(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	start := time.Date(2026, time.November, 14, 10, 0, 0, 0, time.UTC)
	for _, sample := range []struct {
		id, target, state string
	}{
		{"con-informe", "::1", "completado"},
		{"con-xml", "::1", "cancelado"},
		{"activo", "127.0.0.1", "en curso"},
	} {
		spec, err := parseScan(sample.target, "443")
		if err != nil {
			t.Fatal(err)
		}
		job := scanJob{ID: sample.id, Spec: spec, State: "en curso", StartedAt: start}
		if err := store.beginScan(ctx, job, ""); err != nil {
			t.Fatal(err)
		}
		job.State, job.FinishedAt = sample.state, start.Add(2*time.Second+250*time.Millisecond)
		switch sample.state {
		case "completado":
			if _, err := a.persistReport(ctx, "Escaneo de prueba", exampleXML, &job); err != nil {
				t.Fatal(err)
			}
		case "cancelado":
			if err := store.finishScan(ctx, job, []byte("<nmaprun>")); err != nil {
				t.Fatal(err)
			}
		}
	}
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/escaneos", nil).Result(), http.StatusOK,
		"2.25s", "/escaneos/con-xml/xml-parcial", "/escaneos/con-xml/evidencias.zip", "Ver evidencias", "/escaneos/activo")
	assertResponse(t, call(http.MethodGet, "/escaneos/con-xml", nil).Result(), http.StatusOK, "<dt>Duración</dt><dd>2.25s</dd>")
	assertResponse(t, call(http.MethodGet, "/escaneos/activo", nil).Result(), http.StatusOK,
		`id="scan-elapsed" data-elapsed-ms="`, "Tiempo transcurrido (estimado)")
	for _, id := range []string{"activo", "con-informe"} {
		assertResponse(t, call(http.MethodGet, "/escaneos/"+id+"/evidencias.zip", nil).Result(), http.StatusConflict)
	}
	query := url.Values{"objetivo": {"0:0:0:0:0:0:0:1"}, "estado": {"cancelado"}}
	body := assertResponse(t, call(http.MethodGet, "/escaneos?"+query.Encode(), nil).Result(), http.StatusOK,
		"1 de 3 ejecuciones", "/escaneos/con-xml/xml-parcial", "2.25s")
	if strings.Contains(body, "/escaneos/con-informe") || strings.Contains(body, "/escaneos/activo") {
		t.Fatal("se mostraron ejecuciones que no coincidían con los filtros")
	}
	assertResponse(t, call(http.MethodGet, "/escaneos?objetivo=127.0.0.1&estado=fallido", nil).Result(),
		http.StatusOK, "No hay ejecuciones que coincidan")
	assertResponse(t, call(http.MethodGet, "/escaneos?objetivo=no-es-una-ip", nil).Result(),
		http.StatusUnprocessableEntity, "Introduce una dirección IPv4 o IPv6 válida")
	assertResponse(t, call(http.MethodGet, "/escaneos?estado=desconocido", nil).Result(),
		http.StatusUnprocessableEntity, "Elige un estado de la lista")
}

func TestDeleteFinishedScanAndItsEvidence(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	store, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	call := localTestHandler(a)
	csrf := url.Values{"csrf": {a.csrfKey}}
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now().UTC()
	complete := scanJob{ID: "completo", Spec: spec, State: "en curso", StartedAt: started}
	partial := scanJob{ID: "parcial", Spec: spec, State: "en curso", StartedAt: started}
	for _, job := range []scanJob{complete, partial} {
		if err := store.beginScan(ctx, job, ""); err != nil {
			t.Fatal(err)
		}
	}
	partialRoute := "/escaneos/" + partial.ID
	completeRoute := "/escaneos/" + complete.ID
	assertResponse(t, call(http.MethodGet, partialRoute+"/eliminar", nil).Result(), http.StatusConflict, "debe terminar")
	assertResponse(t, call(http.MethodPost, partialRoute+"/eliminar", csrf).Result(), http.StatusConflict, "debe terminar")
	complete.State, complete.FinishedAt = "completado", started
	complete.Diagnostic.Output = "Diagnóstico completo"
	reportID, err := a.persistReport(ctx, "Nmap de ejemplo", exampleXML, &complete)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedID, err := a.persistReport(ctx, "importado.xml", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	partial.State, partial.FinishedAt = "cancelado", started
	partial.Diagnostic.Output = "Diagnóstico parcial"
	const partialXML = "<nmaprun>"
	if err := store.finishScan(ctx, partial, []byte(partialXML)); err != nil {
		t.Fatal(err)
	}
	report, err := store.entry(ctx, reportID)
	if err != nil {
		t.Fatal(err)
	}
	completeSize := formatByteSize(report.EvidenceBytes + int64(len(complete.Diagnostic.Output)))
	partialSize := formatByteSize(int64(len(partialXML) + len(partial.Diagnostic.Output)))
	assertResponse(t, call(http.MethodGet, "/escaneos", nil).Result(), http.StatusOK,
		completeRoute+"/eliminar", partialRoute+"/eliminar", "<span>"+completeSize+"</span>", "<span>"+partialSize+"</span>")
	assertResponse(t, call(http.MethodGet, completeRoute+"/eliminar", nil).Result(), http.StatusOK,
		"Eliminar ejecución", "127.0.0.1", "completado", "/informes/"+reportID+"/evidencias",
		"<dt>Tamaño de evidencias guardadas</dt><dd>"+completeSize+"</dd>")
	assertResponse(t, call(http.MethodGet, partialRoute+"/eliminar", nil).Result(), http.StatusOK,
		"cancelado", partialRoute+"/xml-parcial", "<dt>Tamaño de evidencias guardadas</dt><dd>"+partialSize+"</dd>")
	assertResponse(t, call(http.MethodGet, partialRoute, nil).Result(), http.StatusOK,
		"<dt>Tamaño de evidencias guardadas</dt><dd>"+partialSize+"</dd>")
	assertResponse(t, call(http.MethodPost, completeRoute+"/eliminar", nil).Result(), http.StatusForbidden)

	// Simula un fallo al borrar el informe después de iniciar la eliminación de la ejecución.
	if _, err := store.db.ExecContext(ctx, `CREATE TRIGGER report_delete_failure BEFORE DELETE ON imports
		BEGIN SELECT RAISE(ABORT, 'fallo de prueba'); END`); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodPost, completeRoute+"/eliminar", csrf).Result(), http.StatusInternalServerError)
	assertResponse(t, call(http.MethodGet, completeRoute, nil).Result(), http.StatusOK, "/informes/"+reportID)
	assertResponse(t, call(http.MethodGet, "/informes/"+reportID+"/evidencias.zip", nil).Result(), http.StatusOK)
	if _, err := store.db.ExecContext(ctx, `DROP TRIGGER report_delete_failure`); err != nil {
		t.Fatal(err)
	}

	for _, route := range []string{completeRoute, partialRoute} {
		response := call(http.MethodPost, route+"/eliminar", csrf)
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/escaneos?eliminada=1" {
			t.Fatalf("respuesta de eliminación inesperada para %s: %d %s", route, response.Code, response.Body)
		}
	}
	assertResponse(t, call(http.MethodPost, completeRoute+"/eliminar", csrf).Result(), http.StatusNotFound)
	assertResponse(t, call(http.MethodGet, "/escaneos?eliminada=1", nil).Result(), http.StatusOK, "Ejecución eliminada")

	reopened, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	call = localTestHandler(newApp(reopened, "127.0.0.1:8080"))
	for _, route := range []string{completeRoute, partialRoute, partialRoute + "/xml-parcial", "/informes/" + reportID + "/evidencias.zip"} {
		assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusNotFound)
	}
	home := assertResponse(t, call(http.MethodGet, "/", nil).Result(), http.StatusOK, "/informes/"+unrelatedID)
	if strings.Contains(home, "/informes/"+reportID) {
		t.Fatal("el historial todavía muestra el informe de la ejecución eliminada")
	}
}

func TestCompletedScanKeepsEvidenceAfterItsReportIsDeleted(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	call := localTestHandler(a)
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	job := scanJob{ID: "informe-eliminado", Spec: spec, State: "en curso", StartedAt: time.Now().UTC()}
	if err := store.beginScan(ctx, job, ""); err != nil {
		t.Fatal(err)
	}
	job.State, job.FinishedAt = "completado", job.StartedAt.Add(time.Second)
	job.Diagnostic.Output = "Diagnóstico que conserva la ejecución"
	id, err := a.persistReport(ctx, "Informe independiente", exampleXML, &job)
	if err != nil {
		t.Fatal(err)
	}
	reportRoute := "/informes/" + id
	jobRoute := "/escaneos/" + job.ID
	assertResponse(t, call(http.MethodGet, jobRoute+"/evidencias.zip", nil).Result(), http.StatusConflict)
	assertResponse(t, call(http.MethodGet, reportRoute+"/eliminar", nil).Result(), http.StatusOK,
		"Los datos de la ejecución seguirán disponibles")
	form := url.Values{"csrf": {a.csrfKey}}
	assertResponse(t, call(http.MethodPost, reportRoute+"/eliminar", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, reportRoute, nil).Result(), http.StatusNotFound)
	assertResponse(t, call(http.MethodGet, jobRoute, nil).Result(), http.StatusOK,
		"Escaneo completado", "El informe asociado ya no está en el historial", job.Diagnostic.Output, "Descargar evidencias ZIP")
	assertResponse(t, call(http.MethodGet, "/escaneos", nil).Result(), http.StatusOK,
		"Informe no disponible", jobRoute+"/evidencias.zip")

	response := call(http.MethodGet, jobRoute+"/evidencias.zip", nil)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("ZIP de ejecución sin informe: %d", response.Code)
	}
	files := readTestZip(t, response.Body.Bytes())
	var summary scanRunSummary
	if err := json.Unmarshal(files[runSummaryName], &summary); err != nil {
		t.Fatal(err)
	}
	if summary.State != "completado" || !summary.ReportUnavailable || summary.PartialXMLFile != "" ||
		summary.DiagnosticFile != diagnosticName || string(files[diagnosticName]) != job.Diagnostic.Output+"\n" {
		t.Fatalf("datos de ejecución sin informe inesperados: %+v", summary)
	}
	check, err := checkEvidenceZip(t.Context(), bytes.NewReader(response.Body.Bytes()), int64(response.Body.Len()))
	if err != nil || !check.Valid {
		t.Fatalf("la verificación del ZIP falló: %+v (%v)", check, err)
	}
}

func TestRecoverScansAfterPreviousInstanceStops(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	first, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.db.Close()
	lock, err := first.lockScan()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	job := scanJob{ID: "scan-pendiente", Spec: spec, State: "en curso", StartedAt: time.Now().UTC()}
	if err := first.beginScan(ctx, job, ""); err != nil {
		t.Fatal(err)
	}
	second, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.db.Close()
	if competing, err := second.lockScan(); err != errScanBusy {
		if competing != nil {
			competing.Close()
		}
		t.Fatalf("otro proceso podría recuperar un escaneo activo: %v", err)
	}
	if err := second.recoverScansOnStartup(ctx); err != nil {
		t.Fatal(err)
	}
	if stored, err := second.scanRun(ctx, job.ID); err != nil || stored.State != "en curso" {
		t.Fatalf("la recuperación alteró una ejecución activa: %+v (%v)", stored, err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.recoverScansOnStartup(ctx); err != nil {
		t.Fatal(err)
	}
	stored, err := second.scanRun(ctx, job.ID)
	if err != nil || stored.State != "interrumpido" || stored.FinishedAt.IsZero() || stored.ReportID != "" {
		t.Fatalf("recuperación inesperada: %+v (%v)", stored, err)
	}
	a := newApp(second, "127.0.0.1:8080")
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/escaneos", nil).Result(), http.StatusOK, "interrumpido", "127.0.0.1", job.ID)
	assertResponse(t, call(http.MethodGet, "/escaneos/"+job.ID, nil).Result(), http.StatusOK,
		"Escaneo interrumpido", "La aplicación se cerró antes de registrar el resultado", "Descargar evidencias ZIP")
	response := call(http.MethodGet, "/escaneos/"+job.ID+"/evidencias.zip", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("no se pudo exportar la ejecución interrumpida: %d %s", response.Code, response.Body)
	}
	files := readTestZip(t, response.Body.Bytes())
	var summary scanRunSummary
	if err := json.Unmarshal(files["ejecucion.json"], &summary); err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || summary.State != "interrumpido" || summary.ExitCode != nil ||
		summary.PartialXMLFile != "" || summary.DiagnosticFile != "" {
		t.Fatalf("el ZIP sin salida solo debe contener el estado y su huella: %+v", summary)
	}
}

func TestReportSaveRollsBackWithoutMatchingScan(t *testing.T) {
	t.Parallel()
	store, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	job := scanJob{ID: "sin-registro", Spec: spec, State: "completado", FinishedAt: time.Now().UTC()}
	if _, err := a.persistReport(t.Context(), "Nmap · 127.0.0.1", exampleXML, &job); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("se esperaba que fallara la actualización de la ejecución: %v", err)
	}
	if entries, err := store.reportPage(t.Context(), historyFilter{}, 1); err != nil || entries.Total != 0 {
		t.Fatalf("quedó un informe sin ejecución: %+v (%v)", entries, err)
	}
}

func TestScanHistoryPaginatesExactDNSAndUTCDates(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	const hostname = "equipo.example"
	spec.ProfileName = "Red Ámbar"
	for index := -1; index < scanRunsPerPage+2; index++ {
		job := scanJob{
			ID: fmt.Sprintf("prueba-%02d", index), Spec: spec, State: "en curso",
			StartedAt:  day.Add(time.Duration(index) * time.Minute),
			Invocation: &scanInvocation{TargetName: hostname},
		}
		if err := store.beginScan(ctx, job, ""); err != nil {
			t.Fatal(err)
		}
	}
	call := localTestHandler(newApp(store, "127.0.0.1:8080"))
	query := url.Values{"objetivo": {"Equipo.Example."}, "desde": {"2026-11-23"}, "hasta": {"2026-11-23"}, "perfil": {"red ámbar"}}
	page := assertResponse(t, call(http.MethodGet, "/escaneos?"+query.Encode(), nil).Result(), http.StatusOK,
		"27 de 28 ejecuciones", "Página 1 de 2", "prueba-26", "Ejecuciones anteriores", "equipo.example")
	if !strings.Contains(html.UnescapeString(page), "perfil=red+%C3%A1mbar") {
		t.Fatal("el enlace de página omitió el perfil")
	}
	if strings.Contains(page, "/escaneos/prueba-00") || strings.Contains(page, "/escaneos/prueba--1") {
		t.Fatal("la primera página incluyó ejecuciones antiguas o fuera de la fecha")
	}
	query.Set("pagina", "2")
	second := assertResponse(t, call(http.MethodGet, "/escaneos?"+query.Encode(), nil).Result(), http.StatusOK,
		"27 de 28 ejecuciones", "Página 2 de 2", "prueba-00", "prueba-01", "Ejecuciones más recientes")
	if strings.Contains(second, "/escaneos/prueba-26") || strings.Contains(second, "/escaneos/prueba--1") {
		t.Fatal("la segunda página incluyó ejecuciones ajenas a la consulta")
	}
	query.Set("formato", "csv")
	csvPage := call(http.MethodGet, "/escaneos?"+query.Encode(), nil)
	records, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(csvPage.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 3 || records[1][0] != "prueba-01" || records[2][0] != "prueba-00" {
		t.Fatalf("el CSV no conserva la segunda página: %v (%v)", records, err)
	}
	query.Del("pagina")
	full := call(http.MethodGet, "/escaneos?"+query.Encode(), nil)
	records, err = csv.NewReader(strings.NewReader(strings.TrimPrefix(full.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 28 || records[1][0] != "prueba-26" || records[27][0] != "prueba-00" {
		t.Fatalf("el CSV no conserva las coincidencias de todas las páginas: %v (%v)", records, err)
	}
	query.Del("formato")
	query.Set("hasta", "2026-11-22")
	assertResponse(t, call(http.MethodGet, "/escaneos?"+query.Encode(), nil).Result(), http.StatusUnprocessableEntity,
		"La fecha final debe ser igual o posterior")
}
