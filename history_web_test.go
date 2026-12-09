package main

import (
	"database/sql"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHistoryFiltersUseUTCAndRecordedPorts(t *testing.T) {
	t.Parallel()
	history, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	date := time.Date(2026, time.November, 12, 0, 0, 0, 0, time.UTC)
	for _, entry := range []historyEntry{
		{ID: "red-previa", Source: "Red MÉXICO anterior.xml", ImportedAt: date.Add(-time.Millisecond), OpenPorts: 1},
		{ID: "red-principal", Source: "Red MÉXICO.xml", ImportedAt: date.Add(24*time.Hour - time.Millisecond), OpenPorts: 2},
		{ID: "red-siguiente", Source: "Red MÉXICO siguiente.xml", ImportedAt: date.Add(24 * time.Hour), OpenPorts: 1},
		{ID: "equipo-sin-puertos", Source: "Inventario sin puertos.xml", ImportedAt: date, OpenPorts: 0},
	} {
		if err := history.save(t.Context(), entry, sha256Hex(exampleXML), exampleXML, []byte("informe")); err != nil {
			t.Fatal(err)
		}
	}
	a := newApp(history, "127.0.0.1:8080")
	call := localTestHandler(a)
	query := url.Values{"q": {"méxico"}, "desde": {"2026-11-12"}, "hasta": {"2026-11-12"}, "puertos": {"abiertos"}}
	body := assertResponse(t, call(http.MethodGet, "/?"+query.Encode(), nil).Result(), http.StatusOK,
		"Red MÉXICO.xml", "1 de 4 informes", "HTML y XML guardados", "Archivo SQLite")
	for _, excluded := range []string{"Red MÉXICO anterior.xml", "Red MÉXICO siguiente.xml", "Inventario sin puertos.xml"} {
		if strings.Contains(body, excluded) {
			t.Errorf("el filtro incluyó %s", excluded)
		}
	}
	assertResponse(t, call(http.MethodGet, "/?q=EQUIPO-SIN-PUERTOS&puertos=sin-abiertos", nil).Result(), http.StatusOK,
		"Inventario sin puertos.xml", "1 de 4 informes")
	assertResponse(t, call(http.MethodGet, "/?q=no-existe", nil).Result(), http.StatusOK,
		"No hay informes que coincidan con los filtros")
	assertResponse(t, call(http.MethodGet, "/?desde=2026-11-13&hasta=2026-11-12", nil).Result(), http.StatusUnprocessableEntity,
		"La fecha final debe ser igual o posterior")
}

func TestHistorySearchByHostAfterUpgrade(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	history, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	oldReport, err := newApp(history, "127.0.0.1:8080").persistReport(ctx, "Primer inventario.xml", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	dropHistoryIndexes(t, history.db)
	if _, err := history.db.ExecContext(ctx, `ALTER TABLE imports DROP COLUMN observed_at; ALTER TABLE imports DROP COLUMN host_search;
		ALTER TABLE scan_runs DROP COLUMN exit_code; ALTER TABLE scan_runs DROP COLUMN diagnostic;
		ALTER TABLE scan_runs DROP COLUMN diagnostic_truncated; ALTER TABLE imports DROP COLUMN greeting_services; ALTER TABLE scan_profiles DROP COLUMN read_greeting;
		ALTER TABLE scan_runs DROP COLUMN read_greeting; ALTER TABLE scan_profiles DROP COLUMN read_certificate;
		ALTER TABLE scan_runs DROP COLUMN read_certificate; ALTER TABLE scan_runs DROP COLUMN invocation; ALTER TABLE scan_profiles DROP COLUMN timeout_seconds; ALTER TABLE scan_runs DROP COLUMN partial_xml_sha256; ALTER TABLE scan_profiles DROP COLUMN edit_revision; ALTER TABLE scan_profiles DROP COLUMN modified_at; DROP TABLE scan_settings; DROP TABLE report_host_terms; DROP TABLE retention_holds; PRAGMA user_version = 4`); err != nil {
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
	a := newApp(upgraded, "127.0.0.1:8080")
	newReport, err := a.persistReport(ctx, "Segundo inventario.xml", []byte(`<nmaprun scanner="nmap">
		<host><address addr="192.0.2.100" addrtype="ipv4"/>
		<hostnames><hostname name="Otro.example.test"/></hostnames></host></nmaprun>`), nil)
	if err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	for _, sample := range []struct{ query, included, excluded string }{
		{"192.0.2.10", oldReport, newReport},
		{"  ARCHIVOS.EXAMPLE  ", oldReport, newReport},
		{"2001:0DB8:0000:0000:0000:0000:0000:0020", oldReport, newReport},
		{"otro.example.test", newReport, oldReport},
	} {
		query := url.Values{"q": {sample.query}}
		body := assertResponse(t, call(http.MethodGet, "/?"+query.Encode(), nil).Result(),
			http.StatusOK, "1 de 2 informes", "/informes/"+sample.included)
		if strings.Contains(body, "/informes/"+sample.excluded) {
			t.Errorf("la búsqueda %q incluyó el otro informe", sample.query)
		}
	}
	assertResponse(t, call(http.MethodGet, "/?q=192.0.2.1", nil).Result(), http.StatusOK,
		"No hay informes que coincidan con los filtros")
	assertResponse(t, call(http.MethodGet, "/?q=192.0.2.10&puertos=sin-abiertos", nil).Result(), http.StatusOK,
		"No hay informes que coincidan con los filtros")
}

func TestDeleteReportRequiresPostAndRemovesEvidence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	history, err := openHistory(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	call := localTestHandler(a)
	removedID, err := a.persistReport(t.Context(), "Informe para eliminar.xml", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	keepID, err := a.persistReport(t.Context(), "Informe que se conserva.xml", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := "/informes/" + removedID
	assertResponse(t, call(http.MethodGet, base+"/eliminar", nil).Result(), http.StatusOK,
		"Eliminar informe", "Informe para eliminar.xml", "Tamaño del HTML y XML")
	assertResponse(t, call(http.MethodPost, base+"/eliminar", nil).Result(), http.StatusForbidden)
	assertResponse(t, call(http.MethodGet, base+"/evidencias", nil).Result(), http.StatusOK)
	keep, err := history.entry(t.Context(), keepID)
	if err != nil || keep.EvidenceBytes <= int64(len(exampleXML)) {
		t.Fatalf("tamaño de informe inesperado: %d (%v)", keep.EvidenceBytes, err)
	}

	form := url.Values{"csrf": {a.csrfKey}}
	response := call(http.MethodPost, base+"/eliminar", form)
	assertResponse(t, response.Result(), http.StatusSeeOther)
	if response.Header().Get("Location") != "/?eliminado=1#historial" {
		t.Fatal("el borrado debe volver al historial")
	}
	for _, suffix := range []string{"", "/xml", "/descargar", "/evidencias", "/evidencias.zip", "/eliminar"} {
		assertResponse(t, call(http.MethodGet, base+suffix, nil).Result(), http.StatusNotFound)
	}
	assertResponse(t, call(http.MethodPost, base+"/eliminar", form).Result(), http.StatusNotFound)
	body := assertResponse(t, call(http.MethodGet, "/?eliminado=1", nil).Result(), http.StatusOK,
		"Informe eliminado del historial", "Informe que se conserva.xml", keep.Size())
	if strings.Contains(body, "Informe para eliminar.xml") {
		t.Error("el historial aún muestra el informe eliminado")
	}
	if err := history.db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openHistory(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	if _, err := reopened.entry(t.Context(), removedID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("el informe eliminado reapareció: %v", err)
	}
	if _, err := reopened.entry(t.Context(), keepID); err != nil {
		t.Fatalf("faltó el otro informe tras reabrir: %v", err)
	}
}

func TestReportHistorySearchUsesRecordedDNSAndProfile(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	spec.ProfileName = "Inventario de ÁMBAR"
	start := time.Now().UTC()
	record := scanJob{ID: "prueba-meta", Spec: spec, State: "en curso", StartedAt: start,
		Invocation: &scanInvocation{TargetName: "inventario.example.test", TimeoutSeconds: 60}}
	if err := store.beginScan(ctx, record, ""); err != nil {
		t.Fatal(err)
	}
	record.State, record.FinishedAt = "completado", start
	id, err := a.persistReport(ctx, "Informe generado", exampleXML, &record)
	if err != nil {
		t.Fatal(err)
	}
	other, err := a.persistReport(ctx, "Importación de prueba", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	for _, term := range []string{"INVENTARIO.EXAMPLE.TEST", "ámbar"} {
		search := "?" + url.Values{"q": {term}}.Encode()
		markup := assertResponse(t, call(http.MethodGet, "/"+search, nil).Result(), http.StatusOK,
			"1 de 2 informes", "/informes/"+id)
		if strings.Contains(markup, "/informes/"+other) {
			t.Fatalf("una importación sin esos metadatos coincidió con %q", term)
		}
		picker := assertResponse(t, call(http.MethodGet, "/comparar"+search, nil).Result(), http.StatusOK,
			`value="`+id+`"`)
		if strings.Contains(picker, `value="`+other+`"`) {
			t.Fatalf("el selector de comparación incluyó una importación sin esos metadatos para %q", term)
		}
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE scan_runs SET invocation = 'no-json' WHERE id = ?", record.ID); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodGet, "/?q=inventario.example.test", nil).Result(), http.StatusOK,
		"No hay informes que coincidan")
}

func TestReportHistoryPaginatesAndKeepsFilters(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	day := time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)
	for index := 0; index < reportsPerPage+2; index++ {
		id := fmt.Sprintf("informe-%02d", index)
		entry := historyEntry{ID: id, Source: "Red MÉXICO " + id, ImportedAt: day.Add(time.Duration(index) * time.Second), OpenPorts: 1}
		report := "informe de prueba"
		if index == 0 {
			report = strings.Repeat(report, 10)
		}
		if err := store.save(ctx, entry, sha256Hex(exampleXML), exampleXML, []byte(report)); err != nil {
			t.Fatal(err)
		}
	}
	extra := historyEntry{ID: "otra-red", Source: "Otra red", ImportedAt: day.Add(time.Hour)}
	if err := store.save(ctx, extra, sha256Hex(exampleXML), exampleXML, []byte("informe de prueba")); err != nil {
		t.Fatal(err)
	}
	a := newApp(store, "127.0.0.1:8080")
	call := localTestHandler(a)
	query := url.Values{"q": {"méxico"}, "desde": {"2026-11-23"}, "puertos": {"abiertos"}}
	older := "/?desde=2026-11-23&amp;pagina=2&amp;puertos=abiertos&amp;q=m%C3%A9xico#historial"
	first := assertResponse(t, call(http.MethodGet, "/?"+query.Encode(), nil).Result(), http.StatusOK,
		"27 de 28 informes", "Página 1 de 2", "Informes anteriores", older, "/informes/informe-26")
	if strings.Contains(first, "/informes/informe-00") || strings.Contains(first, "/informes/otra-red") {
		t.Fatal("la primera página mostró un informe de la segunda")
	}
	query.Set("pagina", "2")
	second := assertResponse(t, call(http.MethodGet, "/?"+query.Encode(), nil).Result(), http.StatusOK,
		"27 de 28 informes", "Página 2 de 2", "Informes más recientes", "/informes/informe-00")
	if strings.Contains(second, "/informes/informe-26") {
		t.Fatal("la segunda página mostró un informe de la primera")
	}
	query.Set("pagina", "99")
	assertResponse(t, call(http.MethodGet, "/?"+query.Encode(), nil).Result(), http.StatusOK,
		"Página 2 de 2", "/informes/informe-00")
	query.Set("pagina", "-1")
	assertResponse(t, call(http.MethodGet, "/?"+query.Encode(), nil).Result(), http.StatusUnprocessableEntity,
		"Elige un número de página válido")

	query.Del("pagina")
	query.Set("orden", "tamano")
	next := "/?desde=2026-11-23&amp;orden=tamano&amp;pagina=2&amp;puertos=abiertos&amp;q=m%C3%A9xico#historial"
	first = assertResponse(t, call(http.MethodGet, "/?"+query.Encode(), nil).Result(), http.StatusOK,
		"27 de 28 informes", "Página 1 de 2", "Página siguiente", next, "/informes/informe-00", "/informes/informe-26")
	if strings.Index(first, "/informes/informe-00") > strings.Index(first, "/informes/informe-26") || strings.Contains(first, "/informes/otra-red") {
		t.Fatal("el orden por tamaño debe conservar los filtros y mostrar el informe más pesado primero")
	}
	query.Set("pagina", "2")
	second = assertResponse(t, call(http.MethodGet, "/?"+query.Encode(), nil).Result(), http.StatusOK,
		"Página 2 de 2", "Página anterior", "/informes/informe-01", "/informes/informe-02")
	if strings.Contains(second, "/informes/informe-00") || strings.Index(second, "/informes/informe-02") > strings.Index(second, "/informes/informe-01") {
		t.Fatal("la segunda página debe conservar el orden y desempatar por fecha")
	}
	assertResponse(t, call(http.MethodGet, "/?orden=invalido", nil).Result(), http.StatusUnprocessableEntity,
		"Elige un orden de la lista.")

	query.Del("pagina")
	path := "/historial/informes.csv"
	full := call(http.MethodGet, path+"?"+query.Encode(), nil)
	if full.Code != http.StatusOK || full.Header().Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("no se pudo descargar la lista filtrada: %d", full.Code)
	}
	records, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(full.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != reportsPerPage+3 || records[1][0] != "informe-00" {
		t.Fatalf("la lista CSV no conserva todas las coincidencias en su orden: %v (%v)", records, err)
	}
	query.Set("pagina", "2")
	download := call(http.MethodGet, path+"?"+query.Encode(), nil)
	records, err = csv.NewReader(strings.NewReader(strings.TrimPrefix(download.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 3 || records[1][0] != "informe-02" || records[2][0] != "informe-01" {
		t.Fatalf("el CSV no conserva los límites de la segunda página: %v (%v)", records, err)
	}
	query.Set("q", "sin coincidencias")
	empty := call(http.MethodGet, path+"?"+query.Encode(), nil)
	records, err = csv.NewReader(strings.NewReader(strings.TrimPrefix(empty.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 1 {
		t.Fatalf("la consulta vacía debe conservar las columnas del CSV: %v (%v)", records, err)
	}
}
