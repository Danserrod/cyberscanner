package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInventoryJSONMatchesZipAndChecksOriginalXML(t *testing.T) {
	t.Parallel()
	ctx, folder := t.Context(), t.TempDir()
	history, err := openHistory(ctx, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	id, err := a.persistReport(ctx, "Informe de prueba", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	route := "/informes/" + id
	jsonRoute := route + "/inventario.json"
	selected, err := history.evidence(ctx, id, false)
	if err != nil || len(selected.Original) == 0 || len(selected.Report) != 0 || selected.HTMLSHA256 != "" {
		t.Fatalf("la consulta del inventario debe excluir el HTML guardado: %v", err)
	}
	guest := httptest.NewRecorder()
	a.handler().ServeHTTP(guest, httptest.NewRequest(http.MethodGet, "http://"+a.host+jsonRoute, nil))
	assertResponse(t, guest.Result(), http.StatusUnauthorized)

	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, route+"/evidencias", nil).Result(), http.StatusOK, jsonRoute)
	archive := call(http.MethodGet, route+"/evidencias.zip", nil)
	if archive.Code != http.StatusOK {
		t.Fatal(archive.Body.String())
	}
	expected := readTestZip(t, archive.Body.Bytes())[evidenceJSONName]
	doc := call(http.MethodGet, jsonRoute, nil)
	if doc.Code != http.StatusOK || doc.Header().Get("Content-Type") != "application/json" ||
		!bytes.Equal(doc.Body.Bytes(), expected) {
		t.Fatalf("la descarga web difiere del inventario normalizado: %d %v", doc.Code, doc.Header())
	}

	options := historyCLIOptions{ReportJSON: id, OutputPath: filepath.Join(folder, "inventario.json")}
	var output bytes.Buffer
	if err := options.write(ctx, &output, folder); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(options.OutputPath); err != nil || output.Len() != 0 || !bytes.Equal(data, expected) {
		t.Fatalf("la exportación desde terminal difiere del ZIP: %v", err)
	}
	if err := options.write(ctx, &output, folder); !errors.Is(err, os.ErrExist) {
		t.Fatalf("segunda exportación devolvió %v", err)
	}

	if _, err := history.db.ExecContext(ctx, "UPDATE imports SET report_html = X'' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	options.OutputPath = ""
	if err := options.write(ctx, &output, folder); err != nil || !bytes.Equal(output.Bytes(), expected) {
		t.Fatalf("el inventario no pudo recuperarse a partir del XML: %v", err)
	}
	assertResponse(t, call(http.MethodGet, route+"/evidencias.zip", nil).Result(), http.StatusConflict)
	if _, err := history.db.ExecContext(ctx, "UPDATE imports SET original_xml = ? WHERE id = ?", []byte("XML ficticio modificado"), id); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := options.write(ctx, &output, folder); !errors.Is(err, errArtifactMismatch) || output.Len() != 0 {
		t.Fatalf("la exportación aceptó un XML con huella distinta: %v", err)
	}
	assertResponse(t, call(http.MethodGet, jsonRoute, nil).Result(), http.StatusConflict)
}

func TestHistoryReportCLIUsesWebPaginationAndKeepsFullList(t *testing.T) {
	t.Parallel()
	ctx, folder := t.Context(), t.TempDir()
	store, err := openHistory(ctx, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	date := time.Date(2026, time.November, 12, 13, 0, 0, 0, time.UTC)
	const extra = 3
	for i := range reportsPerPage + extra + 1 {
		name := "Inventario de equipo"
		if i == 0 {
			name = "Otro inventario"
		}
		entry := historyEntry{ID: fmt.Sprintf("informe-%02d", i), Source: name, ImportedAt: date,
			Hosts: 1, OpenPorts: i}
		if err := store.save(ctx, entry, sha256Hex(exampleXML), exampleXML, bytes.Repeat([]byte("x"), i+1)); err != nil {
			t.Fatal(err)
		}
	}
	query := historyCLIOptions{List: true, Query: "equipo", From: "2026-11-12", Ports: "abiertos", BySize: true}
	var output bytes.Buffer
	if err := query.write(ctx, &output, folder); err != nil {
		t.Fatal(err)
	}
	var complete historyReportListDocument
	if err := json.Unmarshal(output.Bytes(), &complete); err != nil {
		t.Fatal(err)
	}
	if complete.Pagination != nil || len(complete.Reports) != reportsPerPage+extra {
		t.Fatalf("listado completo inesperado: %+v", complete.Pagination)
	}

	output.Reset()
	query.Page = "2"
	if err := query.write(ctx, &output, folder); err != nil {
		t.Fatal(err)
	}
	var document historyReportListDocument
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	expected := reportListPagination{Total: reportsPerPage + extra + 1, Matched: reportsPerPage + extra, Page: 2, Pages: 2}
	if document.Pagination == nil || *document.Pagination != expected || len(document.Reports) != extra {
		t.Fatalf("página inesperada: %s", output.String())
	}
	filter, err := readHistoryFilter(url.Values{"q": {"equipo"}, "desde": {"2026-11-12"}, "puertos": {"abiertos"}, "orden": {"tamano"}})
	if err != nil {
		t.Fatal(err)
	}
	web, err := store.reportPage(ctx, filter, 2)
	if err != nil || len(web.Entries) != extra {
		t.Fatalf("página web inesperada: %+v (%v)", web, err)
	}
	for i, item := range document.Reports {
		if item != complete.Reports[reportsPerPage+i] || item.ID != web.Entries[i].ID ||
			item.EvidenceBytes != web.Entries[i].EvidenceBytes {
			t.Fatalf("la fila %d difiere del listado web o completo: %+v", i, item)
		}
	}
}

func TestReportListCSVPropagatesWriteErrors(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()

	failure := errors.New("fallo ficticio del destino CSV")
	destination := &reportListCSVErrorWriter{err: failure}
	if err := store.writeReportListCSV(ctx, destination, historyFilter{}, 0); !errors.Is(err, failure) {
		t.Fatalf("no se propagó el fallo al vaciar el CSV: %v", err)
	}
	if destination.prefix.String() != "\ufeff" {
		t.Fatalf("prefijo CSV inesperado: %q", destination.prefix.String())
	}
	destination.err = io.ErrClosedPipe
	if err := store.writeReportListCSV(ctx, destination, historyFilter{}, 0); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("no se propagó el fallo al escribir el prefijo: %v", err)
	}
}

type reportListCSVErrorWriter struct {
	prefix bytes.Buffer
	err    error
}

func (destination *reportListCSVErrorWriter) Write(data []byte) (int, error) {
	if destination.prefix.Len() != 0 {
		return 0, destination.err
	}
	return destination.prefix.Write(data)
}
