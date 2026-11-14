package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPDFDownloadsInventoryAndComparison(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	inventory := bytes.Replace(exampleXML, []byte("web.example.test"), []byte("catálogo-😀.example.test"), 1)
	base, err := a.persistReport(ctx, "Inventario de validación", inventory, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := a.persistReport(ctx, "Inventario actualizado", comparisonExample(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	route := "/informes/" + base + "/informe.pdf"
	guest := httptest.NewRecorder()
	a.handler().ServeHTTP(guest, httptest.NewRequest(http.MethodGet, "http://"+a.host+route, nil))
	assertResponse(t, guest.Result(), http.StatusUnauthorized)
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/", nil).Result(), http.StatusOK, route)
	assertResponse(t, call(http.MethodGet, "/informes/ausente/informe.pdf", nil).Result(), http.StatusNotFound)
	comparison := "/comparar?" + url.Values{"base": {base}, "comparado": {current}}.Encode()
	assertResponse(t, call(http.MethodGet, comparison, nil).Result(), http.StatusOK, "Descargar comparación en PDF")
	for _, path := range []string{route, comparison + "&formato=pdf"} {
		response := call(http.MethodGet, path, nil)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/pdf" ||
			!strings.Contains(response.Header().Get("Content-Disposition"), ".pdf") ||
			!bytes.HasPrefix(response.Body.Bytes(), []byte("%PDF-")) ||
			!bytes.HasSuffix(bytes.TrimSpace(response.Body.Bytes()), []byte("%%EOF")) {
			t.Fatalf("respuesta PDF inválida para %s: %d %v", path, response.Code, response.Header())
		}
	}
	if _, err := history.db.ExecContext(ctx, `UPDATE imports SET original_xml = ? WHERE id = ?`, exampleXML, base); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusConflict, "huella original")
}

func TestInventoryPDFPaginatesLongReports(t *testing.T) {
	t.Parallel()
	ports := make([]portObservation, 200)
	for index := range ports {
		ports[index] = portObservation{Number: uint16(8000 + index), Protocol: "tcp", State: observedState{Value: "open"}}
	}
	ports[0].Service = observedService{Name: strings.Repeat("a", 750)}
	data, err := inventoryPDF(storedEvidence{}, inventory{Hosts: []host{{Ports: ports}}})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(data, []byte("/Type /Page\n")) < 4 {
		t.Fatal("el informe largo debería ocupar varias páginas")
	}
}
