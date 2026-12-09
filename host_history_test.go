package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHostHistoryFindsExactNameAndPaginatesObservationDates(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	store, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	var first, second, third, last string
	for index := 0; index <= hostHistoryLimit+1; index++ {
		xml := fmt.Sprintf(`<nmaprun scanner="nmap" start="%d">
			<host><address addr="192.0.2.30" addrtype="ipv4"/>
			<address addr="2001:db8::30" addrtype="ipv6"/>
			<hostnames><hostname name="Estación.EXAMPLE.TEST."/></hostnames></host>
			<host><address addr="192.0.2.31" addrtype="ipv4"/>
			<hostnames><hostname name="otra-estación.example.test"/></hostnames></host></nmaprun>`, 1794418200+index*60)
		id, err := a.persistReport(ctx, fmt.Sprintf("Observación %02d", index), []byte(xml), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.db.ExecContext(ctx, `UPDATE imports SET imported_at = ? WHERE id = ?`, 1000-index, id); err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			first = id
		} else if index == 1 {
			second = id
		} else if index == 2 {
			third = id
		}
		last = id
	}
	dropHistoryIndexes(t, store.db)
	if _, err := store.db.ExecContext(ctx, `ALTER TABLE imports DROP COLUMN observed_at; ALTER TABLE imports DROP COLUMN greeting_services; ALTER TABLE scan_profiles DROP COLUMN read_greeting;
		ALTER TABLE scan_runs DROP COLUMN read_greeting; ALTER TABLE scan_profiles DROP COLUMN read_certificate;
		ALTER TABLE scan_runs DROP COLUMN read_certificate; ALTER TABLE scan_runs DROP COLUMN invocation; ALTER TABLE scan_profiles DROP COLUMN timeout_seconds; ALTER TABLE scan_runs DROP COLUMN partial_xml_sha256; ALTER TABLE scan_profiles DROP COLUMN edit_revision; ALTER TABLE scan_profiles DROP COLUMN modified_at; DROP TABLE scan_settings; DROP TABLE report_host_terms; DROP TABLE retention_holds; PRAGMA user_version = 6`); err != nil {
		t.Fatal(err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.db.Close()
	call := localTestHandler(newApp(upgraded, a.host))
	route := "/historial/equipo"
	name := url.Values{"q": {"ESTACIÓN.example.test"}}
	body := assertResponse(t, call(http.MethodGet, route+"?"+name.Encode(), nil).Result(), http.StatusOK,
		"Direcciones observadas", "192.0.2.30", "2001:db8::30")
	if strings.Contains(body, "192.0.2.31") {
		t.Fatal("se mostró la dirección de otro equipo del mismo informe")
	}
	body = assertResponse(t, call(http.MethodGet, route+"?q=192.0.2.30", nil).Result(), http.StatusOK,
		"Informes anteriores", "/informes/"+last,
		strings.ReplaceAll(comparisonLink(second, third, netip.MustParseAddr("192.0.2.30")), "&", "&amp;"))
	if strings.Contains(body, "/informes/"+first) || strings.Contains(body, "/informes/"+second) {
		t.Fatal("el informe más antiguo apareció en la primera página")
	}
	body = assertResponse(t, call(http.MethodGet, route+"?ip=192.0.2.30&pagina=2", nil).Result(), http.StatusOK,
		"Informes más recientes", "/informes/"+first, "/informes/"+second)
	if strings.Contains(body, "/informes/"+last) || strings.Contains(body, "Informes anteriores") {
		t.Fatal("la última página contiene informes de la anterior o anuncia otra página")
	}
	assertResponse(t, call(http.MethodGet, route+"?ip=192.0.2.30&pagina=-1", nil).Result(),
		http.StatusUnprocessableEntity, "número de página válido")

	var output strings.Builder
	for _, options := range []hostHistoryCLIOptions{
		{Target: "ESTACIÓN.example.test"}, {Target: "192.0.2.30"}, {Target: "192.0.2.30", Page: "2"},
	} {
		output.Reset()
		if err := options.write(ctx, &output, dir); err != nil {
			t.Fatal(err)
		}
		query := url.Values{"q": {options.Target}, "pagina": {options.Page}, "formato": {"json"}}
		response := call(http.MethodGet, route+"?"+query.Encode(), nil)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" ||
			response.Body.String() != output.String() {
			t.Fatalf("la descarga web y la terminal difieren para %s: %d", options.Target, response.Code)
		}
		var doc hostHistoryDocument
		if err := json.Unmarshal(response.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if options.Page == "2" {
			if doc.Page != 2 || doc.Previous != 1 || doc.Next != 0 || len(doc.Observations) != 2 ||
				doc.Observations[0].ReportID != second || doc.Observations[1].ReportID != first || doc.Observations[0].ReferenceKind != "scan_started_at" {
				t.Fatalf("la segunda página perdió la observación más antigua: %+v", doc)
			}
		} else if options.Target == "192.0.2.30" {
			if doc.Page != 1 || doc.Previous != 0 || doc.Next != 2 || len(doc.Observations) != hostHistoryLimit {
				t.Fatalf("la primera página cambió sus límites: %+v", doc)
			}
			oldest := doc.Observations[len(doc.Observations)-1]
			if oldest.ReportID != third || oldest.PreviousReport != second {
				t.Fatalf("falta la referencia a la observación de la siguiente página: %+v", oldest)
			}
		} else if doc.Lookup != "hostname" || len(doc.Addresses) != 2 ||
			doc.Addresses[0].String() != "192.0.2.30" || doc.Addresses[1].String() != "2001:db8::30" {
			t.Fatalf("las direcciones exportadas para el nombre son incorrectas: %+v", doc)
		}
	}
	if _, err := upgraded.db.ExecContext(ctx, "UPDATE imports SET original_xml = ? WHERE id = ?", []byte("XML ficticio modificado"), second); err != nil {
		t.Fatal(err)
	}
	pageOne, err := upgraded.hostHistory(ctx, hostHistoryRequest{Target: "192.0.2.30", AllowName: true})
	if err != nil || pageOne.Unreadable != 0 || pageOne.Next != 2 || len(pageOne.Reports) != hostHistoryLimit {
		t.Fatalf("la evidencia modificada se atribuyó a la página incorrecta: %+v (%v)", pageOne, err)
	}
	if pageOne.Reports[hostHistoryLimit-1].PreviousReport != first {
		t.Fatal("la primera página debe enlazar la primera observación válida de la siguiente")
	}
	pageTwo, err := upgraded.hostHistory(ctx, hostHistoryRequest{Target: "192.0.2.30", Page: "2", AllowName: true})
	if err != nil || pageTwo.Unreadable != 1 || len(pageTwo.Reports) != 1 || pageTwo.Reports[0].ID != first {
		t.Fatalf("la segunda página no señala la evidencia modificada: %+v (%v)", pageTwo, err)
	}
	output.Reset()
	if err := (hostHistoryCLIOptions{Target: "192.0.2.30", Page: "2", CSV: true}).write(ctx, &output, dir); err != nil {
		t.Fatal(err)
	}
	response := call(http.MethodGet, route+"?q=192.0.2.30&pagina=2&formato=csv", nil)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/csv; charset=utf-8" ||
		response.Body.String() != output.String() {
		t.Fatalf("la segunda página en CSV difiere entre web y terminal: %d", response.Code)
	}
	records, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(output.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 2 || records[1][1] != "2" || records[1][2] != "1" || records[1][5] != first {
		t.Fatalf("el CSV perdió la página, el aviso o el informe verificado: %v (%v)", records, err)
	}
	response = call(http.MethodGet, route+"?q=198.51.100.55&formato=csv", nil)
	records, err = csv.NewReader(strings.NewReader(strings.TrimPrefix(response.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != 2 || records[1][0] != "198.51.100.55" || records[1][3] != "consulta_sin_resultados" {
		t.Fatalf("el CSV de una consulta vacía perdió el resultado: %v (%v)", records, err)
	}
	output.Reset()
	if err := (hostHistoryCLIOptions{Target: "192.0.2.30", CSV: true, All: true}).write(ctx, &output, dir); err != nil {
		t.Fatal(err)
	}
	full := call(http.MethodGet, route+"?q=192.0.2.30&formato=csv&todo=1", nil)
	if full.Code != http.StatusOK || full.Body.String() != output.String() {
		t.Fatalf("el CSV completo difiere entre la web y la terminal: %d", full.Code)
	}
	records, err = csv.NewReader(strings.NewReader(strings.TrimPrefix(full.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(records) != hostHistoryLimit+2 || records[1][1] != "0" || records[1][2] != "1" ||
		records[1][5] != last || records[len(records)-1][5] != first || records[len(records)-2][9] != first {
		t.Fatalf("el CSV completo perdió orden, referencias o advertencias: %v (%v)", records, err)
	}
	assertResponse(t, call(http.MethodGet, route+"?q=192.0.2.30", nil).Result(), http.StatusOK,
		"Descargar todas las observaciones en CSV")
	assertResponse(t, call(http.MethodGet, route+"?q=192.0.2.30&formato=csv&todo=1&pagina=2", nil).Result(),
		http.StatusUnprocessableEntity, "Elige todas las observaciones o una sola página.")
}

func TestHostHistoryDatesIncludeRecordedFallbackAtUTCBoundary(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	app := newApp(store, "127.0.0.1:8080")
	const day = "2026-12-01"
	midnight, err := time.Parse(time.DateOnly, day)
	if err != nil {
		t.Fatal(err)
	}
	recorded := midnight.Add(24*time.Hour - time.Millisecond)
	imported := []byte(`<nmaprun scanner="nmap"><host><address addr="192.0.2.22" addrtype="ipv4"/></host></nmaprun>`)
	importID, err := app.persistReport(ctx, "Importación con fecha de registro", imported, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE imports SET imported_at = ? WHERE id = ?", recorded.UnixMilli(), importID); err != nil {
		t.Fatal(err)
	}
	var observedID string
	for index, at := range []time.Time{midnight, midnight.Add(24 * time.Hour)} {
		xml := []byte(fmt.Sprintf(`<nmaprun scanner="nmap" start="%d"><host>
			<address addr="192.0.2.22" addrtype="ipv4"/></host></nmaprun>`, at.Unix()))
		id, err := app.persistReport(ctx, "Observación de prueba", xml, nil)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			observedID = id
		}
	}
	call := localTestHandler(app)
	params := url.Values{"q": {"192.0.2.22"}, "desde": {day}, "hasta": {day}, "formato": {"json"}}
	response := call(http.MethodGet, "/historial/equipo?"+params.Encode(), nil)
	var document hostHistoryDocument
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil || len(document.Observations) != 2 {
		t.Fatalf("el filtro no respetó un día UTC completo: %+v (%v)", document, err)
	}
	first, second := document.Observations[0], document.Observations[1]
	if document.From != day || document.To != day || first.ReportID != importID || first.ReferenceKind != "recorded_at" ||
		first.PreviousReport != observedID || second.ReportID != observedID || second.ReferenceKind != "scan_started_at" {
		t.Fatalf("cambió el origen de la fecha o el vínculo entre observaciones: %+v", document)
	}
}

func TestHostHistoryTracksSecondaryIPv6AndOrdersByObservation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	newer := []byte(`<nmaprun scanner="nmap" start="1794538200">
		<host><address addr="192.0.2.55" addrtype="ipv4"/>
		<address addr="2001:0db8::20" addrtype="ipv6"/>
		<ports><port protocol="tcp" portid="445"><state state="closed"/></port>
		<port protocol="tcp" portid="8443"><state state="open"/><service name="https" method="table"/></port></ports></host>
		<host><address addr="2001:db8::200" addrtype="ipv6"/>
		<hostnames><hostname name="fuera.example.test"/></hostnames></host></nmaprun>`)
	newID, err := a.persistReport(ctx, "Informe reciente", newer, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldID, err := a.persistReport(ctx, "Informe anterior", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE imports SET imported_at = 0 WHERE id = ?`, newID); err != nil {
		t.Fatal(err)
	}
	const route = "/historial/equipo"
	query := url.Values{"ip": {"2001:DB8:0:0:0:0:0:20"}}
	guest := httptest.NewRecorder()
	a.handler().ServeHTTP(guest, httptest.NewRequest(http.MethodGet, "http://"+a.host+route+"?"+query.Encode(), nil))
	assertResponse(t, guest.Result(), http.StatusUnauthorized)
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/", nil).Result(), http.StatusOK, route)
	comparison := "/comparar?base=" + oldID + "&comparado=" + newID + "&ip=2001%3Adb8%3A%3A20"
	body := assertResponse(t, call(http.MethodGet, route+"?"+query.Encode(), nil).Result(), http.StatusOK,
		"Comparar con la observación anterior", strings.ReplaceAll(comparison, "&", "&amp;"),
		"Informes para <code>2001:db8::20</code>", "Cambios en los puertos abiertos",
		"445/tcp", "closed", "8443/tcp", "Sin observación individual", "archivos.example.test",
		"/informes/"+newID, "/informes/"+oldID)
	if strings.Index(body, "Informe reciente") >= strings.LastIndex(body, "Informe anterior") ||
		strings.Contains(body, "fuera.example.test") || strings.Contains(body, "web.example.test") {
		t.Fatal("el orden o el alcance de los informes de la IP es incorrecto")
	}
	result := assertResponse(t, call(http.MethodGet, comparison, nil).Result(), http.StatusOK,
		"Dirección comparada <code>2001:db8::20</code>", "445/tcp", "8443/tcp",
		"ip=2001%3Adb8%3A%3A20&amp;formato=pdf", "ip=2001%3Adb8%3A%3A20&amp;formato=json")
	if strings.Contains(result, "192.0.2.55") || strings.Contains(result, "2001:db8::200") {
		t.Fatal("la comparación con una IP incluyó otras direcciones")
	}
	selection := url.Values{"ip": {"2001:db8::20"}, "formato": {"json"}}
	track := call(http.MethodGet, route+"?"+selection.Encode(), nil)
	if track.Code != http.StatusOK {
		t.Fatalf("seguimiento en JSON: %d", track.Code)
	}
	var trace hostHistoryDocument
	if err := json.Unmarshal(track.Body.Bytes(), &trace); err != nil {
		t.Fatal(err)
	}
	if trace.Target != "2001:db8::20" || len(trace.Observations) != 2 ||
		trace.Observations[0].ReportID != newID || trace.Observations[0].PreviousReport != oldID ||
		len(trace.Changes) != 2 || trace.Changes[0].Address.String() != trace.Target || trace.Changes[0].Port != 445 {
		t.Fatalf("el seguimiento exportado perdió los informes o los cambios: %+v", trace)
	}
	pdf := call(http.MethodGet, comparison+"&formato=pdf", nil)
	if pdf.Code != http.StatusOK || pdf.Header().Get("Content-Type") != "application/pdf" ||
		!strings.Contains(pdf.Header().Get("Content-Disposition"), "2001-db8--20.pdf") {
		t.Fatalf("PDF de comparación con IP: %d (%s)", pdf.Code, pdf.Header().Get("Content-Disposition"))
	}
	jsonResponse := call(http.MethodGet, comparison+"&formato=json", nil)
	if jsonResponse.Code != http.StatusOK || !strings.Contains(jsonResponse.Header().Get("Content-Disposition"), "2001-db8--20.json") {
		t.Fatalf("JSON de comparación con IP: %d (%s)", jsonResponse.Code, jsonResponse.Header().Get("Content-Disposition"))
	}
	var document comparisonDocument
	if err := json.Unmarshal(jsonResponse.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if document.SchemaVersion != 1 || document.Address.String() != "2001:db8::20" || document.Base.ID != oldID ||
		document.Compared.ID != newID || document.Compared.ObservedAt.IsZero() || len(document.Changes) != 2 {
		t.Fatalf("resumen de comparación inesperado: %+v", document)
	}
	for _, change := range document.Changes {
		if change.Address != document.Address {
			t.Fatalf("el JSON de comparación incluyó otra dirección: %+v", change)
		}
	}
	if first := document.Changes[0]; first.Port != 445 || first.Base == nil || first.Base.State.Value != "open" ||
		first.Compared == nil || first.Compared.State.Value != "closed" {
		t.Fatalf("el JSON perdió la observación original: %+v", first)
	}
	assertResponse(t, call(http.MethodGet, strings.Replace(comparison, "2001%3Adb8%3A%3A20", "192.0.2.253", 1), nil).Result(),
		http.StatusUnprocessableEntity, "carecen de observaciones para esa dirección")
	assertResponse(t, call(http.MethodGet, strings.Replace(comparison, "2001%3Adb8%3A%3A20", "2001%3Adb8%3A%3A%2F64", 1), nil).Result(),
		http.StatusUnprocessableEntity, "dirección IPv4 o IPv6 individual")
	assertResponse(t, call(http.MethodGet, route+"?ip=incorrecta", nil).Result(), http.StatusUnprocessableEntity,
		"Introduce una dirección IPv4 o IPv6 válida")
	assertResponse(t, call(http.MethodGet, route+"?ip=192.0.2.1", nil).Result(), http.StatusOK,
		"No hay observaciones disponibles")
}
