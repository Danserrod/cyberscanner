package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

//go:embed examples/nmap-ejemplo-comparacion.xml
var comparisonFixture string

func comparisonExample() []byte {
	return []byte(comparisonFixture)
}

func TestCompareInventories(t *testing.T) {
	t.Parallel()
	base, err := readInventory(exampleXML)
	if err != nil {
		t.Fatal(err)
	}
	current, err := readInventory(comparisonExample())
	if err != nil {
		t.Fatal(err)
	}
	result := compareInventories(base, current)
	if result.OnlyBase != 1 || result.OnlyCurrent != 1 || result.Updated != 1 || result.Same != 1 || len(result.Differences) != 3 {
		t.Fatalf("diferencias inesperadas: %+v", result)
	}
	version, closed, opened := result.Differences[0], result.Differences[1], result.Differences[2]
	if version.Endpoint.Port != 22 || version.Base.Service.Version != "9.6" || version.Current.Service.Version != "9.7" {
		t.Errorf("cambio de versión inesperado: %+v", version)
	}
	if closed.Endpoint.Port != 445 || closed.Current.State.Value != "closed" || opened.Endpoint.Port != 8080 || opened.Base.State.Value != "closed" {
		t.Errorf("estados inesperados: %+v, %+v", closed, opened)
	}
	if result := compareInventories(base, base); result.Same != 3 || len(result.Differences) != 0 {
		t.Errorf("diferencias entre informes idénticos: %+v", result)
	}
}

func TestCompareInventoriesSeparatesMissingPortsFromClosedPorts(t *testing.T) {
	t.Parallel()
	base, err := readInventory(exampleXML)
	if err != nil {
		t.Fatal(err)
	}
	current, err := readInventory([]byte(`<nmaprun scanner="nmap">
		<host><address addr="192.0.2.10" addrtype="ipv4"/><ports>
			<port protocol="udp" portid="22"><state state="open"/></port>
			<extraports state="open" count="1"/>
		</ports></host>
		<host><address addr="192.0.2.30" addrtype="ipv4"/></host>
	</nmaprun>`))
	if err != nil {
		t.Fatal(err)
	}
	result := compareInventories(base, current)
	if result.OnlyBase != 3 || result.OnlyCurrent != 1 || len(result.Differences) != 4 {
		t.Fatalf("se confundieron los protocolos o los puertos agrupados: %+v", result)
	}
	if result.Differences[0].Current.State.Value != "" || result.Differences[2].Base.State.Value != "" {
		t.Error("un puerto ausente recibió un estado que el XML no indicó")
	}
	if len(result.AddressesOnlyBase) != 2 || result.AddressesOnlyBase[0].String() != "192.0.2.20" ||
		result.AddressesOnlyBase[1].String() != "2001:db8::20" ||
		len(result.AddressesOnlyCurrent) != 1 || result.AddressesOnlyCurrent[0].String() != "192.0.2.30" {
		t.Errorf("diferencias de dirección inesperadas: %+v", result)
	}
	if !describeComparisonReport(historyEntry{}, current).HasGroupedOpen {
		t.Error("faltó el aviso de puertos abiertos agrupados")
	}
}

func TestCompareInventoriesKeepsPortsStableWhenAddressesAreReordered(t *testing.T) {
	t.Parallel()
	port := `<ports><port protocol="tcp" portid="443"><state state="open"/></port></ports>`
	before := []byte(`<nmaprun scanner="nmap"><host><address addr="2001:db8::1" addrtype="ipv6"/>
		<address addr="192.0.2.10" addrtype="ipv4"/><address addr="2001:db8::2" addrtype="ipv6"/>` +
		port + `</host></nmaprun>`)
	after := []byte(`<nmaprun scanner="nmap"><host><address addr="192.0.2.10" addrtype="ipv4"/>
		<address addr="::ffff:192.0.2.10" addrtype="ipv6"/><address addr="2001:db8::1" addrtype="ipv6"/>
		<address addr="2001:db8::3" addrtype="ipv6"/>` + port + `</host></nmaprun>`)
	base, err := readInventory(before)
	if err != nil {
		t.Fatal(err)
	}
	current, err := readInventory(after)
	if err != nil {
		t.Fatal(err)
	}
	result := compareInventories(base, current)
	if result.Same != 1 || len(result.Differences) != 0 {
		t.Fatalf("el orden o una dirección adicional cambió los puertos: %+v", result)
	}
	if len(result.AddressesOnlyBase) != 1 || result.AddressesOnlyBase[0].String() != "2001:db8::2" ||
		len(result.AddressesOnlyCurrent) != 1 || result.AddressesOnlyCurrent[0].String() != "2001:db8::3" {
		t.Fatalf("la comparación omitió direcciones secundarias: %+v", result)
	}
}

func TestCompareReportsFromHistory(t *testing.T) {
	t.Parallel()
	history, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	call := localTestHandler(a)
	guest := httptest.NewRecorder()
	a.handler().ServeHTTP(guest, httptest.NewRequest(http.MethodGet, "http://"+a.host+"/comparar", nil))
	assertResponse(t, guest.Result(), http.StatusUnauthorized)
	assertResponse(t, call(http.MethodGet, "/comparar", nil).Result(), http.StatusOK, "al menos dos informes")
	base, err := a.persistReport(t.Context(), "Ejemplo base.xml", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := a.persistReport(t.Context(), "Ejemplo nuevo.xml", comparisonExample(), nil)
	if err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodGet, "/", nil).Result(), http.StatusOK, "Comparar informes")
	assertResponse(t, call(http.MethodGet, "/comparar", nil).Result(), http.StatusOK, "Ejemplo base.xml", "Ejemplo nuevo.xml")
	query := url.Values{"base": {base}, "comparado": {base}}
	assertResponse(t, call(http.MethodGet, "/comparar?"+query.Encode(), nil).Result(), http.StatusUnprocessableEntity, "dos informes diferentes")
	query.Set("comparado", "inexistente")
	assertResponse(t, call(http.MethodGet, "/comparar?"+query.Encode(), nil).Result(), http.StatusNotFound, "ya no está disponible")
	query.Set("comparado", current)
	assertResponse(t, call(http.MethodGet, "/comparar?"+query.Encode(), nil).Result(), http.StatusOK,
		"22/tcp", "445/tcp", "8080/tcp", "closed", "OpenSSH 9.6", "OpenSSH 9.7", "/informes/"+base, "/informes/"+current)
}

func TestComparisonPickerPaginatesAndKeepsSelectedReports(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	save := func(source string) string {
		t.Helper()
		id, err := a.persistReport(ctx, source, exampleXML, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	base := save("Red ÁMBAR previa")
	for range reportsPerPage {
		save("Lote intermedio")
	}
	current := save("Red Azul reciente")
	call := localTestHandler(a)
	initial := assertResponse(t, call(http.MethodGet, "/comparar", nil).Result(), http.StatusOK,
		"Página 1 de 2", "Red Azul reciente", "Informes anteriores")
	if strings.Contains(initial, "Red ÁMBAR previa") {
		t.Fatal("se devolvieron informes fuera de la página")
	}

	parameters := url.Values{"pagina": {"2"}, "comparado": {current}}
	assertResponse(t, call(http.MethodGet, "/comparar?"+parameters.Encode(), nil).Result(), http.StatusOK,
		"Página 2 de 2", "Red ÁMBAR previa", `value="`+current+`" selected`)
	parameters.Set("base", base)
	parameters.Set("q", "ámbar")
	parameters.Set("pagina", "1")
	filtered := assertResponse(t, call(http.MethodGet, "/comparar?"+parameters.Encode(), nil).Result(), http.StatusOK,
		"Red ÁMBAR previa", `value="`+current+`" selected`, `value="`+base+`" selected`)
	if strings.Contains(filtered, "Lote intermedio") || strings.Contains(filtered, "Puertos abiertos y servicios") {
		t.Fatal("buscar ejecutó la comparación o mostró informes ajenos al filtro")
	}
	parameters.Del("pagina")
	assertResponse(t, call(http.MethodGet, "/comparar?"+parameters.Encode(), nil).Result(), http.StatusOK,
		"Puertos abiertos y servicios", "Abrir informe base", "Abrir informe comparado")
	parameters.Set("pagina", "1")
	parameters.Set("q", "no hay coincidencias")
	assertResponse(t, call(http.MethodGet, "/comparar?"+parameters.Encode(), nil).Result(), http.StatusOK,
		"No hay informes que coincidan", `value="`+current+`" selected`, `value="`+base+`" selected`)
}

func TestCompareObservedTLSFingerprintsFromHistory(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	before, after := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	fixed := strings.Repeat("ef", 32)
	makePort := func(port int, version, fingerprint string) string {
		var cert string
		if fingerprint != "" {
			cert = fmt.Sprintf(`<script id="ssl-cert"><table key="subject"><elem key="commonName">tls.test</elem></table><elem key="sha256">%s</elem></script>`, fingerprint)
		}
		return fmt.Sprintf(`<port protocol="tcp" portid="%d"><state state="open"/><service name="https" version="%s"/>%s</port>`, port, version, cert)
	}
	makeInventory := func(start int, ports ...string) []byte {
		return fmt.Appendf(nil, `<nmaprun scanner="nmap" start="%d"><host><address addr="192.0.2.10" addrtype="ipv4"/><ports>%s</ports></host></nmaprun>`,
			start, strings.Join(ports, ""))
	}
	baseXML := makeInventory(1, makePort(443, "1", before), makePort(8443, "1", fixed), makePort(9443, "1", before),
		makePort(10443, "1", before), makePort(11443, "1", before))
	currentXML := makeInventory(2, makePort(443, "1", after), makePort(8443, "1", strings.ToUpper(fixed)), makePort(9443, "1", ""),
		makePort(10443, "1", "huella no válida"), makePort(11443, "2", after))
	baseID, err := a.persistReport(ctx, "Base TLS", baseXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	currentID, err := a.persistReport(ctx, "TLS más reciente", currentXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	query := url.Values{"base": {baseID}, "comparado": {currentID}}
	path := "/comparar?" + query.Encode()
	body := assertResponse(t, call(http.MethodGet, path, nil).Result(), http.StatusOK,
		"Certificados TLS distintos</dt><dd>2", "Datos de servicio distintos</dt><dd>1", "Sin diferencias observadas</dt><dd>3",
		"Pares de huellas TLS comparados: 3", ">443/tcp<", ">11443/tcp<", "Certificado TLS distinto",
		"Datos del servicio y certificado TLS distintos", before, after)
	for _, port := range []string{"8443/tcp", "9443/tcp", "10443/tcp"} {
		if strings.Contains(body, ">"+port+"<") {
			t.Fatalf("el puerto %s apareció como un cambio", port)
		}
	}
	assertResponse(t, call(http.MethodGet, "/historial/equipo?ip=192.0.2.10", nil).Result(), http.StatusOK,
		"Certificado TLS distinto", "Datos del servicio y certificado TLS distintos", before, after)
	pdf := call(http.MethodGet, path+"&formato=pdf", nil)
	if pdf.Code != http.StatusOK || !bytes.HasPrefix(pdf.Body.Bytes(), []byte("%PDF-")) {
		t.Fatalf("no se pudo descargar la comparación TLS en PDF: %d", pdf.Code)
	}
}

func TestHistoryCLIComparisonMatchesBrowser(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	directory := t.TempDir()
	history, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	app := newApp(history, "127.0.0.1:8080")
	base, err := app.persistReport(ctx, "Inventario base", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := app.persistReport(ctx, "Inventario actual", comparisonExample(), nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(history.path)
	if err != nil {
		t.Fatal(err)
	}

	query := historyCLIOptions{List: true, Query: "base"}
	var data bytes.Buffer
	if err := query.write(ctx, &data, directory); err != nil {
		t.Fatal(err)
	}
	var listing struct {
		SchemaVersion int                     `json:"schema_version"`
		Reports       []historyReportListItem `json:"reports"`
	}
	if err := json.Unmarshal(data.Bytes(), &listing); err != nil || listing.SchemaVersion != 1 ||
		len(listing.Reports) != 1 || listing.Reports[0].ID != base {
		t.Fatalf("listado inesperado: %s (%v)", data.String(), err)
	}

	data.Reset()
	comparison := historyCLIOptions{Base: base, Current: current}
	if err := comparison.write(ctx, &data, directory); err != nil {
		t.Fatal(err)
	}
	response := localTestHandler(app)(http.MethodGet, "/comparar?base="+base+"&comparado="+current+"&formato=json", nil).Result()
	if body := assertResponse(t, response, http.StatusOK); body != data.String() {
		t.Fatal("la comparación por terminal difiere de la descarga del navegador")
	}
	comparison.Address = "192.0.2.250"
	if err := comparison.write(ctx, io.Discard, directory); !errors.Is(err, errComparisonNoObservations) {
		t.Fatalf("la comparación sin observaciones devolvió %v", err)
	}
	if after, err := os.ReadFile(history.path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("la consulta modificó el historial: %v", err)
	}
}

func TestComparisonDownloadsReadOnlySelectedReports(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	base, err := a.persistReport(ctx, "Inventario anterior", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := a.persistReport(ctx, "Inventario actual", comparisonExample(), nil)
	if err != nil {
		t.Fatal(err)
	}
	unrelated, err := a.persistReport(ctx, "Informe de otra comparación", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := history.db.ExecContext(ctx, "UPDATE imports SET imported_at = ? WHERE id = ?", "fecha no convertible", unrelated); err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	for format, contentType := range map[string]string{"json": "application/octet-stream", "pdf": "application/pdf"} {
		path := "/comparar?" + url.Values{"base": {base}, "comparado": {current}, "formato": {format}}.Encode()
		response := call(http.MethodGet, path, nil)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != contentType {
			t.Errorf("la descarga %s devolvió %d (%s)", format, response.Code, response.Header().Get("Content-Type"))
		}
	}
}
