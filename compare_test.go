package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
)

func comparisonExample(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("examples/nmap-ejemplo-comparacion.xml")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCompareInventories(t *testing.T) {
	t.Parallel()
	base, err := readInventory(exampleXML)
	if err != nil {
		t.Fatal(err)
	}
	current, err := readInventory(comparisonExample(t))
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
	if len(result.AddressesOnlyBase) != 1 || result.AddressesOnlyBase[0].String() != "192.0.2.20" ||
		len(result.AddressesOnlyCurrent) != 1 || result.AddressesOnlyCurrent[0].String() != "192.0.2.30" {
		t.Errorf("diferencias de dirección inesperadas: %+v", result)
	}
	if !describeComparisonReport(historyEntry{}, current).HasGroupedOpen {
		t.Error("faltó el aviso de puertos abiertos agrupados")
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
	current, err := a.persistReport(t.Context(), "Ejemplo nuevo.xml", comparisonExample(t), nil)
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
