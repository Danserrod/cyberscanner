package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"
)

func TestServiceGreetingsOnlyUseReviewedOpenTCPPorts(t *testing.T) {
	spec, err := parseScan("127.0.0.1", "24,23,25,26,27")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := readInventory([]byte(`<nmaprun scanner="nmap">
		<host><address addr="127.0.0.1" addrtype="ipv4"/><ports>
			<port protocol="tcp" portid="23"><state state="open"/></port>
			<port protocol="tcp" portid="24"><state state="open"/></port>
			<port protocol="tcp" portid="25"><state state="closed"/></port>
			<port protocol="udp" portid="26"><state state="open"/></port>
			<port protocol="tcp" portid="28"><state state="open"/></port>
		</ports></host>
		<host><address addr="127.0.0.2" addrtype="ipv4"/><ports>
			<port protocol="tcp" portid="27"><state state="open"/></port>
		</ports></host></nmaprun>`))
	if err != nil {
		t.Fatal(err)
	}
	if got := greetingPorts(spec, inv); !slices.Equal(got, []uint16{24, 23}) {
		t.Fatalf("puertos de lectura fuera de alcance: %v", got)
	}
	tests := map[string]string{
		"SSH-2.0-MockServer":             "ssh",
		"220 mx.example.test ESMTP":      "smtp",
		"220-mx.example.test smtp ready": "smtp",
		"220 smtp.example.test FTP":      "",
		"220 mail.example.test welcome":  "",
		"SSH-2.0-":                       "",
		"Hello":                          "",
	}
	for line, want := range tests {
		if got := greetingService(line); got != want {
			t.Errorf("identificación de %q = %q, se esperaba %q", line, got, want)
		}
	}
}

func TestServiceGreetingAppearsInReportAndEvidence(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	received := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err = io.WriteString(conn, "SSH-2.0-Private_Test_Banner\r\n"); err == nil {
				var body [1]byte
				var count int
				count, err = conn.Read(body[:])
				if count != 0 || err != io.EOF {
					err = fmt.Errorf("se esperaba cierre sin datos de aplicación, recibidos %d bytes (%v)", count, err)
				} else {
					err = nil
				}
			}
		}
		received <- err
	}()

	history, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	original := fmt.Appendf(nil, `<nmaprun scanner="nmap"><host><address addr="127.0.0.1" addrtype="ipv4"/>
		<ports><port protocol="tcp" portid="%d"><state state="open"/><service name="desconocido" method="table"/></port></ports>
		</host><runstats><finished exit="success"/></runstats></nmaprun>`, port)
	a.scanner.resolve = func() (string, error) { return "nmap de prueba", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.run = func(_ context.Context, _ string, _ []string) ([]byte, scanDiagnostic, error) {
		return original, scanDiagnostic{}, nil
	}
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", url.Values{
		"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "ports": {fmt.Sprint(port)}, "read_greeting": {"yes"},
	}).Result(), http.StatusOK, "Lectura de saludos</dt><dd>Activada")
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", url.Values{
		"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"},
	}).Result(), http.StatusSeeOther)
	awaitScan(t, a.scanner)
	job := a.scanner.current()
	if job.State != "completado" {
		t.Fatalf("no se completó el escaneo: %s", job.Message)
	}
	select {
	case err := <-received:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("el servicio no recibió la conexión para leer el saludo")
	}

	report := "/informes/" + job.ReportID
	reopened := newApp(history, a.host)
	call = localTestHandler(reopened)
	assertResponse(t, call(http.MethodGet, report, nil).Result(), http.StatusOK, "<td>ssh</td>", "Por saludo inicial")
	assertResponse(t, call(http.MethodGet, "/historial/equipo?ip=127.0.0.1", nil).Result(), http.StatusOK, "Por saludo inicial")
	response := call(http.MethodGet, report+"/evidencias.zip", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("la exportación falló: %d", response.Code)
	}
	files := readTestZip(t, response.Body.Bytes())
	if !bytes.Equal(files[evidenceXMLName], original) {
		t.Fatal("el XML original cambió")
	}
	if bytes.Contains(files[evidenceJSONName], []byte("Private_Test_Banner")) {
		t.Fatal("se exportó el saludo original")
	}
	var summary evidenceSummary
	if err := json.Unmarshal(files[evidenceJSONName], &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Execution == nil || !summary.Execution.ReadGreeting || len(summary.Hosts) != 1 || len(summary.Hosts[0].Ports) != 1 {
		t.Fatalf("inventario incompleto: %+v", summary)
	}
	if service := summary.Hosts[0].Ports[0].Service; service.Name != "ssh" || service.Method != greetingMethod || service.Product != "" || service.Version != "" {
		t.Fatalf("servicio exportado: %+v", service)
	}
}
