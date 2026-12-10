package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseScan(t *testing.T) {
	t.Parallel()
	spec, err := parseScan(" ::ffff:127.0.0.1 ", "443, 022,443")
	if err != nil || spec.Target.String() != "127.0.0.1" || spec.Ports != "443,22" {
		t.Fatalf("configuración inesperada: %+v, %v", spec, err)
	}
	ipv6, err := parseScan("::1", "65535")
	if err != nil {
		t.Fatalf("se rechazó IPv6 de bucle local: %v", err)
	}
	if preview := formatNmapArgs(ipv6.nmapArgs()); !strings.HasSuffix(preview, " -6 ::1") {
		t.Fatalf("la vista previa no muestra el modo IPv6: %s", preview)
	}
	for _, target := range []string{"localhost", "192.0.2.0/24", "127.0.0.1,127.0.0.2", "0.0.0.0", "224.0.0.1", "fe80::1%eth0"} {
		if _, err := parseScan(target, "443"); err == nil {
			t.Errorf("se aceptó un objetivo inválido: %q", target)
		}
	}
	for _, ports := range []string{"", "0", "1-65535", "443,", "65536", "443 --version", strings.Repeat("1,", maxScanPorts) + "2"} {
		if _, err := parseScan("127.0.0.1", ports); err == nil {
			t.Errorf("se aceptaron puertos inválidos: %q", ports)
		}
	}
}

func TestShortPortRangesNormalizeWithinTheExistingLimit(t *testing.T) {
	t.Parallel()
	ports, err := normalizeScanPorts("443, 8000 - 8003,8002,65534-65535")
	if err != nil || ports != "443,8000,8001,8002,8003,65534,65535" {
		t.Fatalf("normalización inesperada: %q (%v)", ports, err)
	}
	if ports, err := normalizeScanPorts("1-32,15-30"); err != nil || len(strings.Split(ports, ",")) != maxScanPorts {
		t.Fatalf("no se respetó el límite de puertos distintos: %q (%v)", ports, err)
	}
	for _, value := range []string{"1-33", "1-20,100-112", "5-3", "5-", "-5", "0-4", "65535-65536", "2-3-4"} {
		if _, err := normalizeScanPorts(value); err == nil {
			t.Errorf("se aceptó un rango inválido: %q", value)
		}
	}
	profile := scanProfile{Name: "Rango de prueba", Ports: "8000-8002"}
	if err := profile.validate(); err != nil || profile.Ports != "8000,8001,8002" {
		t.Fatalf("puertos del perfil: %q (%v)", profile.Ports, err)
	}
	spec, err := parseScan("127.0.0.1", "443,8000-8002")
	if err != nil || !strings.Contains(formatNmapArgs(spec.nmapArgs()), "-p 443,8000,8001,8002 ") {
		t.Fatalf("los parámetros no enumeraron los puertos efectivos: %+v (%v)", spec, err)
	}
}

func TestScanTemplateLoadsEditableDraftBeforeReview(t *testing.T) {
	t.Parallel()
	store, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	a.scanner.resolve = func() (string, error) { return "nmap de prueba", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.certificateSource = func(string) (certificateInstallation, error) { return certificateInstallation{}, errCertificateScript }
	call := localTestHandler(a)
	const load = "/escaneos/cargar-plantilla"
	assertResponse(t, call(http.MethodGet, "/escaneos/nuevo", nil).Result(), http.StatusOK,
		`formaction="`+load+`"`, `name="template" value="inventario-tcp"`, "Certificados TLS · Revisar certificado TLS")
	assertResponse(t, call(http.MethodPost, load, nil).Result(), http.StatusForbidden)

	form := url.Values{"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "profile": {"web"},
		"ports": {"8443"}, "timeout_seconds": {"11"}, "template": {"desconocida"}}
	assertResponse(t, call(http.MethodPost, load, form).Result(), http.StatusUnprocessableEntity,
		`value="127.0.0.1"`, `value="8443"`, "Elige una de las plantillas")
	form.Set("template", "certificados-tls")
	assertResponse(t, call(http.MethodPost, load, form).Result(), http.StatusOK,
		"Se cargó la plantilla «Certificados TLS»", `value="443,8443"`, `aria-describedby="certificate-hint" checked`, errCertificateScript.Error())
	form.Set("template", "saludos")
	draft := assertResponse(t, call(http.MethodPost, load, form).Result(), http.StatusOK,
		"Se cargó la plantilla «Saludos SSH y SMTP»", `value="127.0.0.1"`, `value="22,25,587"`,
		`value="30" placeholder="60"`, `aria-describedby="greeting-hint" checked`)
	if strings.Contains(draft, `selected>Web`) || strings.Contains(draft, `name="review"`) || a.scanner.current().ID != "" {
		t.Fatal("cargar una plantilla mantuvo el perfil seleccionado o avanzó el escaneo")
	}
	profiles, err := store.profiles(t.Context())
	if err != nil || len(profiles) != 2 {
		t.Fatalf("cargar la plantilla cambió los perfiles guardados: %+v (%v)", profiles, err)
	}
	form.Del("profile")
	form.Del("template")
	form.Set("read_greeting", "yes")
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", form).Result(), http.StatusOK,
		"Revisar escaneo", "-p 8443", "11 segundos", "Lectura de saludos</dt><dd>Activada", `name="authorized"`)
}

func TestScanUsesReviewedScopeAndSavesReport(t *testing.T) {
	t.Parallel()
	history, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	a.scanner.resolve = func() (string, error) { return "nmap de prueba", nil }
	a.scanner.probeVersion = writeFixtureVersion
	started := make(chan []string, 1)
	a.scanner.run = func(_ context.Context, _ string, args []string) ([]byte, scanDiagnostic, error) {
		started <- slices.Clone(args)
		code := 0
		return []byte(`<nmaprun scanner="nmap" version="demo"><host><status state="up" reason="user-set"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><extraports state="closed" count="2"/></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`), scanDiagnostic{ExitCode: &code}, nil
	}
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/escaneos/nuevo", nil).Result(), http.StatusOK, "Dirección IP", "Puertos TCP")
	review := call(http.MethodPost, "/escaneos/revisar", url.Values{
		"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "ports": {"80, 443"},
	})
	const preview = "-sT -n -Pn --host-timeout 75s --no-stylesheet -p 80,443 -oX - 127.0.0.1"
	markup := assertResponse(t, review.Result(), http.StatusOK, "Revisar escaneo", "80,443", "127.0.0.1",
		"Parámetros efectivos de Nmap", "<code>"+preview+"</code>")
	match := regexp.MustCompile(`name="review" value="([A-Z2-7]+)"`).FindStringSubmatch(markup)
	if len(match) != 2 {
		t.Fatal("falta la autorización de la revisión")
	}
	form := url.Values{"review": {match[1]}, "csrf": {a.csrfKey}}
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", form).Result(), http.StatusUnprocessableEntity)
	if a.scanner.current().ID != "" {
		t.Fatal("arrancó sin confirmación")
	}
	form.Set("authorized", "yes")
	form.Set("target", "192.0.2.25")
	form.Set("ports", "22")
	form.Set("read_greeting", "yes")
	form.Set("read_certificate", "yes")
	response := call(http.MethodPost, "/escaneos/iniciar", form)
	assertResponse(t, response.Result(), http.StatusSeeOther)
	route := response.Header().Get("Location")
	awaitScan(t, a.scanner)
	select {
	case args := <-started:
		if !slices.Equal(args, strings.Fields(preview)) {
			t.Fatalf("se ejecutaron argumentos distintos de los revisados: %v", args)
		}
	default:
		t.Fatal("no arrancó el escaneo")
	}
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", form).Result(), http.StatusConflict, "revisión ha caducado")
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK, "Escaneo completado", "Abrir informe")
	assertResponse(t, call(http.MethodGet, route+"/estado", nil).Result(), http.StatusOK, "completado")
	job := a.scanner.current()
	assertResponse(t, call(http.MethodGet, "/informes/"+job.ReportID, nil).Result(), http.StatusOK,
		"IP revisada", "80,443", "Nmap agrupó 2 puertos", "Objetivo indicado", "Permiso de escaneo", "Parámetros registrados de Nmap", preview)
	assertResponse(t, call(http.MethodGet, "/", nil).Result(), http.StatusOK, "Nmap · 127.0.0.1", job.ReportID)
	assertResponse(t, call(http.MethodGet, "/escaneos", nil).Result(), http.StatusOK, "completado", job.ID, job.ReportID)
	restarted := localTestHandler(newApp(history, a.host))
	assertResponse(t, restarted(http.MethodGet, route, nil).Result(), http.StatusOK,
		"Escaneo completado", "Abrir informe", "<dt>Código de salida de Nmap</dt><dd>0</dd>", "Permiso de escaneo", preview)
	archive := restarted(http.MethodGet, "/informes/"+job.ReportID+"/evidencias.zip", nil)
	if archive.Code != http.StatusOK {
		t.Fatalf("exportación de evidencias: %d %s", archive.Code, archive.Body)
	}
	var bundle evidenceSummary
	files := readTestZip(t, archive.Body.Bytes())
	if err := json.Unmarshal(files["evidencias.json"], &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Execution == nil || bundle.Execution.ReadGreeting || bundle.Execution.ReadCertificate {
		t.Fatalf("instantánea con opciones inesperadas: %+v", bundle.Execution)
	}
	if invocation := bundle.Execution.Invocation; invocation == nil || !slices.Equal(invocation.Args, strings.Fields(preview)) ||
		invocation.Platform != runtime.GOOS+"/"+runtime.GOARCH || invocation.ConfirmedAt.IsZero() || invocation.ConfirmedAt.After(bundle.Execution.StartedAt) {
		t.Fatalf("invocación exportada: %+v", invocation)
	}
	if err := history.deleteReport(t.Context(), job.ReportID); err != nil {
		t.Fatal(err)
	}
	if body := assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK, "Escaneo completado"); strings.Contains(body, "Abrir informe") {
		t.Error("quedó un enlace al informe eliminado")
	}
}

func TestScanStopsAndReleasesSlot(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, finalState string
		timeout          time.Duration
		cancel, fail     bool
	}{
		// La cancelación se comprueba de forma explícita. El caso de límite usa su propio plazo corto.
		{name: "cancelación", finalState: "cancelado", timeout: time.Minute, cancel: true},
		{name: "límite", finalState: "tiempo agotado", timeout: 30 * time.Millisecond},
		{name: "fallo", finalState: "fallido", timeout: time.Second, fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, err := openHistory(t.Context(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.db.Close()
			partial := []byte(`<nmaprun scanner="nmap">`)
			s := scanner{
				store:        store,
				timeout:      test.timeout,
				resolve:      func() (string, error) { return "nmap de prueba", nil },
				probeVersion: writeFixtureVersion,
				run: func(ctx context.Context, _ string, _ []string) ([]byte, scanDiagnostic, error) {
					if test.fail {
						code := 1
						diagnostic := scanDiagnostic{ExitCode: &code, Output: "<nmap> advertencia", Truncated: true}
						return partial, diagnostic, errors.New("error simulado de Nmap")
					}
					<-ctx.Done()
					return partial, scanDiagnostic{}, ctx.Err()
				},
			}
			defer s.shutdown()
			spec, err := parseScan("127.0.0.1", "80")
			if err != nil {
				t.Fatal(err)
			}
			diagnostic := s.diagnose(t.Context())
			id, err := s.start(t.Context(), s.prepare(spec, diagnostic, scanDestination{}, "").ID)
			if err != nil {
				t.Fatal(err)
			}
			if test.cancel {
				if _, err := s.start(t.Context(), s.prepare(spec, diagnostic, scanDestination{}, "").ID); err != errScanBusy {
					t.Fatalf("se esperaba un escaneo activo: %v", err)
				}
				if s.stop("otro escaneo") || !s.stop(id) {
					t.Fatal("identificador de cancelación no comprobado")
				}
			}
			awaitScan(t, &s)
			if job := s.current(); job.State != test.finalState || job.Active() {
				t.Fatalf("estado final inesperado: %+v", job)
			}
			job, err := store.scanRun(t.Context(), id)
			if err != nil || job.State != test.finalState || !job.HasPartialXML || job.FinishedAt.IsZero() {
				t.Fatalf("el estado final no se guardó: %+v (%v)", job, err)
			}
			if saved, err := store.partialScanXML(t.Context(), id); err != nil || !bytes.Equal(saved, partial) {
				t.Fatalf("no se conservó el XML parcial: %q (%v)", saved, err)
			}
			if test.fail && job.Message != "error simulado de Nmap" {
				t.Fatalf("el diagnóstico no se conservó: %q", job.Message)
			}
			call := localTestHandler(newApp(store, "127.0.0.1:8080"))
			assertResponse(t, call(http.MethodGet, "/escaneos/"+id+"/xml-parcial", nil).Result(), http.StatusOK, string(partial))
			zipRoute := "/escaneos/" + id + "/evidencias.zip"
			response := call(http.MethodGet, zipRoute, nil)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/zip" {
				t.Fatalf("descarga ZIP inesperada: %d %s", response.Code, response.Body)
			}
			files := readTestZip(t, response.Body.Bytes())
			var summary scanRunSummary
			if err := json.Unmarshal(files["ejecucion.json"], &summary); err != nil {
				t.Fatal(err)
			}
			if summary.SchemaVersion != 1 || summary.ID != id || summary.State != test.finalState ||
				summary.Target != "127.0.0.1" || len(summary.TCPPorts) != 1 || summary.TCPPorts[0] != 80 ||
				summary.FinishedAt.IsZero() || summary.Message != job.Message ||
				summary.PartialXMLFile != "nmap/resultado-parcial.xml" || !bytes.Equal(files[summary.PartialXMLFile], partial) {
				t.Fatalf("resumen o XML parcial inesperado: %+v", summary)
			}
			if summary.Invocation == nil || !slices.Equal(summary.Invocation.Args, spec.nmapArgs()) || summary.Invocation.ConfirmedAt.IsZero() {
				t.Fatalf("invocación incompleta exportada: %+v", summary.Invocation)
			}
			manifest := string(files["hashes.sha256"])
			for name, data := range files {
				if name != "hashes.sha256" && !strings.Contains(manifest, sha256Hex(data)+"  "+name+"\n") {
					t.Errorf("falta la huella de %s", name)
				}
			}
			if test.fail {
				assertResponse(t, call(http.MethodGet, "/escaneos/"+id, nil).Result(), http.StatusOK,
					"<dt>Código de salida de Nmap</dt><dd>1</dd>", "&lt;nmap&gt; advertencia", "primeros 2 KiB")
				if len(files) != 4 || summary.ExitCode == nil || *summary.ExitCode != 1 || !summary.DiagnosticTruncated ||
					summary.DiagnosticFile != "nmap/diagnostico.txt" || string(files[summary.DiagnosticFile]) != "<nmap> advertencia\n" {
					t.Errorf("el ZIP perdió el diagnóstico: %+v", summary)
				}
				guest := httptest.NewRecorder()
				newApp(store, "127.0.0.1:8080").handler().ServeHTTP(guest,
					httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+zipRoute, nil))
				assertResponse(t, guest.Result(), http.StatusUnauthorized)
			} else {
				if len(files) != 3 || summary.ExitCode != nil || summary.DiagnosticFile != "" {
					t.Errorf("el ZIP incluye un diagnóstico inexistente: %+v", summary)
				}
				body := assertResponse(t, call(http.MethodGet, "/escaneos/"+id, nil).Result(), http.StatusOK)
				if strings.Contains(body, "Código de salida de Nmap") {
					t.Fatal("se mostró un código de salida que no estaba disponible")
				}
			}
			if _, err := s.start(t.Context(), s.prepare(spec, diagnostic, scanDestination{}, "").ID); err != nil {
				t.Fatalf("el escaneo anterior no liberó el turno: %v", err)
			}
		})
	}
}

func awaitScan(t *testing.T, s *scanner) {
	t.Helper()
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("el escaneo no terminó")
	}
}

// Simula dos fallos de escritura sin ocupar espacio en el disco del usuario.
func TestScanFinishesWhenEvidenceCannotBeWritten(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, blocked string
		stateSaved    bool
	}{
		{"permite guardar los metadatos", "NEW.partial_xml IS NOT NULL", true},
		{"rechaza toda escritura del resultado", "NEW.finished_at IS NOT NULL", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			store, err := openHistory(ctx, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer store.db.Close()
			_, err = store.db.ExecContext(ctx, `CREATE TRIGGER reject_result BEFORE UPDATE ON scan_runs
				WHEN `+test.blocked+` BEGIN SELECT RAISE(ABORT, 'fallo de escritura simulado'); END`)
			if err != nil {
				t.Fatal(err)
			}

			a := newApp(store, "127.0.0.1:8080")
			defer a.scanner.shutdown()
			a.scanner.resolve = func() (string, error) { return "nmap de prueba", nil }
			a.scanner.probeVersion = writeFixtureVersion
			a.scanner.run = func(context.Context, string, []string) ([]byte, scanDiagnostic, error) {
				return []byte("<nmaprun>"), scanDiagnostic{Output: "diagnóstico de prueba"}, errors.New("salida incompleta")
			}
			call := localTestHandler(a)
			form := url.Values{"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "ports": {"443"}}
			assertResponse(t, call(http.MethodPost, "/escaneos/revisar", form).Result(), http.StatusOK)
			form.Set("review", a.scanner.review.ID)
			form.Set("authorized", "yes")
			response := call(http.MethodPost, "/escaneos/iniciar", form)
			assertResponse(t, response.Result(), http.StatusSeeOther)
			route := response.Header().Get("Location")
			awaitScan(t, a.scanner)

			job := a.scanner.current()
			saved, err := store.scanRun(ctx, job.ID)
			if err != nil {
				t.Fatal(err)
			}
			body := assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK,
				"Escaneo fallido", "No se pudo guardar el XML disponible")
			if job.HasPartialXML || saved.HasPartialXML || strings.Contains(body, route+"/xml-parcial") {
				t.Fatal("se anunció un XML parcial que no se guardó")
			}
			if !strings.Contains(body, "Descargar evidencias de esta sesión") {
				t.Fatal("no se ofreció descargar la evidencia temporal")
			}
			sessionArchive := call(http.MethodGet, route+"/evidencias.zip", nil)
			assertResponse(t, sessionArchive.Result(), http.StatusOK)
			sessionFiles := readTestZip(t, sessionArchive.Body.Bytes())
			var sessionSummary scanRunSummary
			if err := json.Unmarshal(sessionFiles[runSummaryName], &sessionSummary); err != nil {
				t.Fatal(err)
			}
			if !sessionSummary.SessionXML || sessionSummary.ResultNotSaved == test.stateSaved ||
				string(sessionFiles[partialXMLName]) != "<nmaprun>" || sessionSummary.PartialXMLSHA256 != sha256Hex([]byte("<nmaprun>")) ||
				string(sessionFiles[diagnosticName]) != "diagnóstico de prueba\n" {
				t.Fatalf("datos del ZIP de sesión inesperados: %+v", sessionSummary)
			}
			if test.stateSaved {
				if saved.State != "fallido" || saved.Diagnostic.Output != "diagnóstico de prueba" || saved.FinishedAt.IsZero() {
					t.Fatalf("resultado guardado: %+v", saved)
				}
				restarted := localTestHandler(newApp(store, a.host))
				assertResponse(t, restarted(http.MethodGet, route, nil).Result(), http.StatusOK,
					"Escaneo fallido", "No se pudo guardar el XML disponible", "Descargar evidencias ZIP")
				archive := restarted(http.MethodGet, route+"/evidencias.zip", nil)
				if archive.Code != http.StatusOK {
					t.Fatalf("exportación de evidencias: %d", archive.Code)
				}
				files := readTestZip(t, archive.Body.Bytes())
				if len(files[partialXMLName]) != 0 || string(files[diagnosticName]) != "diagnóstico de prueba\n" {
					t.Fatalf("evidencias inesperadas: %v", files)
				}
				return
			}

			if saved.State != "en curso" || !strings.Contains(body, "No se pudo guardar el estado en el historial") ||
				strings.Contains(body, route+"/eliminar") {
				t.Fatal("la vista debe indicar la escritura fallida y reservar las acciones al ZIP de sesión")
			}
			if _, err := store.db.ExecContext(ctx, `DROP TRIGGER reject_result`); err != nil {
				t.Fatal(err)
			}
			if err := store.recoverScansOnStartup(ctx); err != nil {
				t.Fatal(err)
			}
			restarted := localTestHandler(newApp(store, a.host))
			assertResponse(t, restarted(http.MethodGet, route, nil).Result(), http.StatusOK,
				"Escaneo interrumpido", "antes de registrar el resultado")
		})
	}
}

func TestFullHistoryPreservesScanEvidenceAndExplainsImportFailure(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	if _, err := store.db.ExecContext(ctx, "PRAGMA max_page_count = 1"); err != nil {
		t.Fatal(err)
	}
	xml := append(bytes.Clone(exampleXML), bytes.Repeat([]byte("\n"), 192<<10)...)
	a := newApp(store, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.run = func(context.Context, string, []string) ([]byte, scanDiagnostic, error) {
		return xml, scanDiagnostic{}, nil
	}
	importResponse := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "http://"+a.host+"/importar", nil)
	a.saveImport(importResponse, request, "Inventario de prueba", xml)
	assertResponse(t, importResponse.Result(), http.StatusInsufficientStorage, historyWriteSpaceMessage)

	call := localTestHandler(a)
	form := url.Values{"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "ports": {"443"}}
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", form).Result(), http.StatusOK)
	start := url.Values{"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"}}
	response := call(http.MethodPost, "/escaneos/iniciar", start)
	assertResponse(t, response.Result(), http.StatusSeeOther)
	awaitScan(t, a.scanner)
	job := a.scanner.current()
	if job.State != "fallido" || job.ResultNotSaved || !bytes.Equal(job.SessionXML, xml) ||
		strings.Count(job.Message, historyWriteSpaceMessage) != 1 {
		t.Fatalf("estado de escaneo con historial lleno: %s (%s)", job.State, job.Message)
	}
	saved, err := store.scanRun(ctx, job.ID)
	if err != nil || saved.State != "fallido" || !strings.Contains(saved.Message, historyWriteSpaceMessage) || saved.HasPartialXML {
		t.Fatalf("el historial perdió el motivo del fallo: %+v (%v)", saved, err)
	}
	route := response.Header().Get("Location")
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK,
		historyWriteSpaceMessage, "Descargar evidencias de esta sesión")
}

func TestLoadRecordedScanRequiresFreshReviewAndPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.certificateSource = func(string) (certificateInstallation, error) { return certificateInstallation{}, errCertificateScript }
	a.scanner.run = func(context.Context, string, []string) ([]byte, scanDiagnostic, error) {
		t.Error("se inició un escaneo antes de confirmar")
		return nil, scanDiagnostic{}, nil
	}

	spec, err := parseScan("127.0.0.1", "8443,443")
	if err != nil {
		t.Fatal(err)
	}
	spec.ProfileName, spec.ReadGreeting, spec.ReadCertificate = "Perfil anterior", true, true
	start := time.Now().UTC()
	job := scanJob{ID: "previo", Spec: spec, State: "en curso", StartedAt: start,
		Invocation: &scanInvocation{TargetName: "anterior.example.test", TimeoutSeconds: 21}}
	if err := store.beginScan(ctx, job, ""); err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	const route = "/escaneos/previo/configuracion"
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusConflict, "cuando termine")
	job.State, job.FinishedAt = "cancelado", start
	if err := store.finishScan(ctx, job, nil); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodGet, "/escaneos/previo", nil).Result(), http.StatusOK, "Cargar configuración", route)
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK,
		"/escaneos/previo", `value="127.0.0.1"`, `value="8443,443"`, `value="21"`, `certificate-hint" checked`, errCertificateScript.Error())
	if a.scanner.review.ID != "" || a.scanner.current().ID != "" {
		t.Fatal("cargar el borrador emitió una revisión o inició una ejecución")
	}

	form := url.Values{"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "ports": {"8443,443"},
		"timeout_seconds": {"21"}, "read_greeting": {"yes"}, "read_certificate": {"yes"}}
	if err := store.saveScanPolicy(ctx, "::1"); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", form).Result(), http.StatusUnprocessableEntity, errScanPolicyTarget.Error())
	if err := store.saveScanPolicy(ctx, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", form).Result(), http.StatusUnprocessableEntity,
		"desactivar la opción", `certificate-hint" checked`)
	form.Del("read_certificate")
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", form).Result(), http.StatusOK,
		"Revisar escaneo", "-p 8443,443", "21 segundos")
	if a.scanner.review.ID == "" || a.scanner.current().ID != "" {
		t.Fatal("la revisión no debe iniciar una nueva ejecución")
	}
}

func TestProfileDurationIsValidatedAndPinnedAtReview(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	limits := make(chan time.Duration, 1)
	a.scanner.run = func(run context.Context, _ string, args []string) ([]byte, scanDiagnostic, error) {
		deadline, exists := run.Deadline()
		if !exists || !slices.Contains(args, "40s") {
			t.Errorf("parámetros incorrectos: %v", args)
		}
		limits <- time.Until(deadline)
		return exampleXML, scanDiagnostic{}, nil
	}
	call := localTestHandler(a)
	profile := url.Values{"csrf": {a.csrfKey}, "name": {"Web"}, "ports": {"443"}, "timeout_seconds": {"25"}, "revision": {"1"}}
	assertResponse(t, call(http.MethodPost, "/perfiles/web/editar", profile).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, "/perfiles/web/duplicar", nil).Result(), http.StatusOK,
		`value="25" placeholder="60"`)
	input := url.Values{"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "ports": {"443"}, "timeout_seconds": {"61"}}
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusUnprocessableEntity, "entre 5 y 60")
	input.Set("profile", "web")
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK,
		"<dt>Límite</dt><dd>25 segundos</dd>", "--host-timeout 40s")
	review := a.scanner.review.ID
	profile.Set("timeout_seconds", "10")
	profile.Set("name", "Web actual")
	profile.Set("revision", "2")
	assertResponse(t, call(http.MethodPost, "/perfiles/web/editar", profile).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", url.Values{
		"csrf": {a.csrfKey}, "review": {review}, "authorized": {"yes"}, "timeout_seconds": {"5"},
	}).Result(), http.StatusSeeOther)
	awaitScan(t, a.scanner)
	select {
	case remaining := <-limits:
		if remaining <= 23*time.Second || remaining > 25*time.Second {
			t.Errorf("límite aplicado inesperado: %v", remaining)
		}
	default:
		t.Fatal("no se inició la ejecución")
	}
	job := a.scanner.current()
	saved, err := history.scanRun(ctx, job.ID)
	if err != nil || saved.Invocation == nil || saved.Invocation.TimeoutSeconds != 25 ||
		saved.Invocation.ProfileID != "web" || saved.Invocation.ProfileRevision != 2 || saved.Spec.ProfileName != "Web" {
		t.Fatalf("límite persistido: %+v (%v)", saved, err)
	}
	assertResponse(t, call(http.MethodPost, "/perfiles/web/eliminar", url.Values{"csrf": {a.csrfKey}, "revision": {"3"}}).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, "/escaneos?perfil=web", nil).Result(), http.StatusOK,
		"1 de 1 ejecuciones", saved.ID)
	assertResponse(t, call(http.MethodGet, "/escaneos?perfil=web+actual", nil).Result(), http.StatusOK,
		"0 de 1 ejecuciones")
}
