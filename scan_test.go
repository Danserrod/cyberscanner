package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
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
	if _, err := parseScan("::1", "65535"); err != nil {
		t.Fatalf("se rechazó IPv6 de bucle local: %v", err)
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
	started := make(chan scanSpec, 1)
	a.scanner.run = func(_ context.Context, _ string, spec scanSpec) ([]byte, error) {
		started <- spec
		return []byte(`<nmaprun scanner="nmap" version="demo"><host><status state="up" reason="user-set"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><extraports state="closed" count="2"/></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`), nil
	}
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/escaneos/nuevo", nil).Result(), http.StatusOK, "Dirección IP", "Puertos TCP")
	review := call(http.MethodPost, "/escaneos/revisar", url.Values{
		"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "ports": {"80, 443"},
	})
	markup := assertResponse(t, review.Result(), http.StatusOK, "Revisar escaneo", "80,443", "127.0.0.1")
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
	response := call(http.MethodPost, "/escaneos/iniciar", form)
	assertResponse(t, response.Result(), http.StatusSeeOther)
	route := response.Header().Get("Location")
	awaitScan(t, a.scanner)
	select {
	case spec := <-started:
		if spec.Target.String() != "127.0.0.1" || spec.Ports != "80,443" {
			t.Fatalf("se aplicó un alcance distinto del revisado: %+v", spec)
		}
	default:
		t.Fatal("no arrancó el escaneo")
	}
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", form).Result(), http.StatusConflict, "revisión ha caducado")
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK, "Escaneo completado", "Abrir informe")
	assertResponse(t, call(http.MethodGet, route+"/estado", nil).Result(), http.StatusOK, "completado")
	job := a.scanner.current()
	assertResponse(t, call(http.MethodGet, "/informes/"+job.ReportID, nil).Result(), http.StatusOK,
		"IP revisada", "80,443", "Nmap agrupó 2 puertos", "Objetivo indicado")
	assertResponse(t, call(http.MethodGet, "/", nil).Result(), http.StatusOK, "Nmap · 127.0.0.1", job.ReportID)
	assertResponse(t, call(http.MethodGet, "/escaneos", nil).Result(), http.StatusOK, "completado", job.ID, job.ReportID)
	restarted := newApp(history, a.host)
	assertResponse(t, localTestHandler(restarted)(http.MethodGet, route, nil).Result(), http.StatusOK, "Escaneo completado", "Abrir informe")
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
		{name: "cancelación", finalState: "cancelado", timeout: time.Second, cancel: true},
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
				store:   store,
				timeout: test.timeout,
				resolve: func() (string, error) { return "nmap de prueba", nil },
				run: func(ctx context.Context, _ string, _ scanSpec) ([]byte, error) {
					if test.fail {
						return partial, errors.New("error simulado de Nmap")
					}
					<-ctx.Done()
					return partial, ctx.Err()
				},
			}
			defer s.shutdown()
			spec, err := parseScan("127.0.0.1", "80")
			if err != nil {
				t.Fatal(err)
			}
			id, err := s.start(t.Context(), s.prepare(spec).ID)
			if err != nil {
				t.Fatal(err)
			}
			if test.cancel {
				if _, err := s.start(t.Context(), s.prepare(spec).ID); err != errScanBusy {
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
			if _, err := s.start(t.Context(), s.prepare(spec).ID); err != nil {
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
