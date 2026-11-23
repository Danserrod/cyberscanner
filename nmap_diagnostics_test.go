package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeFixtureVersion(cmd *exec.Cmd) error {
	_, err := io.WriteString(cmd.Stdout, "Nmap version 7.991\nPlatform: fixture\n")
	return err
}

func TestNmapDiagnosticChecksVersionWithoutTargets(t *testing.T) {
	t.Parallel()
	result := checkNmap(t.Context(), func() (string, error) { return "nmap-fixture", nil }, func(cmd *exec.Cmd) error {
		if !slices.Equal(cmd.Args, []string{"nmap-fixture", "--version"}) {
			t.Fatalf("argumentos de diagnóstico inesperados: %v", cmd.Args)
		}
		_, err := io.WriteString(cmd.Stdout, "Nmap version 7.991 ( https://nmap.org )\r\nPlatform: i686-pc-windows-windows\r\n")
		return err
	})
	if !result.Available || result.Version != "7.991" || result.Platform != "i686-pc-windows-windows" || result.Path != "nmap-fixture" {
		t.Fatalf("diagnóstico inesperado: %+v", result)
	}
}

func TestNmapDiagnosticDistinguishesFailureModes(t *testing.T) {
	t.Parallel()
	missing := checkNmap(t.Context(), func() (string, error) { return "", errors.New("falta el ejecutable") }, func(*exec.Cmd) error {
		t.Fatal("se intentó ejecutar Nmap sin encontrarlo")
		return nil
	})
	if missing.Available || missing.Status != "Nmap no disponible" || missing.Detail != "falta el ejecutable" {
		t.Fatalf("diagnóstico inesperado: %+v", missing)
	}
	resolve := func() (string, error) { return "nmap-fixture", nil }
	failed := checkNmap(t.Context(), resolve, func(cmd *exec.Cmd) error {
		io.WriteString(cmd.Stderr, "error simulado")
		return errors.New("exit status 1")
	})
	if failed.Available || failed.Status != "No se pudo iniciar Nmap" || failed.Detail != "error simulado" {
		t.Fatalf("diagnóstico inesperado: %+v", failed)
	}
	unrecognized := checkNmap(t.Context(), resolve, func(*exec.Cmd) error { return nil })
	if unrecognized.Available || unrecognized.Status != "Respuesta de Nmap no reconocida" {
		t.Fatalf("diagnóstico inesperado: %+v", unrecognized)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	timedOut := checkNmap(ctx, resolve, func(*exec.Cmd) error { return context.DeadlineExceeded })
	if timedOut.Available || timedOut.Status != "Nmap tardó demasiado en responder" {
		t.Fatalf("diagnóstico inesperado: %+v", timedOut)
	}
}

func TestNmapVersionRequiredAndRecheckedBeforeScan(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.run = func(context.Context, string, []string) ([]byte, scanDiagnostic, error) {
		t.Error("se ejecutó un escaneo con una instalación sin aprobar")
		return nil, scanDiagnostic{}, nil
	}
	call := localTestHandler(a)
	input := url.Values{"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "ports": {"443"}}
	versionOutput := func(version string) func(*exec.Cmd) error {
		return func(cmd *exec.Cmd) error {
			_, err := io.WriteString(cmd.Stdout, "Nmap version "+version+"\nPlatform: fixture\n")
			return err
		}
	}
	a.scanner.probeVersion = versionOutput("7incorrecta")
	guide := "https://nmap.org/book/inst-" + runtime.GOOS + ".html"
	markup := assertResponse(t, call(http.MethodGet, "/diagnostico", nil).Result(), http.StatusOK,
		"Respuesta de Nmap no reconocida", "Opciones de inventario", "Requiere una instalación de Nmap", guide)
	if strings.Contains(markup, ">Nuevo escaneo</a>") {
		t.Fatal("el diagnóstico ofreció escanear con una instalación no disponible")
	}
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusServiceUnavailable, "Respuesta de Nmap no reconocida")
	if a.scanner.review.ID != "" {
		t.Fatal("se emitió una revisión para una salida no reconocida")
	}
	a.scanner.probeVersion = func(cmd *exec.Cmd) error {
		io.WriteString(cmd.Stderr, "  aviso de prueba <valor>\n")
		return writeFixtureVersion(cmd)
	}
	assertResponse(t, call(http.MethodGet, "/diagnostico", nil).Result(), http.StatusOK,
		"Avisos de Nmap", "aviso de prueba &lt;valor&gt;", "Versión de Nmap comprobada", ">Nuevo escaneo</a>")
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK, "<dt>Versión de Nmap</dt><dd>7.991</dd>")
	ticket := url.Values{"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"}}

	a.scanner.probeVersion = versionOutput("7.992")
	ticket.Del("authorized")
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusUnprocessableEntity,
		"Confirma que tienes permiso", `name="authorized" value="yes" type="checkbox" required`, `name="review" value="`+ticket.Get("review")+`"`)
	ticket.Set("authorized", "yes")
	mismatch := assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusConflict,
		errNmapReview.Error(), `name="target" type="text" value="127.0.0.1"`, `name="ports" type="text" value="443"`)
	if strings.Contains(mismatch, `name="authorized"`) {
		t.Fatal("el borrador reutilizó la confirmación de una instalación anterior")
	}
	a.scanner.probeVersion = versionOutput("7.991")
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusConflict, errReviewExpired.Error())
	if jobs, err := history.scanRuns(ctx, scanRunFilter{}, 1); err != nil || len(jobs.Jobs) != 0 {
		t.Fatalf("la revisión rechazada dejó ejecuciones: %v (%v)", jobs, err)
	}
}
