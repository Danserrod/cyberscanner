package main

import (
	"context"
	"errors"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

var nmapReleasePattern = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?([[:alpha:]+_-][[:alnum:].+_-]{0,24})?$`)

type nmapDiagnostic struct {
	Path, Version, Platform string
	Status, Detail, Warning string
	Available               bool
}

func checkNmap(ctx context.Context, resolve func() (string, error), run func(*exec.Cmd) error) nmapDiagnostic {
	path, err := resolve()
	if err != nil {
		return nmapDiagnostic{Status: "Nmap no disponible", Detail: err.Error()}
	}
	result := nmapDiagnostic{Path: path}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := nmapCommand(probeCtx, path, "--version")
	stdout := limitedScanBuffer{limit: 4096}
	stderr := limitedScanBuffer{limit: 2048}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = run(cmd)
	switch {
	case errors.Is(probeCtx.Err(), context.DeadlineExceeded):
		result.Status = "Nmap tardó demasiado en responder"
		result.Detail = "Comprueba si nmap --version responde en la terminal."
	case err != nil:
		result.Status = "No se pudo iniciar Nmap"
		result.Detail = strings.TrimSpace(stderr.data.String())
		if result.Detail == "" {
			result.Detail = err.Error()
		}
	default:
		result.Version, result.Platform = parseNmapVersion(stdout.data.String())
		if result.Version == "" {
			result.Status = "Respuesta de Nmap no reconocida"
			result.Detail = "Comprueba que la ruta corresponda al ejecutable de Nmap."
			return result
		}
		result.Status = "Nmap responde correctamente"
		result.Warning = strings.TrimSpace(stderr.data.String())
		result.Available = true
	}
	return result
}

func parseNmapVersion(output string) (version, platform string) {
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "Nmap version "); ok {
			if fields := strings.Fields(value); len(fields) != 0 && nmapReleasePattern.MatchString(fields[0]) {
				version = fields[0]
			}
		}
		if value, ok := strings.CutPrefix(line, "Platform:"); ok {
			platform = strings.TrimSpace(value)
		}
	}
	return version, platform
}

func (diagnostic nmapDiagnostic) Message() string {
	if diagnostic.Detail == "" {
		return diagnostic.Status + "."
	}
	return diagnostic.Status + ". " + diagnostic.Detail
}

func (s *scanner) diagnose(ctx context.Context) nmapDiagnostic {
	return checkNmap(ctx, s.resolve, s.probeVersion)
}

func (a *app) diagnoseNmap(w http.ResponseWriter, r *http.Request) {
	result := a.scanner.diagnose(r.Context())
	var executable string
	if result.Available {
		executable = result.Path
	}
	installGuide := "https://nmap.org/book/inst-linux.html"
	if runtime.GOOS == "windows" {
		installGuide = "https://nmap.org/book/inst-windows.html"
	}
	view := struct {
		nmapDiagnostic
		CertificateIssue string
		InstallGuide     string
	}{result, a.scanner.certificateIssue(executable), installGuide}
	renderPage(w, http.StatusOK, "diagnostics.html", view)
}
