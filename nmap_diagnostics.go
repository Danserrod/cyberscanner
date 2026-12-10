package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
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
	ExecutableSHA256        string
	Available               bool
}

type nmapVersionProbe func(context.Context, *exec.Cmd) (string, error)

func checkNmap(ctx context.Context, resolve func() (string, error), run nmapVersionProbe) nmapDiagnostic {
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
	fingerprint, err := run(probeCtx, cmd)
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
		result.ExecutableSHA256 = fingerprint
		result.Available = true
	}
	return result
}

func probeInstalledNmap(ctx context.Context, cmd *exec.Cmd) (string, error) {
	before, err := nmapExecutableFingerprint(ctx, cmd.Path)
	if err != nil {
		return "", fmt.Errorf("comprobar la huella de Nmap: %w", err)
	}
	if err := runNmapProcess(cmd); err != nil {
		return "", err
	}
	after, err := nmapExecutableFingerprint(ctx, cmd.Path)
	if err != nil || after != before {
		return "", errors.New("El ejecutable de Nmap cambió durante el diagnóstico. Vuelve a comprobarlo.")
	}
	return before, nil
}

func nmapExecutableFingerprint(ctx context.Context, path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("El ejecutable de Nmap debe ser un archivo regular.")
	}
	stop := context.AfterFunc(ctx, func() { file.Close() })
	defer stop()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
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
	installGuide := "https://nmap.org/book/inst-linux.html"
	if runtime.GOOS == "windows" {
		installGuide = "https://nmap.org/book/inst-windows.html"
	}
	view := struct {
		nmapDiagnostic
		CertificateIssue string
		InstallGuide     string
	}{result, a.scanner.certificateIssue(result), installGuide}
	renderPage(w, http.StatusOK, "diagnostics.html", view)
}
