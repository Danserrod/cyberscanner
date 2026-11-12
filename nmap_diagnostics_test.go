package main

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"slices"
	"testing"
	"time"
)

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
