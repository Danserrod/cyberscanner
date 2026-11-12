package main

import (
	"database/sql"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestRecoverScansAfterPreviousInstanceStops(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	first, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.db.Close()
	lock, err := first.lockScan()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	job := scanJob{ID: "scan-pendiente", Spec: spec, State: "en curso", StartedAt: time.Now().UTC()}
	if err := first.beginScan(ctx, job); err != nil {
		t.Fatal(err)
	}
	second, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.db.Close()
	if competing, err := second.lockScan(); err != errScanBusy {
		if competing != nil {
			competing.Close()
		}
		t.Fatalf("otro proceso podría recuperar un escaneo activo: %v", err)
	}
	if err := second.recoverScansOnStartup(ctx); err != nil {
		t.Fatal(err)
	}
	if stored, err := second.scanRun(ctx, job.ID); err != nil || stored.State != "en curso" {
		t.Fatalf("la recuperación alteró una ejecución activa: %+v (%v)", stored, err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.recoverScansOnStartup(ctx); err != nil {
		t.Fatal(err)
	}
	stored, err := second.scanRun(ctx, job.ID)
	if err != nil || stored.State != "interrumpido" || stored.FinishedAt.IsZero() || stored.ReportID != "" {
		t.Fatalf("recuperación inesperada: %+v (%v)", stored, err)
	}
	a := newApp(second, "127.0.0.1:8080")
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/escaneos", nil).Result(), http.StatusOK, "interrumpido", "127.0.0.1", job.ID)
	assertResponse(t, call(http.MethodGet, "/escaneos/"+job.ID, nil).Result(), http.StatusOK,
		"Escaneo interrumpido", "La aplicación se cerró antes de registrar el resultado")
}

func TestReportSaveRollsBackWithoutMatchingScan(t *testing.T) {
	t.Parallel()
	store, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	job := scanJob{ID: "sin-registro", Spec: spec, State: "completado", FinishedAt: time.Now().UTC()}
	if _, err := a.persistReport(t.Context(), "Nmap · 127.0.0.1", exampleXML, &job); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("se esperaba que fallara la actualización de la ejecución: %v", err)
	}
	if entries, err := store.list(t.Context()); err != nil || len(entries) != 0 {
		t.Fatalf("quedó un informe sin ejecución: %+v (%v)", entries, err)
	}
}
