package main

import (
	"bytes"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHistoryBackupOpensInSeparateDirectory(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	profile := scanProfile{ID: "web", Name: "Perfil de copia", Ports: "22,443"}
	if err := store.saveProfile(ctx, profile); err != nil {
		t.Fatal(err)
	}
	spec, err := parseScan("127.0.0.1", profile.Ports)
	if err != nil {
		t.Fatal(err)
	}
	spec.ProfileName = profile.Name
	job := scanJob{ID: "ejecucion-copia", Spec: spec, State: "en curso", StartedAt: time.Now().UTC()}
	if err := store.beginScan(ctx, job); err != nil {
		t.Fatal(err)
	}
	job.State, job.Message, job.FinishedAt = "cancelado", "Fin de prueba", job.StartedAt.Add(time.Second)
	partial := []byte("<nmaprun>")
	job.Diagnostic.Output = "Diagnóstico ficticio"
	if err := store.finishScan(ctx, job, partial); err != nil {
		t.Fatal(err)
	}
	reportID, err := a.persistReport(ctx, "Inventario de prueba", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}

	const route = "/historial/copia"
	guest := httptest.NewRecorder()
	a.handler().ServeHTTP(guest, httptest.NewRequest(http.MethodPost, "http://"+a.host+route, nil))
	assertResponse(t, guest.Result(), http.StatusUnauthorized)
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/", nil).Result(), http.StatusOK, route)
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK,
		"Descargar copia del historial", "Abrir una copia", "-data-dir")
	assertResponse(t, call(http.MethodPost, route, nil).Result(), http.StatusForbidden)

	response := call(http.MethodPost, route, url.Values{"csrf": {a.csrfKey}})
	if response.Code != http.StatusOK {
		t.Fatalf("descarga de copia: %d %s", response.Code, response.Body)
	}
	disposition, params, err := mime.ParseMediaType(response.Header().Get("Content-Disposition"))
	if err != nil || disposition != "attachment" || !strings.HasPrefix(params["filename"], "CyberScanner-historial-") ||
		!strings.HasSuffix(params["filename"], ".db") {
		t.Fatalf("cabecera de descarga inesperada: %v (%v)", response.Header(), err)
	}
	root := t.TempDir()
	backup := filepath.Join(root, "copia con espacios.db")
	dir := filepath.Join(root, "historial recuperado")
	if err := os.WriteFile(backup, response.Body.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreHistory(ctx, backup, dir); err != nil {
		t.Fatal(err)
	}
	copied, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer copied.db.Close()
	if original, err := copied.original(ctx, reportID); err != nil || !bytes.Equal(original, exampleXML) {
		t.Fatalf("se perdió el informe o el XML al abrir la copia: %v", err)
	}
	if got, err := copied.profile(ctx, profile.ID); err != nil || got != profile {
		t.Fatalf("perfil recuperado: %+v (%v)", got, err)
	}
	if got, err := copied.scanRun(ctx, job.ID); err != nil || got.State != job.State || got.Diagnostic.Output != job.Diagnostic.Output {
		t.Fatalf("ejecución recuperada: %+v (%v)", got, err)
	}
	if got, err := copied.partialScanXML(ctx, job.ID); err != nil || !bytes.Equal(got, partial) {
		t.Fatalf("salida parcial recuperada: %q (%v)", got, err)
	}
	if err := copied.deleteReport(ctx, reportID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.entry(ctx, reportID); err != nil {
		t.Fatalf("un cambio en la copia afectó al historial original: %v", err)
	}
	if err := restoreHistory(ctx, backup, dir); err == nil {
		t.Fatal("se aceptó sobrescribir la carpeta recuperada")
	}
	if _, err := copied.original(ctx, reportID); err == nil {
		t.Fatal("se sobrescribió el historial recuperado")
	}
}

func TestHistoryRestoreRejectsInvalidBackups(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	from := filepath.Join(root, "invalido.db")
	dest := filepath.Join(root, "recuperado")
	if err := os.WriteFile(from, []byte("no es una base SQLite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := restoreHistory(ctx, from, dest); err == nil {
		t.Fatal("se aceptó un archivo que no es SQLite")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("la recuperación fallida dejó un destino: %v", err)
	}
	source, err := openHistory(ctx, filepath.Join(root, "origen"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.db.ExecContext(ctx, `CREATE VIEW vista_inesperada AS SELECT id FROM imports`); err != nil {
		source.db.Close()
		t.Fatal(err)
	}
	if err := source.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := restoreHistory(ctx, source.path, dest); err == nil || !strings.Contains(err.Error(), "tablas de una copia") {
		t.Fatalf("se esperaba rechazar el esquema inesperado: %v", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("la recuperación fallida dejó un destino: %v", err)
	}
}
