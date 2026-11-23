package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type interruptedHistoryInput struct {
	cancel context.CancelFunc
	reads  int
}

func (input *interruptedHistoryInput) Read(data []byte) (int, error) {
	input.reads++
	input.cancel()
	return copy(data, "SQLite format 3"), nil
}

func TestHistoryRestoreCancellationRemovesOnlyThePendingDestination(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	original := filepath.Join(root, "historial existente")
	if err := os.Mkdir(original, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	input := &interruptedHistoryInput{cancel: cancel}
	destination := filepath.Join(root, "recuperación cancelada")
	if err := restoreHistoryFromReader(ctx, input, destination); !errors.Is(err, context.Canceled) {
		t.Fatalf("la recuperación no informó la cancelación: %v", err)
	}
	if input.reads != 1 {
		t.Fatalf("se continuó leyendo después de cancelar: %d lecturas", input.reads)
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("quedó un destino de recuperación pendiente: %v", err)
	}
	if info, err := os.Stat(original); err != nil || !info.IsDir() {
		t.Fatalf("la cancelación afectó a otra carpeta: %v", err)
	}
}

func TestBackupDistinguishesAFullStorageVolume(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	// Un límite de páginas en esta base de prueba produce SQLITE_FULL sin llenar el disco.
	if _, err := store.db.ExecContext(ctx, "CREATE TABLE espacio_prueba (contenido BLOB); PRAGMA max_page_count = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err = store.db.ExecContext(ctx, "INSERT INTO espacio_prueba VALUES (zeroblob(1048576))"); !historyStorageFull(err) {
		t.Fatalf("se esperaba el error de almacenamiento lleno de SQLite: %v", err)
	}
	wrapped := fmt.Errorf("guardar copia: %w", err)
	a := newApp(store, "127.0.0.1:8080")
	r := httptest.NewRequest(http.MethodPost, "http://"+a.host+"/historial/copia", nil)
	download := httptest.NewRecorder()
	a.backupWriteError(download, r, wrapped)
	assertResponse(t, download.Result(), http.StatusInsufficientStorage, "volumen de la carpeta temporal")
	recovery := httptest.NewRecorder()
	a.recoveryResult(recovery, r, wrapped)
	assertResponse(t, recovery.Result(), http.StatusInsufficientStorage, recoveryStorageFullMessage)
	if historyStorageFull(errors.New("fallo de escritura")) {
		t.Fatal("un error de escritura genérico se confundió con almacenamiento lleno")
	}
}

func TestHistoryBackupOpensInSeparateDirectory(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	profile := scanProfile{ID: "web", Revision: 1, Name: "Perfil de copia", Ports: "22,443", ReadGreeting: true, ReadCertificate: true, TimeoutSeconds: 25}
	if err := store.saveProfile(ctx, profile); err != nil {
		t.Fatal(err)
	}
	profile, err = store.profile(ctx, profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := parseScan("127.0.0.1", profile.Ports)
	if err != nil {
		t.Fatal(err)
	}
	spec.ProfileName, spec.ReadGreeting, spec.ReadCertificate = profile.Name, profile.ReadGreeting, profile.ReadCertificate
	spec.certificateDataDir = filepath.Join(filepath.Dir(store.path), "Ruta de Nmap")
	started := time.Now().UTC()
	job := scanJob{ID: "ejecucion-copia", Spec: spec, State: "en curso", StartedAt: started,
		Invocation: &scanInvocation{Args: spec.nmapArgs(), ConfirmedAt: started, Platform: "windows/amd64", TimeoutSeconds: profile.TimeoutSeconds}}
	if err := store.beginScan(ctx, job, ""); err != nil {
		t.Fatal(err)
	}
	job.State, job.Message, job.FinishedAt = "cancelado", "Fin de prueba", job.StartedAt.Add(time.Second)
	partial := []byte("<nmaprun>")
	job.Diagnostic.Output = "Diagnóstico ficticio"
	if err := store.finishScan(ctx, job, partial); err != nil {
		t.Fatal(err)
	}
	if err := store.saveScanPolicy(ctx, "127.0.0.1\n::1"); err != nil {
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
	page := assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK,
		"Descargar copia del historial", "Abrir una copia", "-data-dir", "Uso del historial actual", "/?orden=tamano#historial",
		"<dt>Espacio disponible en el volumen</dt><dd>",
		"<dt>XML parciales</dt><dd>"+formatByteSize(int64(len(partial)))+"</dd>",
		"<dt>Diagnósticos</dt><dd>"+formatByteSize(int64(len(job.Diagnostic.Output)))+"</dd>")
	if strings.Contains(page, "<dt>Espacio disponible en el volumen</dt><dd>No disponible</dd>") {
		t.Fatal("no se pudo consultar el volumen del historial de prueba")
	}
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
	if got, err := copied.scanPolicy(ctx); err != nil || got != "127.0.0.1\n::1" {
		t.Fatalf("alcance recuperado: %q (%v)", got, err)
	}
	if got, err := copied.profile(ctx, profile.ID); err != nil || got != profile {
		t.Fatalf("perfil recuperado: %+v (%v)", got, err)
	}
	if got, err := copied.scanRun(ctx, job.ID); err != nil || got.State != job.State || !got.Spec.ReadGreeting || !got.Spec.ReadCertificate || got.Diagnostic.Output != job.Diagnostic.Output || got.PartialXMLSHA256 != sha256Hex(partial) {
		t.Fatalf("ejecución recuperada: %+v (%v)", got, err)
	} else if got.Invocation == nil || !slices.Equal(job.Invocation.Args, got.Invocation.Args) ||
		!got.Invocation.ConfirmedAt.Equal(job.Invocation.ConfirmedAt) || got.Invocation.Platform != job.Invocation.Platform || got.Invocation.TimeoutSeconds != profile.TimeoutSeconds {
		t.Fatalf("invocación recuperada: %+v", got.Invocation)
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
	if err := copied.deleteScanRun(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	copiedCall := localTestHandler(newApp(copied, "127.0.0.1:8080"))
	assertResponse(t, copiedCall(http.MethodGet, route, nil).Result(), http.StatusOK,
		"<dt>HTML y XML de informes</dt><dd>0 B</dd>", "<dt>XML parciales</dt><dd>0 B</dd>", "<dt>Diagnósticos</dt><dd>0 B</dd>")
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK,
		"<dt>XML parciales</dt><dd>"+formatByteSize(int64(len(partial)))+"</dd>")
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
	if err := restoreHistory(ctx, source.path, dest); err == nil || !strings.Contains(err.Error(), errHistoryObjects.Error()) {
		t.Fatalf("se esperaba rechazar el esquema inesperado: %v", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("la recuperación fallida dejó un destino: %v", err)
	}
}

func TestRestoreBackupsFromEarlierSchemas(t *testing.T) {
	for _, schema := range []int{6, 7, 8, 9, 10, 11, 12, 13, 14} {
		t.Run(fmt.Sprint(schema), func(t *testing.T) {
			ctx, root := t.Context(), t.TempDir()
			source, err := openHistory(ctx, filepath.Join(root, "original"))
			if err != nil {
				t.Fatal(err)
			}
			defer source.db.Close()
			profile := scanProfile{ID: "web", Revision: 1, Name: "Perfil anterior", Ports: "443", ReadGreeting: schema >= 8, ReadCertificate: schema >= 9}
			if err := source.saveProfile(ctx, profile); err != nil {
				t.Fatal(err)
			}
			spec, err := parseScan("127.0.0.1", profile.Ports)
			if err != nil {
				t.Fatal(err)
			}
			spec.ProfileName, spec.ReadGreeting, spec.ReadCertificate = profile.Name, profile.ReadGreeting, profile.ReadCertificate
			job := scanJob{ID: "ejecucion-anterior", Spec: spec, StartedAt: time.Now().UTC(), State: "en curso"}
			if err := source.beginScan(ctx, job, ""); err != nil {
				t.Fatal(err)
			}
			if schema == 14 {
				profile, err = source.profile(ctx, profile.ID)
				if err != nil || profile.ModifiedAt.IsZero() {
					t.Fatalf("perfil del esquema 14: %+v (%v)", profile, err)
				}
			}
			dropHistoryIndexes(t, source.db)
			var changes string
			if schema < 14 {
				changes = `ALTER TABLE scan_profiles DROP COLUMN edit_revision; ALTER TABLE scan_profiles DROP COLUMN modified_at;`
			}
			if schema < 13 {
				changes += `ALTER TABLE scan_runs DROP COLUMN partial_xml_sha256;`
			}
			if schema < 12 {
				changes += `DROP TABLE scan_settings;`
			}
			if schema < 11 {
				changes += `ALTER TABLE scan_profiles DROP COLUMN timeout_seconds;`
			}
			if schema < 10 {
				changes += `ALTER TABLE scan_runs DROP COLUMN invocation;`
			}
			if schema < 9 {
				changes += `ALTER TABLE scan_profiles DROP COLUMN read_certificate;
					ALTER TABLE scan_runs DROP COLUMN read_certificate;`
			}
			if schema < 8 {
				changes += `ALTER TABLE imports DROP COLUMN greeting_services;
					ALTER TABLE scan_profiles DROP COLUMN read_greeting;
					ALTER TABLE scan_runs DROP COLUMN read_greeting;`
			}
			if schema == 6 {
				changes += "ALTER TABLE imports DROP COLUMN observed_at;"
			}
			changes += fmt.Sprintf("PRAGMA user_version = %d", schema)
			if _, err := source.db.ExecContext(ctx, changes); err != nil {
				t.Fatal(err)
			}
			if err := source.db.Close(); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(root, "restored")
			if err := restoreHistory(ctx, source.path, dest); err != nil {
				t.Fatal(err)
			}
			restored, err := openHistory(ctx, dest)
			if err != nil {
				t.Fatal(err)
			}
			defer restored.db.Close()
			if got, err := restored.profile(ctx, profile.ID); err != nil || got != profile {
				t.Fatalf("perfil previo: %+v (%v)", got, err)
			}
			if got, err := restored.scanRun(ctx, job.ID); err != nil || got.Spec != spec || got.State != job.State || got.Invocation != nil {
				t.Fatalf("ejecución previa: %+v (%v)", got, err)
			}
		})
	}
}
