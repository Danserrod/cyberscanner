package main

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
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
	if _, err := restoreHistoryFromReader(ctx, input, destination, restoreOptions{}); !errors.Is(err, context.Canceled) {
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

func TestBackupAndRestorePreserveFilesCreatedByAnotherOperation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	source := filepath.Join(t.TempDir(), "copia sintética")
	if _, err := createHistoryBackup(ctx, filepath.Dir(store.path), source); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(filepath.Join(source, historyFilename))
	if err != nil {
		t.Fatal(err)
	}
	foreign := []byte("archivo escrito por otra operación")
	for _, trial := range []struct {
		name, filename string
		save           func(string, func()) error
	}{
		{"restauración", historyFilename, func(destination string, competing func()) error {
			input := &recoveryTestInput{Reader: bytes.NewReader(backup), beforeRead: competing}
			_, err := restoreHistoryFromReader(ctx, input, destination, restoreOptions{originName: "copia.db"})
			return err
		}},
		{"copia con SQLite ocupado", historyFilename, func(destination string, competing func()) error {
			_, err := saveHistoryBackup(ctx, destination, func(pending string) error {
				competing()
				return os.WriteFile(pending, backup, 0o600)
			})
			return err
		}},
		{"copia con manifiesto ocupado", historyBackupManifest, func(destination string, competing func()) error {
			_, err := saveHistoryBackup(ctx, destination, func(pending string) error {
				competing()
				return os.WriteFile(pending, backup, 0o600)
			})
			return err
		}},
	} {
		t.Run(trial.name, func(t *testing.T) {
			destination := filepath.Join(t.TempDir(), "destino disputado")
			protected := filepath.Join(destination, trial.filename)
			err := trial.save(destination, func() {
				if err := os.WriteFile(protected, foreign, 0o600); err != nil {
					t.Fatal(err)
				}
			})
			if !errors.Is(err, os.ErrExist) {
				t.Fatalf("no se rechazó un destino ocupado: %v", err)
			}
			files, err := os.ReadDir(destination)
			if err != nil || len(files) != 1 || files[0].Name() != trial.filename {
				t.Fatalf("la operación dejó archivos propios o retiró el archivo ajeno: %v (%v)", files, err)
			}
			if got, err := os.ReadFile(protected); err != nil || !bytes.Equal(got, foreign) {
				t.Fatalf("el archivo de la otra operación cambió: %q (%v)", got, err)
			}
		})
	}
}

func TestInstallNewBackupFileAtLongPath(t *testing.T) {
	t.Parallel()
	part := strings.Repeat("a", 100)
	directory := filepath.Join(t.TempDir(), part, part, part)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(directory, "copia.pendiente")
	target := filepath.Join(directory, historyFilename)
	if err := os.WriteFile(pending, []byte("copia de prueba"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installNewBackupFile(pending, target); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "copia de prueba" {
		t.Fatalf("el archivo no quedó instalado en una ruta larga: %q (%v)", data, err)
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

func TestHistoryBackupZIPIncludesRestorableManifest(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	older, err := a.persistReport(ctx, "Inventario anterior al corte", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.persistReport(ctx, "Inventario reciente", exampleXML, nil); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -90)
	if _, err := store.db.ExecContext(ctx, "UPDATE imports SET imported_at = ? WHERE id = ?", cutoff.UnixMilli()-1, older); err != nil {
		t.Fatal(err)
	}
	preview, err := store.retentionPreview(ctx, retentionSelection{Cutoff: cutoff}, 1)
	if err != nil {
		t.Fatal(err)
	}
	selection := url.Values{"antiguedad": {"90"}, "corte": {cutoff.Format(time.DateOnly)}, "seleccion": {preview.ArchiveKey}}
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/historial/copia?"+selection.Encode(), nil).Result(), http.StatusOK,
		"Descargar ZIP con SHA-256", "Descargar ZIP de la selección")
	assertResponse(t, call(http.MethodGet, retentionRemovalPath+"?"+selection.Encode(), nil).Result(), http.StatusOK,
		"Descargar ZIP de la selección")

	for _, trial := range []struct {
		route, prefix string
		reports       int
	}{
		{"/historial/copia", "CyberScanner-historial-", 2},
		{"/historial/copia/caducidad.db?" + selection.Encode(), "CyberScanner-seleccion-", 1},
	} {
		t.Run(trial.prefix, func(t *testing.T) {
			response := call(http.MethodPost, trial.route, url.Values{"csrf": {a.csrfKey}, "formato": {"zip"}})
			_, params, err := mime.ParseMediaType(response.Header().Get("Content-Disposition"))
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/zip" || err != nil ||
				!strings.HasPrefix(params["filename"], trial.prefix) || !strings.HasSuffix(params["filename"], ".zip") {
				t.Fatalf("descarga ZIP inesperada: %d %v (%v)", response.Code, response.Header(), err)
			}
			bundle, err := zip.NewReader(bytes.NewReader(response.Body.Bytes()), int64(response.Body.Len()))
			if err != nil || len(bundle.File) != 2 {
				t.Fatalf("ZIP incompleto: %v", err)
			}
			directory := t.TempDir()
			for _, name := range []string{historyFilename, historyBackupManifest} {
				entry, err := bundle.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				content, err := io.ReadAll(entry)
				entry.Close()
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			verified, err := verifyHistoryBackupFile(ctx, directory, "", true)
			if err != nil || verified.Reports != trial.reports || verified.Evidence == nil || verified.Evidence.Verified != trial.reports*2 {
				t.Fatalf("la carpeta del ZIP no coincide con la copia esperada: %+v (%v)", verified, err)
			}
			if err := restoreHistory(ctx, directory, filepath.Join(t.TempDir(), "recuperado"),
				restoreOptions{checkEvidence: true}); err != nil {
				t.Fatalf("no se pudo recuperar el ZIP extraído: %v", err)
			}
			direct := filepath.Join(t.TempDir(), "historial.ZIP")
			if err := os.WriteFile(direct, response.Body.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := verifyHistoryBackupFile(ctx, direct, verified.SHA256, true)
			if err != nil || result.SHA256 != verified.SHA256 || result.Reports != trial.reports ||
				result.Evidence == nil || result.Evidence.Verified != trial.reports*2 {
				t.Fatalf("la verificación directa del ZIP difiere: %+v (%v)", result, err)
			}
			if err := restoreHistory(ctx, direct, filepath.Join(t.TempDir(), "directo"), restoreOptions{checkEvidence: true}); err != nil {
				t.Fatalf("no se pudo recuperar directamente desde el ZIP: %v", err)
			}
			if _, err := verifyHistoryBackupFile(ctx, direct, strings.Repeat("0", 64), false); !errors.Is(err, errBackupHashMismatch) {
				t.Fatalf("la huella indicada debe concordar con la del manifiesto: %v", err)
			}
			// Una SQLite con extensión ZIP ya era válida como copia por archivo.
			raw, err := os.ReadFile(filepath.Join(directory, historyFilename))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(direct, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if result, err := verifyHistoryBackupFile(ctx, direct, verified.SHA256, false); err != nil || result.Reports != trial.reports {
				t.Fatalf("se dejó de reconocer una copia SQLite renombrada: %+v (%v)", result, err)
			}
		})
	}
	var reports int
	if err := store.db.QueryRowContext(ctx, "SELECT count(*) FROM imports").Scan(&reports); err != nil || reports != 2 {
		t.Fatalf("las descargas modificaron el historial: %d (%v)", reports, err)
	}
}

func TestHistoryBackupZIPRejectsAConflictingDigest(t *testing.T) {
	t.Parallel()
	var content bytes.Buffer
	bundle := zip.NewWriter(&content)
	database, err := bundle.CreateHeader(&zip.FileHeader{Name: historyFilename, Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(database, "Contenido ficticio para comparar la huella"); err != nil {
		t.Fatal(err)
	}
	manifest := strings.Repeat("0", 64) + "  " + historyFilename + "\n"
	if err := writeZipFile(bundle, historyBackupManifest, []byte(manifest)); err != nil {
		t.Fatal(err)
	}
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	path := filepath.Join(root, "copia.zip")
	if err := os.WriteFile(path, content.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyHistoryBackupFile(t.Context(), path, "", false); !errors.Is(err, errBackupHashMismatch) {
		t.Fatalf("la verificación aceptó contenido distinto al manifiesto: %v", err)
	}
	destination := filepath.Join(root, "recuperacion")
	if err := restoreHistory(t.Context(), path, destination, restoreOptions{}); !errors.Is(err, errBackupHashMismatch) {
		t.Fatalf("la restauración aceptó contenido distinto al manifiesto: %v", err)
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("la restauración rechazada dejó un destino: %v", err)
	}
}

func TestHistoryBackupZIPCancellationLeavesNoUsableArchive(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	input := &interruptedHistoryInput{cancel: cancel}
	var output bytes.Buffer
	if err := writeHistoryBackupZip(ctx, &output, input); !errors.Is(err, context.Canceled) || input.reads != 1 {
		t.Fatalf("no se interrumpió el ZIP al cancelar: %d lecturas (%v)", input.reads, err)
	}
	if _, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len())); err == nil {
		t.Fatal("se publicó un ZIP utilizable tras cancelar la copia")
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
	spec.certificate.directory = filepath.Join(filepath.Dir(store.path), "Ruta de Nmap")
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
	details, err := verifyHistoryBackupFile(ctx, backup, "", true)
	if err != nil || details.SHA256 != sha256Hex(response.Body.Bytes()) ||
		details.HistorySchema != historySchemaVersion || details.Reports != 1 || details.Runs != 1 ||
		details.Profiles != 2 || details.Bytes != int64(response.Body.Len()) ||
		details.Evidence == nil || details.Evidence.Verified != 3 || len(details.Evidence.Issues) != 0 {
		t.Fatalf("resultado de la copia verificada: %+v (%v)", details, err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("verificar por archivo creó un destino de recuperación: %v", err)
	}

	alteredDir := t.TempDir()
	alteredFile := filepath.Join(alteredDir, historyFilename)
	if err := os.WriteFile(alteredFile, response.Body.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	altered, err := openHistory(ctx, alteredDir)
	if err != nil {
		t.Fatal(err)
	}
	defer altered.db.Close()
	if _, err := altered.db.ExecContext(ctx, `UPDATE imports SET original_xml = ?, html_sha256 = NULL`, []byte("XML cambiado")); err != nil {
		t.Fatal(err)
	}
	if _, err := altered.db.ExecContext(ctx, `UPDATE scan_runs SET partial_xml = NULL`); err != nil {
		t.Fatal(err)
	}
	checked, err := verifyHistoryBackupFile(ctx, alteredFile, "", true)
	if err != nil || checked.Evidence == nil {
		t.Fatalf("no se pudo comprobar las evidencias de la copia: %v", err)
	}
	expectedIssues := []backupEvidenceIssue{
		{ID: reportID, Kind: "report_xml", Problem: "changed"},
		{ID: job.ID, Kind: "partial_xml", Problem: "missing"},
	}
	if checked.Evidence.Verified != 0 || checked.Evidence.Unrecorded != 1 ||
		checked.Evidence.Changed != 1 || checked.Evidence.Missing != 1 ||
		!slices.Equal(checked.Evidence.Issues, expectedIssues) {
		t.Fatalf("comprobación de evidencias inesperada: %+v", checked.Evidence)
	}
	badHash := strings.Repeat("0", 64)
	if _, err := verifyHistoryBackupFile(ctx, backup, badHash, false); !errors.Is(err, errBackupHashMismatch) {
		t.Fatalf("se aceptó una huella incorrecta al verificar: %v", err)
	}
	if err := restoreHistory(ctx, backup, dir, restoreOptions{expectedHash: badHash}); !errors.Is(err, errBackupHashMismatch) {
		t.Fatalf("se aceptó una huella incorrecta al recuperar: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("una huella incorrecta dejó un destino: %v", err)
	}
	if err := restoreHistory(ctx, backup, dir, restoreOptions{expectedHash: sha256Hex(response.Body.Bytes())}); err != nil {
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
	if err := restoreHistory(ctx, backup, dir, restoreOptions{}); err == nil {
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
	if err := restoreHistory(ctx, from, dest, restoreOptions{}); err == nil {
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
	if err := restoreHistory(ctx, source.path, dest, restoreOptions{}); err == nil || !strings.Contains(err.Error(), errHistoryObjects.Error()) {
		t.Fatalf("se esperaba rechazar el esquema inesperado: %v", err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("la recuperación fallida dejó un destino: %v", err)
	}
}

func TestRestoreBackupsFromEarlierSchemas(t *testing.T) {
	for schema := 6; schema < historySchemaVersion; schema++ {
		t.Run(fmt.Sprint(schema), func(t *testing.T) {
			ctx, root := t.Context(), t.TempDir()
			source, err := openHistory(ctx, filepath.Join(root, "original"))
			if err != nil {
				t.Fatal(err)
			}
			defer source.db.Close()
			a := newApp(source, "127.0.0.1:8080")
			reportID, err := a.persistReport(ctx, "Importación de prueba", exampleXML, nil)
			if err != nil {
				t.Fatal(err)
			}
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
			if schema >= 14 {
				profile, err = source.profile(ctx, profile.ID)
				if err != nil || profile.ModifiedAt.IsZero() {
					t.Fatalf("perfil del esquema 14: %+v (%v)", profile, err)
				}
			}
			if schema < 15 {
				dropHistoryIndexes(t, source.db)
			}
			var changes string
			if schema < 18 {
				changes += `DROP TABLE report_host_terms;`
			}
			if schema < 17 {
				changes += `DROP TABLE retention_holds;`
			} else if err := source.changeRetentionHold(ctx, reportID, "informe", true); err != nil {
				t.Fatal(err)
			} else {
				changes += `ALTER TABLE retention_holds DROP COLUMN reason;`
			}
			if schema < 14 {
				changes += `ALTER TABLE scan_profiles DROP COLUMN edit_revision; ALTER TABLE scan_profiles DROP COLUMN modified_at;`
			}
			if schema < 13 {
				changes += `ALTER TABLE scan_runs DROP COLUMN partial_xml_sha256;`
			}
			if schema < 12 {
				changes += `DROP TABLE scan_settings;`
			} else if schema < 16 {
				changes += `ALTER TABLE scan_settings DROP COLUMN retention_days;`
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
			if err := restoreHistory(ctx, source.path, dest, restoreOptions{}); err != nil {
				t.Fatal(err)
			}
			restored, err := openHistory(ctx, dest)
			if err != nil {
				t.Fatal(err)
			}
			defer restored.db.Close()
			page, err := restored.hostHistory(ctx, hostHistoryRequest{Target: "2001:db8::20", AllowName: true})
			if err != nil || len(page.Reports) != 1 || page.Reports[0].ID != reportID {
				t.Fatalf("el historial previo no recuperó sus términos: %+v (%v)", page, err)
			}
			if schema >= 17 {
				holds, err := restored.retentionHolds(ctx, 1, "")
				if err != nil || len(holds.Entries) != 1 || holds.Entries[0].ID != reportID || holds.Entries[0].Reason != "" {
					t.Fatalf("la migración eliminó una protección: %+v (%v)", holds, err)
				}
			}
			if got, err := restored.profile(ctx, profile.ID); err != nil || got != profile {
				t.Fatalf("perfil previo: %+v (%v)", got, err)
			}
			if got, err := restored.scanRun(ctx, job.ID); err != nil || got.Spec != spec || got.State != job.State || got.Invocation != nil {
				t.Fatalf("ejecución previa: %+v (%v)", got, err)
			}
			if days, err := restored.suggestedRetentionDays(ctx); err != nil || days != defaultRetentionDays {
				t.Fatalf("plazo aplicado al actualizar el esquema %d: %d (%v)", schema, days, err)
			}
		})
	}
}

type extendedBackupWriter struct {
	http.ResponseWriter
	extended chan<- struct{}
}

func (writer extendedBackupWriter) SetWriteDeadline(deadline time.Time) error {
	err := http.NewResponseController(writer.ResponseWriter).SetWriteDeadline(deadline)
	if err == nil {
		select {
		case writer.extended <- struct{}{}:
		default:
		}
	}
	return err
}

func TestHistoryBackupAllowsLongerPreparationThanPageDeadline(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()

	extended := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(nil)
	app := newApp(history, server.Listener.Addr().String())
	handler := app.handler()
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(extendedBackupWriter{ResponseWriter: w, extended: extended}, r)
	})
	const pageDeadline = 50 * time.Millisecond
	server.Config.WriteTimeout = pageDeadline
	server.Start()
	defer server.Close()

	// La copia espera hasta que la única conexión al historial vuelve a estar disponible.
	held, err := history.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Rollback()
	form := url.Values{"csrf": {app.csrfKey}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/historial/copia", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.cookieName, Value: app.sessionKey})

	type result struct {
		code int
		body []byte
		err  error
	}
	finished := make(chan result, 1)
	go func() {
		response, err := server.Client().Do(request)
		if err != nil {
			finished <- result{err: err}
			return
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		finished <- result{code: response.StatusCode, body: body, err: err}
	}()
	select {
	case <-extended:
	case got := <-finished:
		t.Fatalf("la transferencia terminó antes de ampliar el plazo: %d %v", got.code, got.err)
	case <-ctx.Done():
		t.Fatal("la copia no amplió el plazo de escritura")
	}
	time.Sleep(3 * pageDeadline)
	if err := held.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-finished:
		if got.err != nil || got.code != http.StatusOK || !bytes.HasPrefix(got.body, []byte("SQLite format 3")) {
			t.Fatalf("la copia se interrumpió durante la preparación: %d %v", got.code, got.err)
		}
	case <-ctx.Done():
		t.Fatal("la transferencia no terminó")
	}
}

func TestCreateHistoryBackupFromActiveStore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := t.TempDir()
	history, err := openHistory(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	app := newApp(history, "127.0.0.1:8080")
	if _, err := app.persistReport(ctx, "Informe de la copia por terminal", exampleXML, nil); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(history.path)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	destination := filepath.Join(root, "respaldo portátil")
	details, err := createHistoryBackup(ctx, source, destination)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(destination, historyFilename))
	if err != nil {
		t.Fatal(err)
	}
	line, err := os.ReadFile(filepath.Join(destination, historyBackupManifest))
	if err != nil || string(line) != sha256Hex(data)+"  "+historyFilename+"\n" ||
		details.SHA256 != sha256Hex(data) || details.Reports != 1 || details.Profiles != 2 {
		t.Fatalf("la copia o su manifiesto no coincide con el historial: %+v (%v)", details, err)
	}
	if _, err := createHistoryBackup(ctx, source, destination); err == nil {
		t.Fatal("se aceptó un destino que ya existe")
	}
	retained, err := os.ReadFile(filepath.Join(destination, historyFilename))
	if err != nil || !bytes.Equal(retained, data) {
		t.Fatal("la segunda solicitud cambió la copia existente")
	}
	after, err := os.ReadFile(history.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("la copia modificó el historial de origen")
	}

	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, historyFilename), []byte("SQLite inválido"), 0o600); err != nil {
		t.Fatal(err)
	}
	incomplete := filepath.Join(root, "copia fallida")
	if _, err := createHistoryBackup(ctx, bad, incomplete); err == nil {
		t.Fatal("se aceptó una base de origen inválida")
	}
	if _, err := os.Stat(incomplete); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("quedó una copia incompleta: %v", err)
	}
}

func TestHistoryBackupDirectoryVerifiesManifestBeforeRestoring(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source := t.TempDir()
	store, err := openHistory(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	if _, err := a.persistReport(ctx, "Informe ficticio", exampleXML, nil); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(t.TempDir(), "respaldo preparado")
	created, err := createHistoryBackup(ctx, source, directory)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifyHistoryBackupFile(ctx, directory, "", true)
	if err != nil || verified.SHA256 != created.SHA256 || verified.Reports != 1 || verified.Evidence.Verified != 2 {
		t.Fatalf("se esperaba el informe completo al verificar la carpeta: %+v (%v)", verified, err)
	}
	restored := filepath.Join(t.TempDir(), "restaurado")
	if err := restoreHistory(ctx, directory, restored, restoreOptions{expectedHash: verified.SHA256, checkEvidence: true}); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(restored, historyFilename)); err != nil || sha256Hex(data) != created.SHA256 {
		t.Fatalf("la recuperación desde carpeta obtuvo otra huella: %v", err)
	}
	wrongHash := strings.Repeat("0", 64)
	if _, err := verifyHistoryBackupFile(ctx, directory, wrongHash, false); !errors.Is(err, errBackupHashMismatch) {
		t.Fatalf("la huella indicada incompatible con el manifiesto devolvió %v", err)
	}

	manifest := filepath.Join(directory, historyBackupManifest)
	for _, entry := range []string{created.SHA256 + "  otra.db\n", strings.Repeat("x", maxHistoryBackupManifestBytes+1), "  historial.db\n"} {
		if err := os.WriteFile(manifest, []byte(entry), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyHistoryBackupFile(ctx, directory, "", false); !errors.Is(err, errInvalidBackupManifest) {
			t.Fatalf("manifiesto inválido aceptado o error inesperado: %v", err)
		}
	}
	if err := os.WriteFile(manifest, []byte(wrongHash+"  historial.db\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cancelled := filepath.Join(t.TempDir(), "rechazado")
	if err := restoreHistory(ctx, directory, cancelled, restoreOptions{}); !errors.Is(err, errBackupHashMismatch) {
		t.Fatalf("el contenido no coincide con el manifiesto: %v", err)
	}
	if _, err := os.Stat(cancelled); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("quedó una copia parcial en el destino: %v", err)
	}
	file, err := verifyHistoryBackupFile(ctx, filepath.Join(directory, historyFilename), "", false)
	if err != nil || file.SHA256 != created.SHA256 {
		t.Fatalf("la consulta del archivo SQLite devolvió %+v (%v)", file, err)
	}
}

func TestBackupVerificationAndRestoreRejectLiveWAL(t *testing.T) {
	t.Parallel()
	ctx, directory := t.Context(), t.TempDir()
	history, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	if _, err := a.persistReport(ctx, "Informe anterior", exampleXML, nil); err != nil {
		t.Fatal(err)
	}
	var mode string
	if err := history.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("activar WAL de prueba: %q (%v)", mode, err)
	}
	if _, err := history.db.ExecContext(ctx, "PRAGMA wal_autocheckpoint=0"); err != nil {
		t.Fatal(err)
	}
	var busy, frames, checkpointed int
	if err := history.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &checkpointed); err != nil || busy != 0 {
		t.Fatalf("vaciar el WAL de prueba: ocupado=%d, páginas=%d/%d (%v)", busy, checkpointed, frames, err)
	}
	blank, err := verifyHistoryBackupFile(ctx, history.path, "", true)
	if err != nil || blank.Reports != 1 {
		t.Fatalf("verificar una base con WAL vacío: %+v (%v)", blank, err)
	}
	newID, err := a.persistReport(ctx, "Informe en WAL", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(history.path + "-wal"); err != nil || info.Size() == 0 {
		t.Fatalf("la prueba no dejó datos en WAL: %v", err)
	}
	if _, err := verifyHistoryBackupFile(ctx, history.path, "", false); !errors.Is(err, errBackupSourceWAL) {
		t.Fatalf("la verificación directa devolvió %v", err)
	}
	rejected := filepath.Join(t.TempDir(), "copia incompleta")
	if err := restoreHistory(ctx, history.path, rejected, restoreOptions{}); !errors.Is(err, errBackupSourceWAL) {
		t.Fatalf("la restauración directa devolvió %v", err)
	}
	if _, err := os.Stat(rejected); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("se creó un destino para el archivo con WAL: %v", err)
	}

	backup := filepath.Join(t.TempDir(), "instantánea completa")
	if _, err := createHistoryBackup(ctx, directory, backup); err != nil {
		t.Fatal(err)
	}
	complete, err := verifyHistoryBackupFile(ctx, backup, "", true)
	if err != nil || complete.Reports != 2 || complete.Evidence.Verified != 4 {
		t.Fatalf("la instantánea perdió datos del WAL: %+v (%v)", complete, err)
	}
	copied, err := openHistoryReadOnly(ctx, backup)
	if err != nil {
		t.Fatal(err)
	}
	defer copied.db.Close()
	if _, err := copied.entry(ctx, newID); err != nil {
		t.Fatalf("falta el informe guardado más reciente: %v", err)
	}
}

func TestBackupVerificationAndRestoreCheckRollbackJournal(t *testing.T) {
	t.Parallel()
	ctx, directory := t.Context(), t.TempDir()
	history, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	a := newApp(history, "127.0.0.1:8080")
	_, persistErr := a.persistReport(ctx, "Informe guardado", exampleXML, nil)
	closeErr := history.db.Close()
	if err := errors.Join(persistErr, closeErr); err != nil {
		t.Fatal(err)
	}
	journal := history.path + "-journal"
	header := []byte{0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7, 1}
	if err := os.WriteFile(journal, header, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyHistoryBackupFile(ctx, history.path, "", false); !errors.Is(err, errBackupSourceJournal) {
		t.Fatalf("la verificación con el journal activo devolvió %v", err)
	}
	rejected := filepath.Join(t.TempDir(), "copia incompleta")
	if err := restoreHistory(ctx, history.path, rejected, restoreOptions{}); !errors.Is(err, errBackupSourceJournal) {
		t.Fatalf("la restauración con el journal activo devolvió %v", err)
	}
	if _, err := os.Stat(rejected); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("se creó un destino para el archivo con el journal activo: %v", err)
	}
	clear(header[:8])
	if err := os.WriteFile(journal, header, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := verifyHistoryBackupFile(ctx, history.path, "", true)
	if err != nil || result.Reports != 1 || result.Evidence.Verified != 2 {
		t.Fatalf("verificar una base con journal inactivo: %+v (%v)", result, err)
	}
}

func TestVerifyBackupUsesPathRelativeToWorkingDirectory(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	t.Chdir(root)
	directory := filepath.Join(root, "historial")
	history, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	a := newApp(history, "127.0.0.1:8080")
	_, persistErr := a.persistReport(ctx, "Informe local", exampleXML, nil)
	closeErr := history.db.Close()
	if err := errors.Join(persistErr, closeErr); err != nil {
		t.Fatal(err)
	}
	const backup = "copia de prueba"
	created, err := createHistoryBackup(ctx, directory, filepath.Join(root, backup))
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{backup, filepath.Join(backup, historyFilename)} {
		result, err := verifyHistoryBackupFile(ctx, input, "", true)
		if err != nil || result.SHA256 != created.SHA256 || result.Reports != 1 || result.Evidence.Verified != 2 {
			t.Errorf("verificar la ruta relativa %q: %+v (%v)", input, result, err)
		}
	}
}

func TestBackupRejectsUnreadableDatesBeforeRestore(t *testing.T) {
	t.Parallel()
	ctx, source := t.Context(), t.TempDir()
	history, err := openHistory(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	app := newApp(history, "127.0.0.1:8080")
	_, persistErr := app.persistReport(ctx, "Inventario ficticio", exampleXML, nil)
	_, insertErr := history.db.ExecContext(ctx, `INSERT INTO scan_runs
		(id, target, ports, profile_name, state, started_at)
		VALUES ('fecha-de-prueba', '192.0.2.11', '80', '', 'cancelado', 1000)`)
	closeErr := history.db.Close()
	if err := errors.Join(persistErr, insertErr, closeErr); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(history.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		"UPDATE imports SET imported_at = 'fecha ilegible'",
		"UPDATE imports SET observed_at = 1.5",
		"UPDATE scan_runs SET started_at = 'fecha ilegible'",
		"UPDATE scan_runs SET finished_at = 2.5",
		"UPDATE imports SET imported_at = 9223372036854775807",
		"UPDATE scan_runs SET started_at = -9223372036854775808",
		"UPDATE scan_profiles SET modified_at = 'fecha ilegible' WHERE id = 'web'",
	} {
		t.Run(query, func(t *testing.T) {
			copy := filepath.Join(t.TempDir(), historyFilename)
			if err := os.WriteFile(copy, original, 0o600); err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite", historyDSN(copy, "mode=rw"))
			if err != nil {
				t.Fatal(err)
			}
			_, updateErr := db.ExecContext(ctx, query)
			if err := errors.Join(updateErr, db.Close()); err != nil {
				t.Fatal(err)
			}
			damaged, err := os.ReadFile(copy)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := verifyHistoryBackupFile(ctx, copy, "", true); !errors.Is(err, errInvalidHistoryBackup) ||
				!strings.Contains(err.Error(), "fechas ilegibles") {
				t.Fatalf("la comprobación de fechas devolvió %v", err)
			}
			target := filepath.Join(t.TempDir(), "recuperación rechazada")
			if err := restoreHistory(ctx, copy, target, restoreOptions{}); !errors.Is(err, errInvalidHistoryBackup) {
				t.Fatalf("la recuperación devolvió %v", err)
			}
			if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("la recuperación rechazada dejó su carpeta: %v", err)
			}
			if after, err := os.ReadFile(copy); err != nil || !bytes.Equal(after, damaged) {
				t.Fatalf("cambió la copia comprobada: %v", err)
			}
		})
	}
}
