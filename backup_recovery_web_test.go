package main

import (
	"bytes"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type recoveryTestInput struct {
	io.Reader
	beforeRead func()
}

func TestRecoveryRenameHonorsOtherInstanceLock(t *testing.T) {
	t.Parallel()
	first := browserRecovery{root: t.TempDir()}
	second := browserRecovery{root: first.root}
	entry, err := first.newEntry()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(entry.Folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(entry.Folder, historyFilename), []byte("historial ficticio"), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(first.root, recoveryNamesLock), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := tryFileLock(lock); err != nil {
		t.Fatal(err)
	}
	if err := second.rename(entry.ID, "", "Nombre en espera"); !errors.Is(err, errRecoveryBusy) {
		t.Fatalf("se esperaba un conflicto mientras la otra instancia tiene el bloqueo: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.rename(entry.ID, "", "Nombre guardado"); err != nil {
		t.Fatal(err)
	}
	if err := second.rename(entry.ID, "", "Nombre obsoleto"); !errors.Is(err, errRecoveryRenamed) {
		t.Fatalf("se esperaba un conflicto con el nombre guardado: %v", err)
	}
	if got := readRecoveryLabel(entry.Folder); got != "Nombre guardado" {
		t.Fatalf("se reemplazó el nombre guardado: %q", got)
	}
}

func (input *recoveryTestInput) Read(buffer []byte) (int, error) {
	if callback := input.beforeRead; callback != nil {
		input.beforeRead = nil
		callback()
	}
	return input.Reader.Read(buffer)
}

func TestBrowserRecoveryRequiresOriginBeforeSaving(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	original, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer original.db.Close()
	backup := filepath.Join(t.TempDir(), "copia original")
	if _, err := createHistoryBackup(ctx, filepath.Dir(original.path), backup); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(backup, historyFilename))
	if err != nil {
		t.Fatal(err)
	}
	recovery := &browserRecovery{root: t.TempDir()}
	defer recovery.shutdown()
	var blocked string
	input := &recoveryTestInput{Reader: bytes.NewReader(data), beforeRead: func() {
		directories, err := os.ReadDir(recovery.root)
		if err != nil || len(directories) != 1 {
			t.Fatalf("no se reservó el destino de prueba: %v (%v)", directories, err)
		}
		blocked = filepath.Join(recovery.root, directories[0].Name())
		if err := os.Mkdir(filepath.Join(blocked, recoveryOriginFile), 0o700); err != nil {
			t.Fatal(err)
		}
	}}
	upload := &backupUpload{data: input, filename: "copia original.db"}
	if id, err := recovery.restore(ctx, upload, false); err == nil || id != "" || !strings.Contains(err.Error(), "guardar el origen") {
		t.Fatalf("se confirmó una copia sin origen: %q (%v)", id, err)
	}
	remaining, err := os.ReadDir(blocked)
	if err != nil || len(remaining) != 1 || remaining[0].Name() != recoveryOriginFile || !remaining[0].IsDir() {
		t.Fatalf("quedó una base incompleta o se retiró la carpeta ajena: %v (%v)", remaining, err)
	}
	if entries, err := recovery.entries(); len(entries) != 0 || err != nil {
		t.Fatalf("la copia incompleta aparece en la lista: %v (%v)", entries, err)
	}
	upload = &backupUpload{data: bytes.NewReader(data), filename: "copia original.db"}
	id, err := recovery.restore(ctx, upload, false)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := recovery.find(id)
	if err != nil || entry.Origin == nil || entry.Origin.SHA256 != sha256Hex(data) || entry.Origin.Name != upload.filename {
		t.Fatalf("el reintento no conservó la procedencia: %+v (%v)", entry, err)
	}
}

func TestBrowserRecoverySeparatesHistoryAndReopensCopy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	a.recovery = &browserRecovery{root: filepath.Join(filepath.Dir(history.path), "recuperaciones")}
	defer a.recovery.shutdown()
	profile := scanProfile{ID: "web", Revision: 1, Name: "Perfil de restauración", Ports: "8443", ReadCertificate: true}
	if err := history.saveProfile(ctx, profile); err != nil {
		t.Fatal(err)
	}
	id, err := a.persistReport(ctx, "Informe de la copia", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	csrf := url.Values{"csrf": {a.csrfKey}}
	const path = "/historial/copia"
	archive := call(http.MethodPost, path, csrf)
	if archive.Code != http.StatusOK {
		t.Fatalf("copia: %d %s", archive.Code, archive.Body)
	}
	newID, err := a.persistReport(ctx, "Solo en el original", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}

	uploadName := "respaldo.db"
	uploadWithHash := func(session bool, token, origin string, data []byte, complete bool, digest string) *http.Request {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("csrf", token); err != nil {
			t.Fatal(err)
		}
		if digest != "" {
			if err := writer.WriteField("sha256", digest); err != nil {
				t.Fatal(err)
			}
		}
		file, err := writer.CreateFormFile("copia", uploadName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(data); err != nil {
			t.Fatal(err)
		}
		if complete {
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
		}
		request := httptest.NewRequest(http.MethodPost, "http://"+a.host+path+"/recuperar", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		request.Header.Set("Origin", origin)
		if session {
			request.AddCookie(&http.Cookie{Name: a.cookieName, Value: a.sessionKey})
		}
		return request
	}
	uploadRequest := func(session bool, token, origin string, data []byte, complete bool) *http.Request {
		return uploadWithHash(session, token, origin, data, complete, "")
	}
	submit := func(request *http.Request) *http.Response {
		response := httptest.NewRecorder()
		a.handler().ServeHTTP(response, request)
		return response.Result()
	}
	upload := func(session bool, token, origin string, data []byte) *http.Response {
		return submit(uploadRequest(session, token, origin, data, true))
	}
	backup := archive.Body.Bytes()
	verify := func(request *http.Request) *http.Response {
		request.URL.Path = path + "/verificar"
		return submit(request)
	}
	assertResponse(t, call(http.MethodGet, path, nil).Result(), http.StatusOK, "Verificar copia")
	originalBytes, err := os.ReadFile(history.path)
	if err != nil {
		t.Fatal(err)
	}
	assertResponse(t, verify(uploadRequest(false, a.csrfKey, "", backup, true)), http.StatusUnauthorized)
	assertResponse(t, verify(uploadRequest(true, "token-apócrifo", "", backup, true)), http.StatusForbidden)
	assertResponse(t, verify(uploadRequest(true, a.csrfKey, "", []byte("copia inválida"), true)),
		http.StatusUnprocessableEntity, errInvalidHistoryBackup.Error())
	assertResponse(t, verify(uploadRequest(true, a.csrfKey, "", backup, false)),
		http.StatusBadRequest, "carga de la copia quedó incompleta")
	badHash := strings.Repeat("0", 64)
	goodHash := strings.ToUpper(sha256Hex(backup))
	assertResponse(t, verify(uploadWithHash(true, a.csrfKey, "", backup, true, "invalida")),
		http.StatusUnprocessableEntity, errInvalidBackupHash.Error())
	assertResponse(t, verify(uploadWithHash(true, a.csrfKey, "", backup, true, badHash)),
		http.StatusUnprocessableEntity, errBackupHashMismatch.Error())
	assertResponse(t, verify(uploadWithHash(true, a.csrfKey, "", backup, true, goodHash)),
		http.StatusOK, "La copia es compatible y SQLite confirmó su integridad.", sha256Hex(backup),
		"<dt>Informes</dt><dd>1</dd>", "<dt>Ejecuciones</dt><dd>0</dd>", "<dt>Perfiles</dt><dd>2</dd>")
	checkEvidence := uploadWithHash(true, a.csrfKey, "", backup, true, goodHash)
	checkEvidence.URL.RawQuery = "evidencias=1"
	assertResponse(t, verify(checkEvidence), http.StatusOK, "Huellas de las evidencias", "<dt>Huellas verificadas</dt><dd>2</dd>")
	if _, err := os.Stat(a.recovery.root); !os.IsNotExist(err) || a.recovery.active != nil {
		t.Fatalf("verificar la copia abrió un historial recuperado: %v", err)
	}
	if current, err := os.ReadFile(history.path); err != nil || !bytes.Equal(current, originalBytes) {
		t.Fatalf("verificar la copia modificó el historial activo: %v", err)
	}
	assertResponse(t, upload(false, a.csrfKey, "", backup), http.StatusUnauthorized)
	assertResponse(t, upload(true, "token-apócrifo", "", backup), http.StatusForbidden)
	assertResponse(t, upload(true, a.csrfKey, "http://127.0.0.1:65535", backup), http.StatusForbidden)
	large := uploadRequest(true, a.csrfKey, "", nil, true)
	large.ContentLength = maxBackupMultipart + 1
	assertResponse(t, submit(large), http.StatusRequestEntityTooLarge, "256 MiB")
	if _, err := os.Stat(a.recovery.root); !os.IsNotExist(err) {
		t.Fatalf("una petición no autorizada creó un destino: %v", err)
	}
	assertResponse(t, submit(uploadRequest(true, a.csrfKey, "", backup, false)), http.StatusBadRequest, "carga de la copia quedó incompleta")
	assertResponse(t, upload(true, a.csrfKey, "", []byte("copia inválida")), http.StatusUnprocessableEntity, errInvalidHistoryBackup.Error())
	if entries, err := os.ReadDir(a.recovery.root); err != nil || len(entries) != 0 {
		t.Fatalf("la validación fallida dejó archivos: %v (%v)", entries, err)
	}
	assertResponse(t, submit(uploadWithHash(true, a.csrfKey, "", backup, true, badHash)),
		http.StatusUnprocessableEntity, errBackupHashMismatch.Error())
	if entries, err := os.ReadDir(a.recovery.root); err != nil || len(entries) != 0 || a.recovery.active != nil {
		t.Fatalf("la huella discordante dejó una recuperación: %v (%v)", entries, err)
	}
	assertResponse(t, submit(uploadWithHash(true, a.csrfKey, "", backup, true, goodHash)), http.StatusSeeOther)
	active := a.recovery.active
	if active == nil || active.app.cookieName == a.cookieName {
		t.Fatal("el historial recuperado no tiene una sesión independiente")
	}
	if active.entry.Origin == nil || active.entry.Origin.Name != "respaldo.db" || active.entry.Origin.SHA256 != sha256Hex(backup) {
		t.Fatalf("origen de la sesión recuperada: %+v", active.entry.Origin)
	}
	link := active.app.launchURL()
	info, err := os.Stat(active.app.history.path)
	if err != nil {
		t.Fatal(err)
	}
	size := formatByteSize(info.Size())
	assertResponse(t, call(http.MethodGet, path, nil).Result(), http.StatusOK,
		"Abrir historial recuperado", link, "Archivos SQLite de las copias recuperadas", size)
	assertResponse(t, upload(true, a.csrfKey, "", backup), http.StatusConflict, errRecoveryOpen.Error())

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 4 * time.Second}
	defer client.CloseIdleConnections()
	get := func(target string) *http.Response {
		t.Helper()
		response, err := client.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	recoveredHome := "http://" + active.app.host
	assertResponse(t, get(recoveredHome+"/"), http.StatusUnauthorized)
	markup := assertResponse(t, get(link), http.StatusOK, "Historial recuperado", "Informe de la copia")
	if strings.Contains(markup, "Solo en el original") {
		t.Fatal("la recuperación incluyó datos posteriores a la copia")
	}
	assertResponse(t, get(recoveredHome+"/perfiles"), http.StatusOK, profile.Name)
	original := get(recoveredHome + "/informes/" + id + "/xml")
	xml, err := io.ReadAll(original.Body)
	original.Body.Close()
	if err != nil || original.StatusCode != http.StatusOK || !bytes.Equal(xml, exampleXML) {
		t.Fatalf("el XML recuperado no coincide: %d (%v)", original.StatusCode, err)
	}
	report := get(recoveredHome + "/informes/" + id)
	if policy := report.Header.Get("Content-Security-Policy"); !strings.Contains(policy, "sandbox") || !strings.Contains(policy, "form-action 'none'") {
		t.Fatalf("el informe recuperado carece de aislamiento: %q", policy)
	}
	assertResponse(t, report, http.StatusOK)
	assertResponse(t, get(recoveredHome+"/informes/"+newID), http.StatusNotFound)

	assertResponse(t, call(http.MethodPost, path+"/cerrar", nil).Result(), http.StatusForbidden)
	assertResponse(t, call(http.MethodPost, path+"/cerrar", csrf).Result(), http.StatusSeeOther)
	if a.recovery.active != nil {
		t.Fatal("la sesión seguía activa después de cerrar")
	}
	assertResponse(t, call(http.MethodGet, path, nil).Result(), http.StatusOK,
		"Copias recuperadas", active.entry.ID, "· "+size, "respaldo.db", sha256Hex(backup))
	open := url.Values{"csrf": {a.csrfKey}, "copia": {"../historial"}}
	assertResponse(t, call(http.MethodPost, path+"/abrir", open).Result(), http.StatusNotFound)
	open.Set("copia", active.entry.ID)
	assertResponse(t, call(http.MethodPost, path+"/abrir", open).Result(), http.StatusSeeOther)
	if reopened := a.recovery.active; reopened == nil || reopened.entry.ID != active.entry.ID ||
		reopened.entry.Folder != active.entry.Folder || reopened.app.launchURL() == link {
		t.Fatal("no se reabrió la misma copia con una nueva sesión")
	}
	if reopened := a.recovery.active; reopened == nil || reopened.entry.Origin == nil ||
		reopened.entry.Origin.SHA256 != sha256Hex(backup) {
		t.Fatal("el origen no se conservó al reabrir la copia")
	}
	if err := os.Remove(filepath.Join(active.entry.Folder, recoveryOriginFile)); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodPost, path+"/cerrar", csrf).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodPost, path+"/abrir", open).Result(), http.StatusSeeOther)
	if a.recovery.active == nil || a.recovery.active.entry.Origin != nil {
		t.Fatal("la reapertura de una copia antigua sin metadatos cambió")
	}
	if _, err := history.entry(ctx, newID); err != nil {
		t.Fatalf("el historial original cambió: %v", err)
	}

	assertResponse(t, call(http.MethodPost, path+"/cerrar", csrf).Result(), http.StatusSeeOther)
	var zipped bytes.Buffer
	if err := writeHistoryBackupZip(ctx, &zipped, bytes.NewReader(backup)); err != nil {
		t.Fatal(err)
	}
	uploadName = "respaldo.ZIP"
	assertResponse(t, verify(uploadRequest(true, a.csrfKey, "", zipped.Bytes(), true)), http.StatusOK,
		sha256Hex(backup), "<dt>Informes</dt><dd>1</dd>")
	assertResponse(t, verify(uploadRequest(true, a.csrfKey, "", []byte("ZIP ficticio incompleto"), true)),
		http.StatusUnprocessableEntity, errHistoryBackupZipFormat.Error())
	assertResponse(t, submit(uploadWithHash(true, a.csrfKey, "", zipped.Bytes(), true, badHash)),
		http.StatusUnprocessableEntity, errBackupHashMismatch.Error())
	if entries, err := os.ReadDir(a.recovery.root); err != nil || len(entries) != 1 || a.recovery.active != nil {
		t.Fatalf("el ZIP rechazado dejó otra recuperación: %v (%v)", entries, err)
	}
	assertResponse(t, upload(true, a.csrfKey, "", zipped.Bytes()), http.StatusSeeOther)
	recoveredZip := a.recovery.active
	if recoveredZip == nil || recoveredZip.entry.Origin == nil ||
		recoveredZip.entry.Origin.Name != uploadName || recoveredZip.entry.Origin.SHA256 != sha256Hex(backup) {
		t.Fatal("la copia recuperada no conservó la huella y el nombre del ZIP")
	}
	assertResponse(t, get(recoveredZip.app.launchURL()), http.StatusOK, "Informe de la copia")
}

func TestRecoveryChecksEvidenceBeforeInstallingCopy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	a.recovery = &browserRecovery{root: filepath.Join(filepath.Dir(history.path), "recuperaciones")}
	defer a.recovery.shutdown()
	id, err := a.persistReport(ctx, "Inventario de prueba", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := history.db.ExecContext(ctx, "UPDATE imports SET html_sha256 = '' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(t.TempDir(), "sin-huella")
	if err := restoreHistory(ctx, history.path, legacy, restoreOptions{checkEvidence: true}); err != nil {
		t.Fatalf("la comprobación rechazó una evidencia histórica sin huella: %v", err)
	}
	if _, err := history.db.ExecContext(ctx, "UPDATE imports SET original_xml = ? WHERE id = ?", []byte("XML ficticio cambiado"), id); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(history.path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256Hex(data)
	rejected := filepath.Join(t.TempDir(), "copia rechazada")
	var verificationError *restoreVerificationError
	if err := restoreHistory(ctx, history.path, rejected, restoreOptions{expectedHash: digest, checkEvidence: true}); !errors.As(err, &verificationError) || verificationError.verification.Evidence.Changed != 1 {
		t.Fatalf("resultado de recuperación inesperado: %v", err)
	}
	if _, err := os.Stat(rejected); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("la comprobación dejó el destino de la copia rechazada: %v", err)
	}

	submit := func(value string) *http.Response {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		for _, field := range []struct{ name, value string }{{"csrf", a.csrfKey}, {"sha256", digest}, {"comprobar_evidencias", value}} {
			if err := writer.WriteField(field.name, field.value); err != nil {
				t.Fatal(err)
			}
		}
		part, err := writer.CreateFormFile("copia", "copia de prueba.db")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "http://"+a.host+"/historial/copia/recuperar", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		request.AddCookie(&http.Cookie{Name: a.cookieName, Value: a.sessionKey})
		response := httptest.NewRecorder()
		a.handler().ServeHTTP(response, request)
		return response.Result()
	}

	assertResponse(t, submit("no"), http.StatusBadRequest, errInvalidEvidenceOption.Error())
	assertResponse(t, submit("1"), http.StatusUnprocessableEntity,
		"La recuperación se detuvo", "<dt>Evidencias modificadas</dt><dd>1</dd>", id, digest)
	if entries, err := os.ReadDir(a.recovery.root); err != nil || len(entries) != 0 || a.recovery.active != nil {
		t.Fatalf("la comprobación dejó una recuperación: %v (%v)", entries, err)
	}
	if after, err := os.ReadFile(history.path); err != nil || !bytes.Equal(data, after) {
		t.Fatalf("la recuperación cambió el historial de origen: %v", err)
	}
}

func TestBrowserRecoveryReopenUsesCommittedWAL(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer source.db.Close()
	a := newApp(source, "127.0.0.1:8080")
	reportID, err := a.persistReport(ctx, "Informe de prueba", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery := &browserRecovery{root: t.TempDir()}
	defer recovery.shutdown()
	id := "20261126T145501Z_" + strings.Repeat("A", 26)
	directory := filepath.Join(recovery.root, id)
	if _, err := createHistoryBackup(ctx, filepath.Dir(source.path), directory); err != nil {
		t.Fatal(err)
	}
	writer, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.db.Close()
	var mode string
	if err := writer.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("activar WAL: %q (%v)", mode, err)
	}
	if _, err := writer.db.ExecContext(ctx, "PRAGMA wal_autocheckpoint=0; PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(writer.path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.db.ExecContext(ctx, "UPDATE imports SET imported_at = 'fecha ilegible'"); err != nil {
		t.Fatal(err)
	}
	if changed, err := os.ReadFile(writer.path); err != nil || !bytes.Equal(original, changed) {
		t.Fatalf("la escritura de prueba no quedó en WAL: %v", err)
	}
	if err := recovery.open(ctx, id); !errors.Is(err, errInvalidHistoryBackup) || !strings.Contains(err.Error(), "fechas ilegibles") {
		t.Fatalf("la reapertura ignoró el cambio confirmado en WAL: %v", err)
	}
	if recovery.active != nil {
		t.Fatal("se abrió una sesión para el historial con fechas ilegibles")
	}
	if _, err := writer.db.ExecContext(ctx, "UPDATE imports SET imported_at = 1000"); err != nil {
		t.Fatal(err)
	}
	if err := recovery.open(ctx, id); err != nil {
		t.Fatal(err)
	}
	entry, err := recovery.active.app.history.entry(ctx, reportID)
	if err != nil || entry.ImportedAt.UnixMilli() != 1000 {
		t.Fatalf("la sesión no abrió la revisión válida del WAL: %+v (%v)", entry, err)
	}
}

// Exercise the save-only route independently from the immediate open route.
func TestBrowserSaveRecoveryWithoutOpening(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	a.recovery = &browserRecovery{root: filepath.Join(filepath.Dir(history.path), "recuperaciones")}
	defer a.recovery.shutdown()
	call := localTestHandler(a)
	const path = "/historial/copia"
	id, err := a.persistReport(ctx, "Informe antes de recuperar", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	csrf := url.Values{"csrf": {a.csrfKey}}
	archive := call(http.MethodPost, path, csrf)
	if archive.Code != http.StatusOK {
		t.Fatalf("copia: %d %s", archive.Code, archive.Body)
	}
	newID, err := a.persistReport(ctx, "Informe posterior a la copia", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	save := func(session bool, token string, digest string) *http.Response {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("csrf", token); err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteField("sha256", digest); err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteField("comprobar_evidencias", "1"); err != nil {
			t.Fatal(err)
		}
		file, err := writer.CreateFormFile("copia", "historial-ficticio.db")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(archive.Body.Bytes()); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "http://"+a.host+path+"/guardar-recuperacion", &body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		if session {
			req.AddCookie(&http.Cookie{Name: a.cookieName, Value: a.sessionKey})
		}
		recorder := httptest.NewRecorder()
		a.handler().ServeHTTP(recorder, req)
		return recorder.Result()
	}
	goodHash := sha256Hex(archive.Body.Bytes())
	assertResponse(t, save(false, a.csrfKey, goodHash), http.StatusUnauthorized)
	assertResponse(t, save(true, "csrf incorrecto", goodHash), http.StatusForbidden)
	assertResponse(t, save(true, a.csrfKey, strings.Repeat("0", 64)), http.StatusUnprocessableEntity, errBackupHashMismatch.Error())
	if entries, err := a.recovery.entries(); len(entries) != 0 || err != nil {
		t.Fatalf("un rechazo dejó una copia guardada: %v (%v)", entries, err)
	}
	saved := save(true, a.csrfKey, goodHash)
	location := saved.Header.Get("Location")
	assertResponse(t, saved, http.StatusSeeOther)
	entries, err := a.recovery.entries()
	if err != nil || len(entries) != 1 || a.recovery.active != nil {
		t.Fatalf("se esperaba una copia guardada y ninguna sesión: %v (%v)", entries, err)
	}
	entry, err := a.recovery.find(entries[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if location != path+"?guardada="+entry.ID+"#copia-"+entry.ID || entry.Origin == nil || entry.Origin.SHA256 != goodHash {
		t.Fatalf("la recuperación perdió la referencia o la huella: %q %+v", location, entry.Origin)
	}
	assertResponse(t, call(http.MethodGet, strings.SplitN(location, "#", 2)[0], nil).Result(), http.StatusOK,
		"id=\"copia-"+entry.ID+"\"", "Copia guardada sin abrir.")
	fake := assertResponse(t, call(http.MethodGet, path+"?guardada=ignorada", nil).Result(), http.StatusOK)
	if strings.Contains(fake, "Copia guardada sin abrir.") {
		t.Fatal("se confirmó una copia que no existe")
	}

	// Simulate a fresh app session against the same recovery directory.
	a.recovery = &browserRecovery{root: a.recovery.root}
	defer a.recovery.shutdown()
	assertResponse(t, call(http.MethodPost, path+"/abrir", url.Values{"csrf": {a.csrfKey}, "copia": {entry.ID}}).Result(),
		http.StatusSeeOther)
	active := a.recovery.active
	if active == nil || active.entry.ID != entry.ID || active.app.cookieName == a.cookieName {
		t.Fatal("la copia guardada no abrió en una sesión independiente")
	}
	r := localTestHandler(active.app)(http.MethodGet, "/informes/"+id+"/xml", nil)
	if r.Code != http.StatusOK || !bytes.Equal(r.Body.Bytes(), exampleXML) {
		t.Fatalf("el informe recuperado cambió: %d", r.Code)
	}
	assertResponse(t, localTestHandler(active.app)(http.MethodGet, "/informes/"+newID+"/xml", nil).Result(), http.StatusNotFound)
	if _, err := history.entry(ctx, newID); err != nil {
		t.Fatalf("el historial actual perdió su informe: %v", err)
	}
}
