package main

import (
	"bytes"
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

	uploadRequest := func(session bool, token, origin string, data []byte, complete bool) *http.Request {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("csrf", token); err != nil {
			t.Fatal(err)
		}
		file, err := writer.CreateFormFile("copia", "respaldo.db")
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
	submit := func(request *http.Request) *http.Response {
		response := httptest.NewRecorder()
		a.handler().ServeHTTP(response, request)
		return response.Result()
	}
	upload := func(session bool, token, origin string, data []byte) *http.Response {
		return submit(uploadRequest(session, token, origin, data, true))
	}
	backup := archive.Body.Bytes()
	assertResponse(t, upload(false, a.csrfKey, "", backup), http.StatusUnauthorized)
	assertResponse(t, upload(true, "token-apócrifo", "", backup), http.StatusForbidden)
	assertResponse(t, upload(true, a.csrfKey, "http://127.0.0.1:65535", backup), http.StatusForbidden)
	large := uploadRequest(true, a.csrfKey, "", nil, true)
	large.ContentLength = maxBackupUpload + 1
	assertResponse(t, submit(large), http.StatusRequestEntityTooLarge, "256 MiB")
	if _, err := os.Stat(a.recovery.root); !os.IsNotExist(err) {
		t.Fatalf("una petición no autorizada creó un destino: %v", err)
	}
	assertResponse(t, submit(uploadRequest(true, a.csrfKey, "", backup, false)), http.StatusBadRequest, "carga de la copia quedó incompleta")
	assertResponse(t, upload(true, a.csrfKey, "", []byte("copia inválida")), http.StatusUnprocessableEntity, errInvalidHistoryBackup.Error())
	if entries, err := os.ReadDir(a.recovery.root); err != nil || len(entries) != 0 {
		t.Fatalf("la validación fallida dejó archivos: %v (%v)", entries, err)
	}
	assertResponse(t, upload(true, a.csrfKey, "", backup), http.StatusSeeOther)
	active := a.recovery.active
	if active == nil || active.app.cookieName == a.cookieName {
		t.Fatal("el historial recuperado no tiene una sesión independiente")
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
		"Copias recuperadas", active.entry.ID, "· "+size)
	open := url.Values{"csrf": {a.csrfKey}, "copia": {"../historial"}}
	assertResponse(t, call(http.MethodPost, path+"/abrir", open).Result(), http.StatusNotFound)
	open.Set("copia", active.entry.ID)
	assertResponse(t, call(http.MethodPost, path+"/abrir", open).Result(), http.StatusSeeOther)
	if reopened := a.recovery.active; reopened == nil || reopened.entry.ID != active.entry.ID ||
		reopened.entry.Folder != active.entry.Folder || reopened.app.launchURL() == link {
		t.Fatal("no se reabrió la misma copia con una nueva sesión")
	}
	if _, err := history.entry(ctx, newID); err != nil {
		t.Fatalf("el historial original cambió: %v", err)
	}
}
