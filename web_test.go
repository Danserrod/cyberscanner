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

func TestImportAndReopenHistory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	server, a, client, closeServer := startTestApp(t, dir)
	assertResponse(t, get(t, client, server.URL+"/"), http.StatusUnauthorized)
	launch := get(t, client, a.launchURL())
	if launch.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Error("el navegador no debe reenviar el enlace de sesión")
	}
	assertResponse(t, launch, http.StatusSeeOther)
	home := get(t, client, server.URL+"/")
	if home.Header.Get("Referrer-Policy") != "same-origin" {
		t.Error("el formulario debe conservar su origen en solicitudes locales")
	}
	assertResponse(t, home, http.StatusOK, "Aquí aparecerán los informes")

	data := url.Values{"csrf": {a.csrfKey}}
	response, err := client.PostForm(server.URL+"/importar-ejemplo", data)
	if err != nil {
		t.Fatal(err)
	}
	reportPath := response.Header.Get("Location")
	assertResponse(t, response, http.StatusSeeOther)
	if !strings.HasPrefix(reportPath, "/informes/") {
		t.Fatalf("ruta de informe inesperada: %q", reportPath)
	}
	report := assertResponse(t, get(t, client, server.URL+reportPath), http.StatusOK,
		"Informe de inventario", "web.example.test", "2001:db8::20", "OpenSSH 9.6", "445/tcp", "Estimada por puerto", "<dd>3</dd>")
	downloaded := get(t, client, server.URL+reportPath+"/descargar")
	if !strings.HasPrefix(downloaded.Header.Get("Content-Disposition"), "attachment") {
		t.Error("el HTML debe descargarse como archivo")
	}
	if body := assertResponse(t, downloaded, http.StatusOK); body != report {
		t.Error("la descarga debe coincidir con el HTML guardado")
	}
	if body := assertResponse(t, get(t, client, server.URL+reportPath+"/xml"), http.StatusOK); body != string(exampleXML) {
		t.Error("el XML original no se conservó byte a byte")
	}
	if info, err := os.Stat(a.history.path); err != nil || info.Size() == 0 {
		t.Fatalf("el historial debe guardarse en %s: %v", a.history.path, err)
	}
	closeServer()

	restarted, newApp, newClient, _ := startTestApp(t, dir)
	assertResponse(t, get(t, newClient, newApp.launchURL()), http.StatusSeeOther)
	assertResponse(t, get(t, newClient, restarted.URL+"/"), http.StatusOK, "nmap-ejemplo.xml", reportPath)
	if body := assertResponse(t, get(t, newClient, restarted.URL+reportPath), http.StatusOK); body != report {
		t.Error("el informe cambió al reabrir el historial")
	}
}

func TestImportFileValidationAndLocalSession(t *testing.T) {
	t.Parallel()
	server, a, client, _ := startTestApp(t, t.TempDir())
	assertResponse(t, get(t, client, a.launchURL()), http.StatusSeeOther)
	assertResponse(t, get(t, client, server.URL+"/estilos.css"), http.StatusOK, ".import-grid")

	form := url.Values{"csrf": {a.csrfKey}}.Encode()
	request, err := http.NewRequest(http.MethodPost, server.URL+"/importar-ejemplo", strings.NewReader(form))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", "http://127.0.0.1:1")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	assertResponse(t, response, http.StatusForbidden)
	request, err = http.NewRequest(http.MethodGet, server.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "otro.example.test"
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	assertResponse(t, response, http.StatusBadRequest)
	assertResponse(t, upload(t, client, server.URL, "", exampleXML), http.StatusForbidden)
	assertResponse(t, upload(t, client, server.URL, a.csrfKey, []byte(`<nmaprun scanner="nmap"><host>`)),
		http.StatusUnprocessableEntity, "XML de Nmap válida o está incompleto")
	assertResponse(t, upload(t, client, server.URL, a.csrfKey, bytes.Repeat([]byte("a"), maxXMLSize+1)),
		http.StatusRequestEntityTooLarge, "límite de 4 MiB")
	assertResponse(t, get(t, client, server.URL+"/"), http.StatusOK, "Aquí aparecerán los informes")

	xml := bytes.Replace(exampleXML, []byte("web.example.test"), []byte("&lt;script&gt;ejemplo&lt;/script&gt;"), 1)
	response = upload(t, client, server.URL, a.csrfKey, xml)
	reportPath := response.Header.Get("Location")
	assertResponse(t, response, http.StatusSeeOther)
	body := assertResponse(t, get(t, client, server.URL+reportPath), http.StatusOK, "&lt;script&gt;ejemplo&lt;/script&gt;")
	if strings.Contains(body, "<script>") {
		t.Error("el nombre de equipo se interpretó como HTML activo")
	}
}

func TestLocalSessionChecksOriginForReadsAndWrites(t *testing.T) {
	t.Parallel()
	server, a, client, _ := startTestApp(t, t.TempDir())
	assertResponse(t, get(t, client, a.launchURL()), http.StatusSeeOther)
	id, err := a.persistReport(t.Context(), "Prueba de sesión local", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	const foreignOrigin = "http://127.0.0.1:1"
	for _, test := range []struct {
		method, path, origin, site string
		want                       int
	}{
		{http.MethodGet, "/informes/" + id, foreignOrigin, "", http.StatusForbidden},
		{http.MethodGet, "/informes/" + id + "/evidencias.zip", "", "cross-site", http.StatusForbidden},
		{http.MethodHead, "/informes/" + id + "/evidencias.zip", foreignOrigin, "", http.StatusForbidden},
		{http.MethodGet, "/informes/" + id + "/evidencias.zip", server.URL, "same-origin", http.StatusOK},
		{http.MethodGet, "/", "", "same-site", http.StatusOK}, // La sesión recuperada se abre en otro puerto local.
		{http.MethodPost, "/importar-ejemplo", "", "same-site", http.StatusForbidden},
		{http.MethodPost, "/importar-ejemplo", "", "cross-site", http.StatusForbidden},
	} {
		form := url.Values{"csrf": {a.csrfKey}}.Encode()
		var body io.Reader
		if test.method == http.MethodPost {
			body = strings.NewReader(form)
		}
		request, err := http.NewRequest(test.method, server.URL+test.path, body)
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if test.origin != "" {
			request.Header.Set("Origin", test.origin)
		}
		if test.site != "" {
			request.Header.Set("Sec-Fetch-Site", test.site)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		assertResponse(t, response, test.want)
	}
	list, err := a.history.reportPage(t.Context(), historyFilter{}, 1)
	if err != nil || list.Total != 1 {
		t.Fatalf("una solicitud rechazada modificó el historial: %d (%v)", list.Total, err)
	}
}

func startTestApp(t *testing.T, dir string) (*httptest.Server, *app, *http.Client, func()) {
	t.Helper()
	history, err := openHistory(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	a := newApp(history, server.Listener.Addr().String())
	server.Config.Handler = a.handler()
	server.Start()
	closeServer := func() {
		server.Close()
		_ = history.db.Close()
	}
	t.Cleanup(closeServer)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return server, a, client, closeServer
}

func get(t *testing.T, client *http.Client, uri string) *http.Response {
	t.Helper()
	response, err := client.Get(uri)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func upload(t *testing.T, client *http.Client, base, csrf string, xml []byte) *http.Response {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("csrf", csrf); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("xml", "inventario.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(xml); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	response, err := client.Post(base+"/importar", writer.FormDataContentType(), &body)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func assertResponse(t *testing.T, response *http.Response, status int, fragments ...string) string {
	t.Helper()
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	if response.StatusCode != status {
		t.Fatalf("estado %d, se esperaba %d: %.350s", response.StatusCode, status, body)
	}
	for _, fragment := range fragments {
		if !strings.Contains(body, fragment) {
			t.Errorf("falta %q en la respuesta", fragment)
		}
	}
	return body
}

func localTestHandler(a *app) func(string, string, url.Values) *httptest.ResponseRecorder {
	handler := a.handler()
	return func(method, route string, form url.Values) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "http://"+a.host+route, strings.NewReader(form.Encode()))
		request.AddCookie(&http.Cookie{Name: a.cookieName, Value: a.sessionKey})
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://"+a.host)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
}

func TestImportBatchIsAtomic(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")

	type uploadFile struct {
		name string
		data []byte
	}
	importFiles := func(files ...uploadFile) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("csrf", a.csrfKey); err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			part, err := writer.CreateFormFile("xml", file.name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := part.Write(file.data); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "http://"+a.host+"/importar", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		request.AddCookie(&http.Cookie{Name: a.cookieName, Value: a.sessionKey})
		response := httptest.NewRecorder()
		a.handler().ServeHTTP(response, request)
		return response
	}

	first := uploadFile{name: "primero.xml", data: exampleXML}
	second := uploadFile{name: "segundo.xml", data: exampleXML}
	assertResponse(t, importFiles(first, uploadFile{name: "incompleto.xml", data: []byte("<nmaprun>")}).Result(),
		http.StatusUnprocessableEntity, "incompleto.xml")
	var count int
	if err := history.db.QueryRowContext(ctx, "SELECT count(*) FROM imports").Scan(&count); err != nil || count != 0 {
		t.Fatalf("un lote inválido guardó %d informes (%v)", count, err)
	}
	response := importFiles(first, second).Result()
	if response.Header.Get("Location") != "/?importados=2#historial" {
		t.Fatalf("destino de la importación: %v", response.Header)
	}
	assertResponse(t, response, http.StatusSeeOther)
	assertResponse(t, localTestHandler(a)(http.MethodGet, "/?importados=2", nil).Result(),
		http.StatusOK, "2 informes importados.", first.name, second.name, "multiple")

	for _, file := range []uploadFile{first, second} {
		var id string
		if err := history.db.QueryRowContext(ctx, "SELECT id FROM imports WHERE source = ?", file.name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		original, err := history.original(ctx, id)
		if err != nil || !bytes.Equal(original, file.data) {
			t.Fatalf("el XML original de %s cambió: %v", file.name, err)
		}
	}
	if _, err := history.db.ExecContext(ctx, `CREATE TRIGGER test_import_failure BEFORE INSERT ON imports
		WHEN NEW.source = 'rechazado.xml' BEGIN SELECT RAISE(ABORT, 'fallo de prueba'); END`); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, importFiles(first, uploadFile{name: "rechazado.xml", data: exampleXML}).Result(),
		http.StatusInternalServerError)
	if err := history.db.QueryRowContext(ctx, "SELECT count(*) FROM imports").Scan(&count); err != nil || count != 2 {
		t.Fatalf("un fallo de escritura dejó %d informes (%v)", count, err)
	}
	tooMany := make([]uploadFile, maxImportBatch+1)
	for i := range tooMany {
		tooMany[i] = first
	}
	assertResponse(t, importFiles(tooMany...).Result(), http.StatusRequestEntityTooLarge, "Selecciona hasta 8 archivos")
}

func TestImportXMLPathsUsesSameAtomicHistory(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	root := t.TempDir()
	first := filepath.Join(root, "primer XML.xml")
	second := filepath.Join(root, "segundo XML.xml")
	truncated := filepath.Join(root, "truncado.xml")
	data := bytes.Replace(exampleXML, []byte("web.example.test"), []byte("segundo.example.test"), 1)
	for name, contents := range map[string][]byte{first: exampleXML, second: data, truncated: []byte("<nmaprun>")} {
		if err := os.WriteFile(name, contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	directory := filepath.Join(root, "historial importado")
	entries, err := importXMLPaths(ctx, directory, xmlPaths{first, second})
	if err != nil || len(entries) != 2 || entries[0].ID == entries[1].ID ||
		entries[0].Source != filepath.Base(first) || entries[1].Source != filepath.Base(second) {
		t.Fatalf("lote por terminal inesperado: %+v (%v)", entries, err)
	}
	if _, err := importXMLPaths(ctx, directory, xmlPaths{first, truncated}); !errors.Is(err, errInvalidInventory) {
		t.Fatalf("se aceptó un lote con un informe truncado: %v", err)
	}
	history, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	var count int
	if err := history.db.QueryRowContext(ctx, "SELECT count(*) FROM imports").Scan(&count); err != nil || count != 2 {
		t.Fatalf("el lote inválido alteró el historial: %d informes (%v)", count, err)
	}
	for i, want := range [][]byte{exampleXML, data} {
		stored, err := history.original(ctx, entries[i].ID)
		if err != nil || !bytes.Equal(stored, want) {
			t.Fatalf("el resultado %d no conservó su XML original: %v", i, err)
		}
	}
}
