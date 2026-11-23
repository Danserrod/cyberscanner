package main

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestProfileDocumentOpensAnEditableDraft(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	call := localTestHandler(a)

	source, err := store.profile(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	source.Name = "Inventario de Málaga"
	source.Ports = "443,8443"
	source.TimeoutSeconds = 17
	source.ReadGreeting = true
	if err := store.saveProfile(ctx, source); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodGet, "/perfiles", nil).Result(), http.StatusOK,
		"Importar perfil", "/perfiles/web/exportar")
	download := call(http.MethodGet, "/perfiles/web/exportar", nil)
	if download.Code != http.StatusOK || download.Header().Get("Content-Disposition") != `attachment; filename="CyberScanner-perfil.json"` {
		t.Fatalf("descarga del perfil inesperada: %d (%s)", download.Code, download.Header().Get("Content-Disposition"))
	}
	payload := download.Body.Bytes()
	decoded, err := readProfileDocument(payload)
	if err != nil || decoded.ID != "" || decoded.Revision != 0 || !decoded.ModifiedAt.IsZero() ||
		decoded.Name != source.Name || decoded.Ports != source.Ports || decoded.TimeoutSeconds != 17 || !decoded.ReadGreeting || decoded.ReadCertificate {
		t.Fatalf("perfil exportado inesperado: %+v (%v)", decoded, err)
	}

	upload := func(data []byte, csrf string) *http.Response {
		t.Helper()
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		if err := writer.WriteField("csrf", csrf); err != nil {
			t.Fatal(err)
		}
		file, err := writer.CreateFormFile("archivo", "intercambio.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "http://"+a.host+"/perfiles/importar", &body)
		request.Header.Set("Content-Type", writer.FormDataContentType())
		request.AddCookie(&http.Cookie{Name: a.cookieName, Value: a.sessionKey})
		response := httptest.NewRecorder()
		a.handler().ServeHTTP(response, request)
		return response.Result()
	}
	assertResponse(t, upload(payload, ""), http.StatusForbidden)
	assertResponse(t, upload(payload, a.csrfKey), http.StatusOK,
		"Borrador importado", `action="/perfiles/crear"`, `name="name" value="Inventario de Málaga"`,
		`name="ports" value="443,8443"`, `value="17"`, `aria-describedby="greeting-hint" checked`)
	assertResponse(t, upload(bytes.Repeat([]byte("x"), maxProfileDocument+1), a.csrfKey), http.StatusRequestEntityTooLarge, "límite de 8 KiB")
	assertResponse(t, upload(bytes.Replace(payload, []byte(`"version": 1`), []byte(`"version": 2`), 1), a.csrfKey),
		http.StatusUnprocessableEntity, "versión del perfil no son compatibles")
	withUnknown := append([]byte(`{"arguments":[] ,`), payload[1:]...)
	assertResponse(t, upload(withUnknown, a.csrfKey), http.StatusUnprocessableEntity, "campos conocidos")
	assertResponse(t, upload(append(bytes.Clone(payload), []byte("{}")...), a.csrfKey), http.StatusUnprocessableEntity, "un solo perfil")
	invalidTimeout := bytes.Replace(payload, []byte(`"timeout_seconds": 17`), []byte(`"timeout_seconds": 2`), 1)
	assertResponse(t, upload(invalidTimeout, a.csrfKey), http.StatusUnprocessableEntity, "5 y 60 segundos")
	if profiles, err := store.profiles(ctx); err != nil || len(profiles) != 2 {
		t.Fatalf("abrir el borrador modificó los perfiles: %v (%v)", profiles, err)
	}
	form := url.Values{"csrf": {a.csrfKey}, "name": {decoded.Name}, "ports": {decoded.Ports},
		"timeout_seconds": {"17"}, "read_greeting": {"yes"}}
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusConflict, errProfileNameTaken.Error())
	form.Set("name", "Perfil trasladado")
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusSeeOther)
	profiles, err := store.profiles(ctx)
	if err != nil || len(profiles) != 3 {
		t.Fatalf("no se guardó el borrador editado: %v (%v)", profiles, err)
	}
	for _, profile := range profiles {
		if profile.Name == "Perfil trasladado" && profile.Ports == source.Ports && profile.TimeoutSeconds == 17 && profile.ReadGreeting {
			return
		}
	}
	t.Fatal("el perfil guardado perdió opciones")
}

func TestProfileDocumentValidatesPortsAndExplicitFlags(t *testing.T) {
	t.Parallel()
	const document = `{"format":"cyberscanner-profile","version":1,"name":"TLS","ports":"443,8443-8444","timeout_seconds":25,"read_certificate":true}`
	profile, err := readProfileDocument([]byte(document))
	if err != nil || profile.Ports != "443,8443,8444" || profile.ReadGreeting || !profile.ReadCertificate {
		t.Fatalf("opciones del documento: %+v (%v)", profile, err)
	}
	if _, err := readProfileDocument(bytes.ReplaceAll([]byte(document), []byte("8443-8444"), []byte("0"))); err == nil {
		t.Fatal("se permitió un puerto no válido")
	}
}
