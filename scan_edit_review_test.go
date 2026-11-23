package main

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestEditScanReviewKeepsDraftAndRequiresNewConfirmation(t *testing.T) {
	t.Parallel()
	store, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.lookupIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, nil
	}
	a.scanner.run = func(context.Context, string, []string) ([]byte, scanDiagnostic, error) {
		t.Error("editar el borrador inició una ejecución")
		return nil, scanDiagnostic{}, nil
	}
	defer a.scanner.shutdown()
	call := localTestHandler(a)

	input := url.Values{
		"csrf": {a.csrfKey}, "target": {"localhost"}, "target_ip": {"127.0.0.1"},
		"ports": {"443,80-81"}, "timeout_seconds": {"17"}, "read_greeting": {"yes"},
	}
	review := func() string {
		t.Helper()
		assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK,
			`formaction="/escaneos/editar-revision" formnovalidate`)
		return a.scanner.review.ID
	}
	id := review()
	edit := url.Values{"review": {id}}
	assertResponse(t, call(http.MethodPost, "/escaneos/editar-revision", edit).Result(), http.StatusForbidden)
	edit.Set("csrf", a.csrfKey)
	draft := assertResponse(t, call(http.MethodPost, "/escaneos/editar-revision", edit).Result(), http.StatusOK,
		`name="target" type="text" value="localhost"`, `name="ports" type="text" value="443,80,81"`,
		`value="17"`, `aria-describedby="greeting-hint" checked`)
	if strings.Contains(draft, `name="authorized"`) {
		t.Fatal("el borrador reutilizó la declaración de permiso")
	}
	edit.Set("authorized", "yes")
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", edit).Result(), http.StatusConflict, errReviewExpired.Error())
	assertResponse(t, call(http.MethodPost, "/escaneos/editar-revision", edit).Result(), http.StatusConflict, errReviewExpired.Error())

	input.Set("profile", "web")
	edit.Set("review", review())
	draft = assertResponse(t, call(http.MethodPost, "/escaneos/editar-revision", edit).Result(), http.StatusOK,
		`value="web" data-ports="80,443"`, `data-read-certificate="false" selected`)
	if strings.Contains(draft, "el perfil cambió") {
		t.Fatal("un perfil vigente se cargó como escaneo personalizado")
	}

	edit.Set("review", review())
	profile, err := store.profile(t.Context(), "web")
	if err != nil {
		t.Fatal(err)
	}
	profile.Ports = "8443"
	if err := store.saveProfile(t.Context(), profile); err != nil {
		t.Fatal(err)
	}
	draft = assertResponse(t, call(http.MethodPost, "/escaneos/editar-revision", edit).Result(), http.StatusOK,
		"el perfil cambió", `name="ports" type="text" value="80,443"`, `value="web" data-ports="8443"`)
	if strings.Contains(draft, `data-read-certificate="false" selected`) {
		t.Fatal("el borrador seleccionó un perfil distinto al revisado")
	}
}
