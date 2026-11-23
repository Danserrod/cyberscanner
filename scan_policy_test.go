package main

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestScanScopeRestrictsTargetsAndInvalidatesReview(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.run = func(context.Context, string, []string) ([]byte, scanDiagnostic, error) {
		t.Error("se inició un escaneo no permitido")
		return nil, scanDiagnostic{}, nil
	}
	a.scanner.lookupIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	call := localTestHandler(a)

	form := url.Values{"csrf": {a.csrfKey}, "allowed_ips": {"127.0.0.0/8"}}
	assertResponse(t, call(http.MethodPost, "/configuracion", nil).Result(), http.StatusForbidden)
	assertResponse(t, call(http.MethodPost, "/configuracion", form).Result(), http.StatusUnprocessableEntity)
	form.Set("allowed_ips", "127.0.0.1, ::ffff:127.0.0.1")
	assertResponse(t, call(http.MethodPost, "/configuracion", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, "/configuracion?guardada=1", nil).Result(), http.StatusOK,
		"Alcance guardado", ">127.0.0.1</textarea>")

	input := url.Values{"csrf": {a.csrfKey}, "target": {"::1"}, "ports": {"443"}}
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusUnprocessableEntity, errScanPolicyTarget.Error())
	input.Set("target", "localhost")
	selection := assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK,
		"Direcciones resueltas", `name="target_ip" value="127.0.0.1"`)
	if strings.Contains(selection, `name="target_ip" value="::1"`) {
		t.Fatal("la dirección excluida estaba disponible en el selector")
	}
	input.Set("target_ip", "127.0.0.1")
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK, "Dirección incluida en la lista permitida")
	ticket := url.Values{"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"}}
	form.Set("allowed_ips", "::1")
	assertResponse(t, call(http.MethodPost, "/configuracion", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusConflict,
		errScanPolicyReview.Error(), `name="target" type="text" value="localhost"`, `name="ports" type="text" value="443"`)
	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	job := scanJob{ID: "ambito-antiguo", Spec: spec, StartedAt: time.Now(), State: "en curso"}
	if err := history.beginScan(ctx, job, "127.0.0.1"); err != errScanPolicyReview {
		t.Fatalf("el registro de la ejecución empleó un alcance anterior: %v", err)
	}

	form.Set("allowed_ips", "")
	assertResponse(t, call(http.MethodPost, "/configuracion", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusConflict, errReviewExpired.Error())
}
