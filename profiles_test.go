package main

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestProfilesMigrateExistingHistory(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	old, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer old.db.Close()
	entry := historyEntry{ID: "previo", Source: "ejemplo.xml", ImportedAt: time.Now()}
	if err := old.save(ctx, entry, "hash", exampleXML, []byte("informe previo")); err != nil {
		t.Fatal(err)
	}
	// Reconstruye el estado de la versión anterior en una base de datos temporal.
	if _, err := old.db.ExecContext(ctx, `DROP TABLE scan_runs; DROP TABLE scan_profiles; PRAGMA user_version = 1`); err != nil {
		t.Fatal(err)
	}
	if err := old.db.Close(); err != nil {
		t.Fatal(err)
	}
	upgraded, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.db.Close()
	if report, err := upgraded.report(ctx, entry.ID); err != nil || string(report) != "informe previo" {
		t.Fatalf("informe previo tras la migración: %q (%v)", report, err)
	}
	if profiles, err := upgraded.profiles(ctx); err != nil || len(profiles) != 2 {
		t.Fatalf("plantillas tras la migración: %+v (%v)", profiles, err)
	}
	if err := upgraded.deleteProfile(ctx, "web"); err != nil {
		t.Fatal(err)
	}
	if err := upgraded.db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	if profiles, err := reopened.profiles(ctx); err != nil || len(profiles) != 1 || profiles[0].ID != "acceso-remoto" {
		t.Fatalf("el perfil eliminado reapareció: %+v (%v)", profiles, err)
	}
}

func TestProfilesCRUDAndReviewedSnapshot(t *testing.T) {
	t.Parallel()
	history, err := openHistory(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	a.scanner.resolve = func() (string, error) { return "nmap de prueba", nil }
	a.scanner.run = func(_ context.Context, _ string, spec scanSpec) ([]byte, error) {
		if spec.Target.String() != "127.0.0.1" || spec.Ports != "8080,443" || spec.ProfileName != "Prueba web" {
			t.Errorf("la ejecución perdió el perfil revisado: %+v", spec)
		}
		return exampleXML, nil
	}
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/perfiles", nil).Result(), http.StatusOK, "Acceso remoto", "Crear perfil")
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", nil).Result(), http.StatusForbidden)
	form := url.Values{"csrf": {a.csrfKey}, "name": {"Prueba web"}, "ports": {" 8080,443,443 "}}
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusConflict, "Ya existe un perfil")
	profiles, err := history.profiles(t.Context())
	if err != nil || len(profiles) != 3 || profiles[1].Name != "Prueba web" || profiles[1].Ports != "8080,443" {
		t.Fatalf("perfil creado: %+v (%v)", profiles, err)
	}
	base := "/perfiles/" + profiles[1].ID
	assertResponse(t, call(http.MethodGet, base+"/duplicar", nil).Result(), http.StatusOK, "Copia de Prueba web", "8080,443")
	form.Set("name", "Copia de Prueba web")
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, "/escaneos/nuevo", nil).Result(), http.StatusOK, "Prueba web", "Copia de Prueba web")
	review := call(http.MethodPost, "/escaneos/revisar", url.Values{
		"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "profile": {profiles[1].ID}, "ports": {"9999"},
	})
	markup := assertResponse(t, review.Result(), http.StatusOK, "Prueba web", "8080,443")
	if strings.Contains(markup, "9999") {
		t.Error("la lista manual sustituyó los puertos guardados")
	}
	form.Set("name", "Perfil editado")
	form.Set("ports", "0")
	assertResponse(t, call(http.MethodPost, base+"/editar", form).Result(), http.StatusUnprocessableEntity)
	form.Set("ports", "8443")
	assertResponse(t, call(http.MethodPost, base+"/editar", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, base+"/eliminar", nil).Result(), http.StatusOK, "Eliminar perfil", "Perfil editado")
	assertResponse(t, call(http.MethodPost, base+"/eliminar", url.Values{"csrf": {a.csrfKey}}).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, base+"/editar", nil).Result(), http.StatusNotFound)

	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", url.Values{
		"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"},
	}).Result(), http.StatusSeeOther)
	awaitScan(t, a.scanner)
	job := a.scanner.current()
	assertResponse(t, call(http.MethodGet, "/informes/"+job.ReportID, nil).Result(), http.StatusOK,
		"Perfil utilizado", "Prueba web", "8080,443")
}
