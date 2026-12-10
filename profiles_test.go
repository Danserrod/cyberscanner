package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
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
	dropHistoryIndexes(t, old.db)
	if _, err := old.db.ExecContext(ctx, `DROP TABLE scan_runs; DROP TABLE scan_profiles;
		ALTER TABLE imports DROP COLUMN observed_at; ALTER TABLE imports DROP COLUMN host_search; ALTER TABLE imports DROP COLUMN html_sha256;
		ALTER TABLE imports DROP COLUMN greeting_services;
		DROP TABLE scan_settings; DROP TABLE report_host_terms; DROP TABLE retention_holds; PRAGMA user_version = 1`); err != nil {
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
	if err := upgraded.deleteProfile(ctx, "web", 1); err != nil {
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
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.run = func(_ context.Context, _ string, args []string) ([]byte, scanDiagnostic, error) {
		if !strings.Contains(formatNmapArgs(args), " -p 8080,443 ") || args[len(args)-1] != "127.0.0.1" {
			t.Errorf("la ejecución perdió los argumentos del perfil revisado: %v", args)
		}
		return exampleXML, scanDiagnostic{}, nil
	}
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/perfiles", nil).Result(), http.StatusOK, "Acceso remoto", "Crear perfil")
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", nil).Result(), http.StatusForbidden)
	form := url.Values{"csrf": {a.csrfKey}, "name": {"Prueba web"}, "ports": {" 8080,443,443 "}, "read_greeting": {"yes"}}
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusConflict, "Ya existe un perfil")
	profiles, err := history.profiles(t.Context())
	if err != nil || len(profiles) != 3 || profiles[1].Name != "Prueba web" || profiles[1].Ports != "8080,443" || !profiles[1].ReadGreeting {
		t.Fatalf("perfil creado: %+v (%v)", profiles, err)
	}
	base := "/perfiles/" + profiles[1].ID
	assertResponse(t, call(http.MethodGet, base+"/duplicar", nil).Result(), http.StatusOK, "Copia de Prueba web", "8080,443", `id="read-greeting" name="read_greeting" type="checkbox" value="yes" aria-describedby="greeting-hint" checked`)
	form.Set("name", "Copia de Prueba web")
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, "/escaneos/nuevo", nil).Result(), http.StatusOK, "Prueba web", "Copia de Prueba web")
	review := call(http.MethodPost, "/escaneos/revisar", url.Values{
		"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "profile": {profiles[1].ID}, "ports": {"9999"},
	})
	markup := assertResponse(t, review.Result(), http.StatusOK, "Prueba web", "8080,443", "Lectura de saludos</dt><dd>Activada")
	if strings.Contains(markup, "9999") {
		t.Error("la lista manual sustituyó los puertos guardados")
	}
	form.Set("name", "Perfil editado")
	form.Set("revision", strconv.FormatInt(profiles[1].Revision, 10))
	form.Del("read_greeting")
	form.Set("ports", "0")
	assertResponse(t, call(http.MethodPost, base+"/editar", form).Result(), http.StatusUnprocessableEntity)
	form.Set("ports", "8443")
	assertResponse(t, call(http.MethodPost, base+"/editar", form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, base+"/eliminar", nil).Result(), http.StatusOK, "Eliminar perfil", "Perfil editado")
	assertResponse(t, call(http.MethodPost, base+"/eliminar", url.Values{"csrf": {a.csrfKey}, "revision": {"2"}}).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, base+"/editar", nil).Result(), http.StatusNotFound)

	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", url.Values{
		"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"}, "read_greeting": {"no"},
	}).Result(), http.StatusSeeOther)
	awaitScan(t, a.scanner)
	job := a.scanner.current()
	assertResponse(t, call(http.MethodGet, "/informes/"+job.ReportID, nil).Result(), http.StatusOK,
		"Perfil utilizado", "Prueba web", "8080,443", "Duración de la ejecución", job.Duration(),
		job.StartedDate(), job.FinishedDate())

	restarted := localTestHandler(newApp(history, a.host))
	response := restarted(http.MethodGet, "/informes/"+job.ReportID+"/evidencias.zip", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("no se pudo exportar el ZIP: %d %s", response.Code, response.Body)
	}
	var summary evidenceSummary
	files := readTestZip(t, response.Body.Bytes())
	if err := json.Unmarshal(files["evidencias.json"], &summary); err != nil {
		t.Fatal(err)
	}
	run := summary.Execution
	if run == nil || run.ID != job.ID || run.Target != "127.0.0.1" || run.Profile != "Prueba web" ||
		!slices.Equal(run.TCPPorts, []uint16{8080, 443}) || run.State != "completado" || !run.ReadGreeting ||
		run.StartedAt.UnixMilli() != job.StartedAt.UnixMilli() || run.FinishedAt.UnixMilli() != job.FinishedAt.UnixMilli() ||
		run.Invocation == nil || run.Invocation.ProfileRevision != profiles[1].Revision ||
		run.DurationMillis != max(0, job.FinishedAt.UnixMilli()-job.StartedAt.UnixMilli()) {
		t.Fatalf("instantánea de ejecución exportada: %+v", run)
	}
}

func TestProfileRejectsAnOlderDraft(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	call := localTestHandler(a)
	const edit = "/perfiles/web/editar"
	assertResponse(t, call(http.MethodGet, edit, nil).Result(), http.StatusOK,
		`name="revision" value="1"`, "Último guardado", "Sin fecha registrada")
	form := url.Values{"csrf": {a.csrfKey}, "name": {"Web actualizado"}, "ports": {"8443"}, "revision": {"1"}}
	assertResponse(t, call(http.MethodPost, edit, form).Result(), http.StatusSeeOther)

	form.Set("name", "Borrador anterior")
	form.Set("ports", "8080")
	assertResponse(t, call(http.MethodPost, edit, form).Result(), http.StatusConflict,
		"Abrir perfil actual", `value="Borrador anterior"`, "Web actualizado")
	form.Del("revision")
	assertResponse(t, call(http.MethodPost, edit, form).Result(), http.StatusConflict, "Abrir perfil actual")
	assertResponse(t, call(http.MethodPost, "/perfiles/web/eliminar", url.Values{
		"csrf": {a.csrfKey}, "revision": {"1"},
	}).Result(), http.StatusConflict, "Comprueba el perfil actual", "Web actualizado", "8443", `name="revision" value="2"`)
	got, err := history.profile(ctx, "web")
	if err != nil || got.Name != "Web actualizado" || got.Ports != "8443" || got.Revision != 2 || got.ModifiedAt.IsZero() {
		t.Fatalf("una edición anterior cambió el perfil: %+v (%v)", got, err)
	}
	assertResponse(t, call(http.MethodGet, edit, nil).Result(), http.StatusOK,
		`name="revision" value="2"`, got.ModifiedDate())

	assertResponse(t, call(http.MethodPost, "/perfiles/web/eliminar", url.Values{
		"csrf": {a.csrfKey}, "revision": {"2"},
	}).Result(), http.StatusSeeOther)
	form.Set("revision", "2")
	assertResponse(t, call(http.MethodPost, edit, form).Result(), http.StatusConflict,
		"guardar este borrador como perfil nuevo", `action="/perfiles/crear"`, `value="Borrador anterior"`, `value="8080"`)
	profiles, err := history.profiles(ctx)
	if err != nil || len(profiles) != 1 {
		t.Fatalf("una edición obsoleta volvió a guardar el perfil eliminado: %+v (%v)", profiles, err)
	}
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusSeeOther)
	profiles, err = history.profiles(ctx)
	if err != nil || len(profiles) != 2 {
		t.Fatalf("no se pudo guardar el perfil como nuevo: %+v (%v)", profiles, err)
	}
	for _, saved := range profiles {
		if saved.Name == "Borrador anterior" && saved.Ports == "8080" && saved.ID != "web" {
			return
		}
	}
	t.Fatal("el perfil nuevo perdió la configuración del borrador")
}

func TestProfileTemplatesOpenEditableDrafts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	a.scanner.resolve = func() (string, error) { return "nmap de prueba", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.certificateSource = func(string) (certificateInstallation, error) { return certificateInstallation{}, errCertificateScript }
	call := localTestHandler(a)
	initial, err := store.profiles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodGet, "/perfiles", nil).Result(), http.StatusOK,
		"Plantillas de perfiles", "plantilla=descubrimiento-basico", "plantilla=tcp-rapido", "plantilla=inventario-tcp", "plantilla=saludos",
		"plantilla=certificados-tls", "Certificados TLS · Revisar certificado TLS")
	assertResponse(t, call(http.MethodGet, "/perfiles?plantilla=desconocida", nil).Result(),
		http.StatusUnprocessableEntity, "plantillas de perfiles disponibles")
	quick := assertResponse(t, call(http.MethodGet, "/perfiles?plantilla=tcp-rapido", nil).Result(), http.StatusOK,
		"Crear perfil", `value="TCP rápido"`, `value="22,80,443"`, `value="15" placeholder="60"`)
	if strings.Contains(quick, "<th scope=\"row\">TCP rápido</th>") {
		t.Fatal("la plantilla apareció entre los perfiles guardados")
	}
	assertResponse(t, call(http.MethodGet, "/perfiles?plantilla=descubrimiento-basico", nil).Result(), http.StatusOK,
		`value="Descubrimiento básico"`, `value="22,443"`, `value="10" placeholder="60"`)
	assertResponse(t, call(http.MethodGet, "/perfiles?plantilla=inventario-tcp", nil).Result(), http.StatusOK,
		`value="Inventario de puertos TCP"`, `value="22,25,80,443,587,3389,8080,8443"`, `value="30" placeholder="60"`)
	assertResponse(t, call(http.MethodGet, "/perfiles?plantilla=certificados-tls", nil).Result(), http.StatusOK,
		`value="Certificados TLS"`, `value="443,8443"`, `aria-describedby="certificate-hint" checked`, errCertificateScript.Error())
	greeting := assertResponse(t, call(http.MethodGet, "/perfiles?plantilla=saludos", nil).Result(), http.StatusOK,
		`value="Saludos SSH y SMTP"`, `value="22,25,587"`, `value="30" placeholder="60"`)
	for _, line := range strings.Split(greeting, "\n") {
		if strings.Contains(line, `id="read-greeting"`) && !strings.Contains(line, "checked") {
			t.Fatal("la plantilla no marcó la lectura de saludos")
		}
		if strings.Contains(line, `id="read-certificate"`) && strings.Contains(line, "checked") {
			t.Fatal("la plantilla marcó la lectura de certificados")
		}
	}
	edited := url.Values{"csrf": {a.csrfKey}, "name": {"Copia de TCP rápido"}, "ports": {"8443"}, "timeout_seconds": {"11"}}
	assertResponse(t, call(http.MethodPost, "/perfiles/vista-previa", edited).Result(), http.StatusOK,
		"Vista previa de Nmap", "--host-timeout 26s", "-p 8443")
	profiles, err := store.profiles(ctx)
	if err != nil || !slices.Equal(profiles, initial) {
		t.Fatalf("abrir o revisar la plantilla modificó los perfiles: %+v (%v)", profiles, err)
	}
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", edited).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, "/perfiles", nil).Result(), http.StatusOK,
		"Copia de TCP rápido", "8443", "11 s")
	assertResponse(t, call(http.MethodGet, "/perfiles?plantilla=tcp-rapido", nil).Result(), http.StatusOK,
		`value="TCP rápido"`, `value="22,80,443"`)
}

func TestProfilePreviewPreservesSavedProfileAndScanReview(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	a.scanner.resolve = func() (string, error) { return "nmap de prueba", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.certificateSource = func(string) (certificateInstallation, error) {
		return certificateInstallation{directory: t.TempDir(), scriptSHA256: reviewedCertificateScript}, nil
	}
	a.scanner.run = func(context.Context, string, []string) ([]byte, scanDiagnostic, error) {
		t.Error("se intentó ejecutar un escaneo al ver el perfil")
		return nil, scanDiagnostic{}, nil
	}

	spec, err := parseScan("127.0.0.1", "22")
	if err != nil {
		t.Fatal(err)
	}
	review := a.scanner.prepare(spec, a.scanner.diagnose(t.Context()), scanDestination{}, "")
	original, err := history.profile(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	const edit = "/perfiles/web/vista-previa"
	assertResponse(t, call(http.MethodPost, edit, nil).Result(), http.StatusForbidden)
	form := url.Values{"csrf": {a.csrfKey}, "name": {"Borrador"}, "revision": {strconv.FormatInt(original.Revision, 10)}, "ports": {"0443, 443, 8443"}, "read_certificate": {"yes"}, "read_greeting": {"yes"}}
	assertResponse(t, call(http.MethodPost, edit, form).Result(), http.StatusOK,
		"Vista previa de Nmap", "Borrador", " -p 443,8443 ", "--script ssl-cert.nse",
		"--script-timeout 6s 127.0.0.1", "--script-timeout 6s -6 ::1", "lee los saludos iniciales",
		`formaction="/perfiles/web/vista-previa"`, `action="/perfiles/web/editar"`)
	if saved, err := history.profile(ctx, "web"); err != nil || saved != original {
		t.Fatalf("la vista previa cambió el perfil: %+v (%v)", saved, err)
	}
	if a.scanner.review.ID != review.ID || a.scanner.current().ID != "" {
		t.Fatal("la vista previa cambió una revisión de escaneo o inició una ejecución")
	}

	form.Set("ports", "443 --version")
	assertResponse(t, call(http.MethodPost, "/perfiles/vista-previa", form).Result(), http.StatusUnprocessableEntity)
	form.Set("ports", "443")
	a.scanner.certificateSource = func(string) (certificateInstallation, error) { return certificateInstallation{}, errCertificateScript }
	assertResponse(t, call(http.MethodPost, "/perfiles/vista-previa", form).Result(), http.StatusUnprocessableEntity, errCertificateScript.Error())
}
