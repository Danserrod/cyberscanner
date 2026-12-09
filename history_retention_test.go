package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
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

func TestHistoryRetentionPreviewIsReadOnly(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	cutoff := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -31)
	old, recent := cutoff.Add(-time.Millisecond).UnixMilli(), cutoff.UnixMilli()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	addReport := func(id, name string, at int64) {
		t.Helper()
		_, err := tx.ExecContext(ctx, `INSERT INTO imports
			(id, source, version, imported_at, hosts, open_ports, xml_sha256, original_xml, report_html)
			VALUES (?, ?, '', ?, 1, 0, '', ?, ?)`, id, name, at, []byte("xml"), []byte("html"))
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range retentionPerPage {
		addReport(fmt.Sprintf("importado-%02d", i), "Informe <de prueba>", old)
	}
	addReport("informe-generado", "Informe de ejecución antigua", recent)
	addReport("informe-reciente", "Informe de ejecución reciente", old)
	addReport("importado-limite", "Informe en la fecha de corte", recent)

	addRun := func(id, state string, finished any, report any, partial []byte, diagnostic string) {
		t.Helper()
		_, err := tx.ExecContext(ctx, `INSERT INTO scan_runs
			(id, target, ports, profile_name, state, started_at, finished_at, report_id, partial_xml, diagnostic)
			VALUES (?, '127.0.0.1', '443', 'Web', ?, ?, ?, ?, ?, ?)`,
			id, state, old, finished, report, partial, diagnostic)
		if err != nil {
			t.Fatal(err)
		}
	}
	partial, diagnostic := []byte("<nmaprun>"), "Diagnóstico"
	addRun("ejecucion-cancelada", "cancelado", old, nil, partial, diagnostic)
	addRun("ejecucion-antigua", "completado", old, "informe-generado", nil, "")
	addRun("ejecucion-reciente", "completado", recent, "informe-reciente", nil, "")
	addRun("ejecucion-activa", "en curso", nil, nil, nil, "")
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}

	last, err := store.retentionPreview(ctx, retentionSelection{Cutoff: cutoff}, 12)
	if err != nil {
		t.Fatal(err)
	}
	wantReportBytes := int64((retentionPerPage + 1) * len("xmlhtml"))
	wantSize := wantReportBytes + int64(len(partial)+len(diagnostic))
	if last.Reports != retentionPerPage+1 || last.Runs != 2 || last.EvidenceBytes() != wantSize ||
		last.ReportBytes != wantReportBytes || last.PartialBytes != int64(len(partial)) ||
		last.DiagnosticBytes != int64(len(diagnostic)) ||
		last.Page != 2 || last.Pages != 2 || len(last.Entries) != 3 || last.Entries[2].ID != "informe-generado" {
		t.Fatalf("vista previa inesperada: %+v", last)
	}

	const route = "/historial/copia"
	pinned := route + "?antiguedad=30&corte=" + cutoff.Format(time.DateOnly)
	a := newApp(store, "127.0.0.1:8080")
	call := localTestHandler(a)
	guest := httptest.NewRecorder()
	a.handler().ServeHTTP(guest, httptest.NewRequest(http.MethodGet, "http://"+a.host+route+"?antiguedad=30", nil))
	assertResponse(t, guest.Result(), http.StatusUnauthorized)
	first := assertResponse(t, call(http.MethodGet, pinned, nil).Result(), http.StatusOK,
		"Vista previa de caducidad", "/escaneos/ejecucion-antigua", "/escaneos/ejecucion-cancelada",
		"Informe &lt;de prueba&gt;", "Página 1 de 2",
		"antiguedad=30&amp;corte="+cutoff.Format(time.DateOnly)+"&amp;pagina=2#resultado-caducidad",
		"Las comparaciones", formatByteSize(wantSize),
		"<dt>HTML y XML de informes</dt><dd>"+formatByteSize(wantReportBytes)+"</dd>",
		"<dt>XML parciales</dt><dd>"+formatByteSize(int64(len(partial)))+"</dd>",
		"<dt>Diagnósticos</dt><dd>"+formatByteSize(int64(len(diagnostic)))+"</dd>")
	for _, hidden := range []string{"ejecucion-activa", "ejecucion-reciente", "informe-reciente", "importado-limite"} {
		if strings.Contains(first, hidden) {
			t.Fatalf("se incluyó un registro fuera del corte: %s", hidden)
		}
	}
	assertResponse(t, call(http.MethodGet, pinned+"&pagina=2", nil).Result(), http.StatusOK,
		"/informes/informe-generado", "Página 2 de 2", "Página anterior")
	assertResponse(t, call(http.MethodGet, route+"?antiguedad=30&pagina=2", nil).Result(), http.StatusOK,
		"/informes/importado-limite")
	assertResponse(t, call(http.MethodGet, route+"?antiguedad=30&corte=2000-02-30", nil).Result(), http.StatusUnprocessableEntity,
		"La fecha de corte no es válida")
	assertResponse(t, call(http.MethodGet, route+"?antiguedad=30&corte="+time.Now().UTC().Format(time.DateOnly), nil).Result(),
		http.StatusUnprocessableEntity, "La fecha de corte no es válida")
	assertResponse(t, call(http.MethodGet, route+"?antiguedad=36500", nil).Result(), http.StatusOK,
		"No hay registros anteriores a esa fecha.")
	assertResponse(t, call(http.MethodGet, route+"?antiguedad=0", nil).Result(), http.StatusUnprocessableEntity,
		"Introduce un número entero de días")
	assertResponse(t, call(http.MethodGet, route+"?antiguedad=30&pagina=-1", nil).Result(), http.StatusUnprocessableEntity,
		"Elige un número de página válido.")

	const downloadPath = "/historial/copia/caducidad.json"
	pinnedDownload := downloadPath + "?antiguedad=30&corte=" + cutoff.Format(time.DateOnly)
	if !strings.Contains(first, downloadPath+"?antiguedad=30&amp;corte="+cutoff.Format(time.DateOnly)) {
		t.Fatal("el enlace de descarga no conserva la fecha de corte")
	}
	guestDownload := httptest.NewRecorder()
	a.handler().ServeHTTP(guestDownload, httptest.NewRequest(http.MethodGet, "http://"+a.host+pinnedDownload, nil))
	assertResponse(t, guestDownload.Result(), http.StatusUnauthorized)

	download := call(http.MethodGet, pinnedDownload, nil).Result()
	body := assertResponse(t, download, http.StatusOK)
	if download.Header.Get("Content-Type") != "application/json; charset=utf-8" ||
		download.Header.Get("Content-Disposition") != `attachment; filename="CyberScanner-caducidad-`+cutoff.Format(time.DateOnly)+`.json"` ||
		download.Header.Get("Content-Length") != fmt.Sprint(len(body)) {
		t.Fatalf("cabeceras de descarga inesperadas: %v", download.Header)
	}
	var document struct {
		SchemaVersion int                      `json:"schema_version"`
		Preview       retentionDocumentSummary `json:"preview"`
		Entries       []retentionEntry         `json:"entries"`
	}
	if err := json.Unmarshal([]byte(body), &document); err != nil {
		t.Fatal(err)
	}
	firstPage, err := store.retentionPreview(ctx, retentionSelection{Cutoff: cutoff}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if document.SchemaVersion != 1 || document.Preview.AgeDays != 30 || !document.Preview.Cutoff.Equal(cutoff) ||
		document.Preview.Order != "date" || document.Preview.ArchiveKey != firstPage.ArchiveKey ||
		document.Preview.Totals != firstPage.retentionTotals ||
		!slices.Equal(document.Entries, append(firstPage.Entries, last.Entries...)) {
		t.Fatalf("el documento no coincide con todas las páginas de la vista: %+v", document)
	}
	sorted := assertResponse(t, call(http.MethodGet, pinned+"&orden=tamano", nil).Result(),
		http.StatusOK, "Ordenar por antigüedad", "orden=tamano&amp;pagina=2")
	if strings.Index(sorted, "/escaneos/ejecucion-cancelada") > strings.Index(sorted, "/informes/importado-00") {
		t.Fatal("las evidencias más grandes deben aparecer primero")
	}
	sortedDownload := assertResponse(t, call(http.MethodGet, pinnedDownload+"&orden=tamano", nil).Result(), http.StatusOK)
	if err := json.Unmarshal([]byte(sortedDownload), &document); err != nil {
		t.Fatal(err)
	}
	if document.Preview.Order != "size" || document.Preview.Totals != firstPage.retentionTotals ||
		len(document.Entries) != 28 || document.Entries[0].ID != "ejecucion-cancelada" {
		t.Fatalf("la descarga no conserva el orden de la vista: %+v", document)
	}
	assertResponse(t, call(http.MethodGet, downloadPath+"?antiguedad=36500", nil).Result(),
		http.StatusOK, `"entries":[]`)
	assertResponse(t, call(http.MethodGet, downloadPath+"?antiguedad=30&corte=2000-02-30", nil).Result(),
		http.StatusUnprocessableEntity, "La fecha de corte no es válida")

	compareMarkup := assertResponse(t, call(http.MethodGet, pinned+"&comparar=29", nil).Result(), http.StatusOK,
		"Plazo comparado de 29 días", cutoff.AddDate(0, 0, 1).Format(dateLayout),
		"antiguedad=30&amp;comparar=29&amp;corte="+cutoff.Format(time.DateOnly)+"&amp;pagina=2")
	if !strings.Contains(compareMarkup, "<dt>Informes afectados</dt><dd>28</dd>") ||
		!strings.Contains(compareMarkup, "<dt>Ejecuciones afectadas</dt><dd>3</dd>") {
		t.Fatal("el resumen del segundo plazo no coincide con sus registros")
	}
	comparedJSON := assertResponse(t, call(http.MethodGet, pinnedDownload+"&comparar=29", nil).Result(), http.StatusOK)
	if err := json.Unmarshal([]byte(comparedJSON), &document); err != nil {
		t.Fatal(err)
	}
	options := retentionCLIOptions{Days: "30", Compare: "29", Cutoff: cutoff.Format(time.DateOnly)}
	var terminal bytes.Buffer
	if err := options.write(ctx, &terminal, filepath.Dir(store.path)); err != nil {
		t.Fatal(err)
	}
	if terminal.String() != comparedJSON {
		t.Fatal("la vista previa desde terminal difiere de la descarga JSON")
	}
	alt := document.Preview.Comparison
	if alt == nil || alt.AgeDays != 29 || !alt.Cutoff.Equal(cutoff.AddDate(0, 0, 1)) ||
		alt.Totals.Reports != 28 || alt.Totals.Runs != 3 ||
		alt.Totals.ReportBytes != wantReportBytes+2*int64(len("xmlhtml")) ||
		document.Preview.Totals != firstPage.retentionTotals ||
		!slices.Equal(document.Entries, append(firstPage.Entries, last.Entries...)) {
		t.Fatalf("el JSON no conserva el plazo comparado y el listado principal: %+v", document)
	}
	assertResponse(t, call(http.MethodGet, pinned+"&comparar=0", nil).Result(), http.StatusUnprocessableEntity,
		"Elige un plazo comparado válido")
	const archivePath = "/historial/copia/caducidad.db"
	pinnedArchive := archivePath + "?antiguedad=30&corte=" + cutoff.Format(time.DateOnly)
	if len(firstPage.ArchiveKey) != 64 || firstPage.ArchiveKey != last.ArchiveKey ||
		!strings.Contains(first, archivePath+"?antiguedad=30&amp;corte="+cutoff.Format(time.DateOnly)+"&amp;seleccion="+firstPage.ArchiveKey) {
		t.Fatal("el formulario de copia no conserva la fecha de corte y la selección")
	}
	assertResponse(t, call(http.MethodPost, pinnedArchive, nil).Result(), http.StatusForbidden)
	form := url.Values{"csrf": {a.csrfKey}}
	assertResponse(t, call(http.MethodPost, pinnedArchive, form).Result(),
		http.StatusUnprocessableEntity, "Actualiza la vista previa")
	assertResponse(t, call(http.MethodPost, archivePath+"?antiguedad=36500&seleccion="+firstPage.ArchiveKey, form).Result(),
		http.StatusUnprocessableEntity, errEmptyRetentionArchive.Error())
	assertResponse(t, call(http.MethodPost, pinnedArchive+"&seleccion="+strings.Repeat("0", 64), form).Result(),
		http.StatusConflict, errChangedRetentionArchive.Error())
	response := call(http.MethodPost, pinnedArchive+"&seleccion="+firstPage.ArchiveKey, form)
	data := response.Body.Bytes()
	if response.Code != http.StatusOK || response.Header().Get("Content-Length") != fmt.Sprint(len(data)) ||
		!bytes.HasPrefix(data, []byte("SQLite format 3")) {
		t.Fatalf("la descarga no es una copia SQLite: %d", response.Code)
	}
	for _, excluded := range []string{"ejecucion-activa", "ejecucion-reciente", "Informe de ejecución reciente", "importado-limite"} {
		if bytes.Contains(data, []byte(excluded)) {
			t.Fatalf("la copia contiene datos fuera del corte: %s", excluded)
		}
	}
	dir := t.TempDir()
	archive := filepath.Join(dir, "seleccion.db")
	if err := os.WriteFile(archive, data, 0o600); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(dir, "recuperado")
	if err := restoreHistory(ctx, archive, restored, restoreOptions{expectedHash: sha256Hex(data)}); err != nil {
		t.Fatalf("no se puede recuperar la copia de registros: %v", err)
	}
	history, err := openHistory(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	var reports, runs int
	if err := history.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM imports), (SELECT count(*) FROM scan_runs)`).
		Scan(&reports, &runs); err != nil || reports != last.Reports || runs != last.Runs {
		t.Fatalf("registros en la copia: %d informes y %d ejecuciones (%v)", reports, runs, err)
	}
	for _, expected := range append(firstPage.Entries, last.Entries...) {
		var storedID string
		if expected.IsReport {
			err = history.db.QueryRowContext(ctx, `SELECT id FROM imports WHERE id = ?`, expected.ID).Scan(&storedID)
		} else {
			err = history.db.QueryRowContext(ctx, `SELECT id FROM scan_runs WHERE id = ?`, expected.ID).Scan(&storedID)
		}
		if err != nil || storedID != expected.ID {
			t.Fatalf("el registro %s falta en la copia: %v", expected.ID, err)
		}
	}

	followAction := func(markup, label string) string {
		t.Helper()
		_, target, found := strings.Cut(markup, `aria-label="`+label+`" href="`)
		if !found {
			t.Fatalf("falta la acción de la tabla %q", label)
		}
		href, _, _ := strings.Cut(target, `"`)
		address, err := url.Parse(html.UnescapeString(href))
		if err != nil || address.Path != route || address.Fragment != "resultado-caducidad" {
			t.Fatalf("enlace de caducidad inesperado: %q (%v)", href, err)
		}
		query := address.Query()
		if query.Get("corte") != cutoff.Format(time.DateOnly) || query.Get("comparar") != "29" ||
			query.Get("orden") != "tamano" || query.Get("pagina") != "2" {
			t.Fatalf("la acción no conservó la vista previa: %s", address)
		}
		return assertResponse(t, call(http.MethodGet, address.RequestURI(), nil).Result(), http.StatusOK)
	}
	sortedSecond := assertResponse(t, call(http.MethodGet, pinned+"&comparar=29&orden=tamano&pagina=2", nil).Result(), http.StatusOK,
		`href="/escaneos/ejecucion-antigua"`, `href="/informes/informe-generado"`, "Página 2 de 2")
	protected := followAction(sortedSecond, "Conservar ejecucion-antigua")
	if !strings.Contains(protected, "Registros protegidos en esta vista previa") ||
		strings.Contains(protected, `href="/escaneos/ejecucion-antigua"`) ||
		strings.Contains(protected, `href="/informes/informe-generado"`) {
		t.Fatal("la acción de conservar debe excluir la ejecución elegida y su informe")
	}
	reinstated := followAction(protected, "Quitar protección de ejecucion-antigua")
	if strings.Contains(reinstated, "Registros protegidos en esta vista previa") ||
		!strings.Contains(reinstated, `href="/escaneos/ejecucion-antigua"`) ||
		!strings.Contains(reinstated, `href="/informes/informe-generado"`) {
		t.Fatal("quitar la protección debe devolver la ejecución elegida y su informe a la vista")
	}

	after, err := os.ReadFile(store.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("la vista previa modificó el historial: %v", err)
	}
}

func TestSuggestedRetentionDaysAreLocalAndReadOnly(t *testing.T) {
	t.Parallel()
	ctx, directory := t.Context(), t.TempDir()
	store, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	if err := store.saveScanPolicy(ctx, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	report, err := a.persistReport(ctx, "Ejemplo para configurar la caducidad", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	const settings = "/configuracion/caducidad"
	assertResponse(t, call(http.MethodPost, settings, nil).Result(), http.StatusForbidden)
	assertResponse(t, call(http.MethodGet, "/historial/copia", nil).Result(), http.StatusOK, `value="90"`)
	form := url.Values{"csrf": {a.csrfKey}, "retention_days": {"36501"}}
	assertResponse(t, call(http.MethodPost, settings, form).Result(), http.StatusUnprocessableEntity,
		"Introduce un número entero de días", `value="36501"`)
	assertResponse(t, call(http.MethodGet, "/historial/copia", nil).Result(), http.StatusOK, `value="90"`)
	form.Set("retention_days", "180")
	assertResponse(t, call(http.MethodPost, settings, form).Result(), http.StatusSeeOther)
	assertResponse(t, call(http.MethodGet, "/configuracion?plazo_guardado=1", nil).Result(), http.StatusOK,
		`value="180"`, "Plazo sugerido guardado.", "127.0.0.1")
	assertResponse(t, call(http.MethodGet, "/historial/copia", nil).Result(), http.StatusOK, `value="180"`)
	assertResponse(t, call(http.MethodGet, "/historial/copia?antiguedad=30", nil).Result(), http.StatusOK, `value="30"`)
	if _, err := store.entry(ctx, report); err != nil {
		t.Fatalf("guardar el plazo modificó el historial: %v", err)
	}
	if err := store.db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.db.Close()
	if days, err := reopened.suggestedRetentionDays(ctx); err != nil || days != 180 {
		t.Fatalf("el plazo guardado no se conservó al reiniciar: %d (%v)", days, err)
	}
	if _, err := reopened.db.ExecContext(ctx, "PRAGMA ignore_check_constraints=ON; UPDATE scan_settings SET retention_days = 0"); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyHistoryBackupFile(ctx, reopened.path, "", false); !errors.Is(err, errInvalidHistoryBackup) ||
		!strings.Contains(err.Error(), "plazo de caducidad no válido") {
		t.Fatalf("se aceptó una copia con un plazo inválido: %v", err)
	}
}

func TestRetentionArchiveRejectsAReplacementWithMatchingTotals(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	cutoff := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -31)
	id, err := a.persistReport(ctx, "Informe ficticio", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE imports SET imported_at = ? WHERE id = ?", cutoff.UnixMilli()-1, id); err != nil {
		t.Fatal(err)
	}
	selection := retentionSelection{Days: 30, Cutoff: cutoff}
	first, err := store.retentionPreview(ctx, selection, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "UPDATE imports SET id = 'reemplazo' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	current, err := store.retentionPreview(ctx, selection, 1)
	if err != nil {
		t.Fatal(err)
	}
	if current.retentionTotals != first.retentionTotals || current.ArchiveKey == first.ArchiveKey {
		t.Fatalf("la sustitución tiene que mantener los recuentos y cambiar la huella")
	}
	request := selection.query()
	request.Set("seleccion", first.ArchiveKey)
	call := localTestHandler(a)
	form := url.Values{"csrf": {a.csrfKey}}
	assertResponse(t, call(http.MethodPost, "/historial/copia/caducidad.db?"+request.Encode(), form).Result(),
		http.StatusConflict, errChangedRetentionArchive.Error())
	request.Set("seleccion", current.ArchiveKey)
	assertResponse(t, call(http.MethodPost, "/historial/copia/caducidad.db?"+request.Encode(), form).Result(),
		http.StatusOK, "SQLite format 3")

	destination := filepath.Join(t.TempDir(), "selección de prueba")
	options := retentionCLIOptions{Days: "30", Cutoff: cutoff.Format(time.DateOnly), ArchiveDir: destination, ArchiveKey: first.ArchiveKey}
	var output bytes.Buffer
	if err := options.write(ctx, &output, filepath.Dir(store.path)); !errors.Is(err, errChangedRetentionArchive) {
		t.Fatalf("la copia obsoleta desde terminal devolvió %v", err)
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("quedó una carpeta de copia incompleta: %v", err)
	}
	options.ArchiveKey = current.ArchiveKey
	if err := options.write(ctx, &output, filepath.Dir(store.path)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(destination, historyFilename))
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256Hex(data)
	manifest, err := os.ReadFile(filepath.Join(destination, historyBackupManifest))
	if err != nil || string(manifest) != expected+"  "+historyFilename+"\n" ||
		!strings.Contains(output.String(), expected) {
		t.Fatalf("manifiesto inesperado: %s (%v)", manifest, err)
	}
}

func TestRetentionRevisionTracksSelectedEvidenceAndRunChanges(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	cutoff := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -90)
	old := cutoff.UnixMilli() - 1
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := store.db.ExecContext(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"primero", "segundo", "protegido"} {
		exec(`INSERT INTO imports (id,source,version,imported_at,hosts,open_ports,xml_sha256,original_xml,report_html)
			VALUES (?,?,'',?,0,0,'',X'58',X'59')`, id, id, old)
	}
	exec(`INSERT INTO scan_runs (id,target,ports,profile_name,state,started_at,finished_at,report_id,diagnostic)
		VALUES ('ejecucion','192.0.2.20','443','','completado',?,?,'primero','antes')`, old, old)
	selection := retentionSelection{Days: 90, Cutoff: cutoff, Excluded: []string{"protegido"}}
	preview := func() retentionPreview {
		t.Helper()
		view, err := store.retentionPreview(ctx, selection, 1)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	previous := preview()
	exec("UPDATE imports SET report_html = X'5A', html_sha256 = ? WHERE id = 'protegido'", sha256Hex([]byte("Z")))
	if current := preview(); current.ArchiveKey != previous.ArchiveKey {
		t.Fatal("cambió la revisión al modificar un informe protegido")
	}
	for _, change := range []struct {
		sql  string
		args []any
	}{
		{"UPDATE imports SET report_html = X'5A', html_sha256 = ? WHERE id = 'primero'", []any{sha256Hex([]byte("Z"))}},
		{"UPDATE scan_runs SET report_id = 'segundo' WHERE id = 'ejecucion'", nil},
		{"UPDATE scan_runs SET state = 'fallido' WHERE id = 'ejecucion'", nil},
		{"UPDATE scan_runs SET diagnostic = 'luego' WHERE id = 'ejecucion'", nil},
	} {
		exec(change.sql, change.args...)
		current := preview()
		if current.retentionTotals != previous.retentionTotals || current.ArchiveKey == previous.ArchiveKey {
			t.Fatalf("cambio con recuentos iguales no invalidó la revisión: %s", change.sql)
		}
		if _, err := store.retentionArchive(ctx, t.TempDir(), selection, previous.ArchiveKey); !errors.Is(err, errChangedRetentionArchive) {
			t.Fatalf("se permitió archivar una selección anterior: %v", err)
		}
		if err := store.removeRetentionSelection(ctx, selection, previous.ArchiveKey); !errors.Is(err, errRetentionRemovalChanged) {
			t.Fatalf("se permitió retirar una selección anterior: %v", err)
		}
		previous = current
	}
}

func TestSavedRetentionHoldsCoverLinkedRecordsAndFollowManualDeletion(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	cutoff := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -90)
	old := cutoff.UnixMilli() - 1
	for _, id := range []string{"compartido", "pendiente"} {
		if _, err := store.db.ExecContext(ctx, `INSERT INTO imports(id,source,version,imported_at,hosts,open_ports,xml_sha256,original_xml,report_html)
			VALUES (?,?,'',?,0,0,'',X'58',X'59')`, id, id, old); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"primera", "segunda"} {
		if _, err := store.db.ExecContext(ctx, `INSERT INTO scan_runs(id,target,ports,profile_name,state,started_at,finished_at,report_id)
			VALUES (?,'192.0.2.20','443','','completado',?,?,'compartido')`, id, old, old); err != nil {
			t.Fatal(err)
		}
	}
	selection := retentionSelection{Days: 90, Cutoff: cutoff}
	oldView, err := store.retentionPreview(ctx, selection, 1)
	if err != nil || len(oldView.Entries) != 4 {
		t.Fatalf("selección inicial: %+v (%v)", oldView.Entries, err)
	}
	if err := store.changeRetentionHold(ctx, "primera", "ejecucion", true); err != nil {
		t.Fatal(err)
	}
	if err := store.changeRetentionHold(ctx, "primera", "ejecucion", true); err != nil {
		t.Fatal(err)
	}
	holds, err := store.retentionHolds(ctx, 1, "")
	if err != nil || holds.Total != 1 || holds.Entries[0].ID != "primera" {
		t.Fatalf("protección guardada: %+v (%v)", holds, err)
	}
	protected, err := store.retentionPreview(ctx, selection, 1)
	if err != nil || len(protected.Entries) != 1 || protected.Entries[0].ID != "pendiente" {
		t.Fatalf("las evidencias vinculadas quedaron en la selección: %+v (%v)", protected.Entries, err)
	}
	if err := store.removeRetentionSelection(ctx, selection, oldView.ArchiveKey); !errors.Is(err, errRetentionRemovalChanged) {
		t.Fatalf("la retirada mantuvo una revisión anterior a la protección: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, "DELETE FROM scan_runs WHERE id = 'primera'"); err != nil {
		t.Fatal(err)
	}
	holds, err = store.retentionHolds(ctx, 1, "")
	if err != nil || holds.Total != 0 {
		t.Fatalf("la retirada manual dejó una protección huérfana: %+v (%v)", holds, err)
	}
}

func TestSelectiveArchiveUsesOneSmallDatabaseAndPreservesMetadata(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer source.db.Close()
	a := newApp(source, "127.0.0.1:8080")
	chosen, err := a.persistReport(ctx, "Informe a conservar", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	recent, err := a.persistReport(ctx, "Informe fuera del corte", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}

	cutoff := time.Now().UTC().Truncate(24 * time.Hour)
	before := cutoff.UnixMilli() - 1000
	if _, err := source.db.ExecContext(ctx, `UPDATE imports SET rowid = 502, imported_at = ? WHERE id = ?`, before, chosen); err != nil {
		t.Fatal(err)
	}
	if _, err := source.db.ExecContext(ctx, `UPDATE imports SET report_html = zeroblob(?) WHERE id = ?`, 8<<20, recent); err != nil {
		t.Fatal(err)
	}
	// Una ejecución antigua comparte un informe con una ejecución posterior al corte.
	if _, err := source.db.ExecContext(ctx, `INSERT INTO scan_runs
		(rowid,id,target,ports,profile_name,state,started_at,finished_at,report_id,diagnostic,exit_code)
		VALUES (721,'ejecucion-antigua','127.0.0.1','443','Web','completado',?,?,?,'Diagnóstico archivado',0),
		       (722,'ejecucion-reciente','127.0.0.1','443','Web','completado',?,?,?,'',0)`,
		before-1000, before, recent, cutoff.UnixMilli()-1000, cutoff.UnixMilli(), recent); err != nil {
		t.Fatal(err)
	}
	if err := source.saveProfile(ctx, scanProfile{ID: "web", Revision: 1, Name: "Perfil actualizado", Ports: "8443"}); err != nil {
		t.Fatal(err)
	}
	if _, err := source.db.ExecContext(ctx, `UPDATE scan_settings SET allowed_ips = '127.0.0.1' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if err := source.saveSuggestedRetentionDays(ctx, 120); err != nil {
		t.Fatal(err)
	}

	wantProfile, err := source.profile(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	view, err := source.retentionPreview(ctx, retentionSelection{Cutoff: cutoff}, 1)
	if err != nil || view.Reports != 1 || view.Runs != 1 {
		t.Fatalf("selección inesperada: %+v (%v)", view, err)
	}
	workspace := t.TempDir()
	file, err := source.retentionArchive(ctx, workspace, retentionSelection{Cutoff: cutoff}, view.ArchiveKey)
	if err != nil {
		t.Fatal(err)
	}
	items, err := os.ReadDir(workspace)
	if err != nil || len(items) != 1 || items[0].Name() != retentionArchiveFilename {
		t.Fatalf("archivos temporales del archivo: %v (%v)", items, err)
	}
	size, err := items[0].Info()
	if err != nil || size.Size() >= 1<<20 {
		t.Fatalf("la copia selectiva incluyó bytes ajenos: %v (%v)", size, err)
	}
	if err := checkHistoryBackup(ctx, file, nil); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", historyBackupDSN(file))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	archive := &historyStore{db: db, path: file}
	gotProfile, err := archive.profile(ctx, "web")
	if err != nil || gotProfile != wantProfile {
		t.Fatalf("el perfil archivado perdió su revisión o fecha: %+v (%v)", gotProfile, err)
	}
	var id string
	var rowid int64
	if err := db.QueryRowContext(ctx, "SELECT id, rowid FROM imports").Scan(&id, &rowid); err != nil || id != chosen || rowid != 502 {
		t.Fatalf("informe archivado inesperado: %s, %d (%v)", id, rowid, err)
	}
	var reportID sql.NullString
	var diagnostic string
	if err := db.QueryRowContext(ctx, "SELECT rowid, report_id, diagnostic FROM scan_runs WHERE id = 'ejecucion-antigua'").
		Scan(&rowid, &reportID, &diagnostic); err != nil || rowid != 721 || reportID.Valid || diagnostic != "Diagnóstico archivado" {
		t.Fatalf("ejecución archivada inesperada: %d, %+v, %s (%v)", rowid, reportID, diagnostic, err)
	}
	var policy string
	if err := db.QueryRowContext(ctx, "SELECT allowed_ips FROM scan_settings WHERE id = 1").Scan(&policy); err != nil || policy != "127.0.0.1" {
		t.Fatalf("ajustes archivados inesperados: %q (%v)", policy, err)
	}
	if days, err := archive.suggestedRetentionDays(ctx); err != nil || days != 120 {
		t.Fatalf("el plazo de caducidad no se conservó en la copia: %d (%v)", days, err)
	}
	var sourceSize int
	if err := source.db.QueryRowContext(ctx, "SELECT octet_length(report_html) FROM imports WHERE id = ?", recent).
		Scan(&sourceSize); err != nil || sourceSize != 8<<20 {
		t.Fatalf("cambió el informe excluido: %d (%v)", sourceSize, err)
	}
}

func TestRetentionRemovalRequiresConfirmationAndPreservesExclusions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	cutoff := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -90)
	old, recent := cutoff.Add(-time.Millisecond).UnixMilli(), cutoff.UnixMilli()
	addReport := func(id string, at int64) {
		t.Helper()
		if _, err := store.db.ExecContext(ctx, `INSERT INTO imports (id,source,version,imported_at,hosts,open_ports,xml_sha256,original_xml,report_html)
			VALUES (?,?,'',?,0,0,'',X'58',X'59')`, id, id, at); err != nil {
			t.Fatal(err)
		}
	}
	addRun := func(id, state string, finished any, report any) {
		t.Helper()
		if _, err := store.db.ExecContext(ctx, `INSERT INTO scan_runs (id,target,ports,profile_name,state,started_at,finished_at,report_id)
			VALUES (?,'192.0.2.20','443','',?,?,?,?)`, id, state, old, finished, report); err != nil {
			t.Fatal(err)
		}
	}
	addReport("informe-retirar", recent)
	addReport("importado-retirar", old)
	addReport("informe-incidente", old)
	addReport("informe-compartido", old)
	addReport("informe-activo", old)
	addReport("informe-corte", recent)
	addRun("ejecucion-retirar", "completado", old, "informe-retirar")
	addRun("ejecucion-incidente", "completado", old, "informe-incidente")
	addRun("ejecucion-vinculada", "completado", old, "informe-incidente")
	addRun("ejecucion-anterior-compartida", "completado", old, "informe-compartido")
	addRun("ejecucion-reciente-compartida", "completado", recent, "informe-compartido")
	addRun("ejecucion-activa", "en curso", nil, "informe-activo")

	a := newApp(store, "127.0.0.1:8080")
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, "/historial/copia", nil).Result(), http.StatusOK, `value="90"`)
	query := url.Values{"antiguedad": {"90"}, "corte": {cutoff.Format(time.DateOnly)}, "conservar": {"ejecucion-incidente"}}
	pageURL := "/historial/copia?" + query.Encode()
	page := assertResponse(t, call(http.MethodGet, pageURL, nil).Result(), http.StatusOK,
		"Revisar retirada", "informe-retirar", "importado-retirar", "ejecucion-anterior-compartida")
	for _, id := range []string{"informe-incidente", "ejecucion-vinculada", "informe-compartido", "informe-activo", "informe-corte"} {
		if strings.Contains(page, id) {
			t.Fatalf("se incluyó un registro fuera de la selección: %s", id)
		}
	}
	bad := url.Values{"antiguedad": {"90"}, "corte": {cutoff.Format(time.DateOnly)}, "conservar": {"identificador-erroneo"}}
	assertResponse(t, call(http.MethodGet, "/historial/copia?"+bad.Encode(), nil).Result(), http.StatusUnprocessableEntity,
		"Algún identificador")

	selection, err := readRetentionSelection(query, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	makeReview := func() (string, url.Values) {
		t.Helper()
		preview, err := store.retentionPreview(ctx, selection, 1)
		if err != nil {
			t.Fatal(err)
		}
		query.Set("seleccion", preview.ArchiveKey)
		path := retentionRemovalPath + "?" + query.Encode()
		confirmation := a.retentionConfirmation(selection, preview.ArchiveKey)
		assertResponse(t, call(http.MethodGet, path, nil).Result(), http.StatusOK, "Revisar retirada de evidencias",
			"Descargar copia de la selección", "Confirmo la retirada", confirmation)
		return path, url.Values{"csrf": {a.csrfKey}, "revision": {confirmation}, "confirmar": {"si"}}
	}

	path, form := makeReview()
	assertResponse(t, call(http.MethodPost, path, nil).Result(), http.StatusForbidden)
	assertResponse(t, call(http.MethodPost, path, url.Values{"csrf": {a.csrfKey}}).Result(),
		http.StatusUnprocessableEntity, "Abre la revisión")
	pinned := query.Get("corte")
	query.Set("corte", cutoff.AddDate(0, 0, -1).Format(time.DateOnly))
	assertResponse(t, call(http.MethodPost, retentionRemovalPath+"?"+query.Encode(), form).Result(),
		http.StatusUnprocessableEntity, "Abre la revisión")
	query.Set("corte", pinned)
	if _, err := store.db.ExecContext(ctx, `UPDATE imports SET id = 'importado-sustituido' WHERE id = 'importado-retirar'`); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodPost, path, form).Result(), http.StatusConflict, "La selección cambió")
	path, form = makeReview()

	// Un error en la segunda baja debe revertir también la primera.
	if _, err := store.db.ExecContext(ctx, `CREATE TRIGGER prueba_baja BEFORE DELETE ON imports
		BEGIN SELECT RAISE(ABORT, 'baja ficticia interrumpida'); END`); err != nil {
		t.Fatal(err)
	}
	assertResponse(t, call(http.MethodPost, path, form).Result(), http.StatusInternalServerError)
	if _, err := store.scanRun(ctx, "ejecucion-retirar"); err != nil {
		t.Fatalf("se eliminó una ejecución pese a fallar la retirada: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, "DROP TRIGGER prueba_baja"); err != nil {
		t.Fatal(err)
	}

	archive := call(http.MethodPost, "/historial/copia/caducidad.db?"+query.Encode(), url.Values{"csrf": {a.csrfKey}})
	if archive.Code != http.StatusOK {
		t.Fatalf("la copia de la selección devolvió %d", archive.Code)
	}
	dbCopy := filepath.Join(t.TempDir(), "seleccion.db")
	if err := os.WriteFile(dbCopy, archive.Body.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	check, err := verifyHistoryBackupFile(ctx, dbCopy, "", false)
	if err != nil || check.Reports != 2 || check.Runs != 2 {
		t.Fatalf("la copia difiere de la selección: %+v (%v)", check, err)
	}

	deleted := call(http.MethodPost, path, form)
	if deleted.Code != http.StatusSeeOther {
		t.Fatalf("confirmar retirada devolvió %d: %s", deleted.Code, deleted.Body.String())
	}
	redirect, _, _ := strings.Cut(deleted.Header().Get("Location"), "#")
	assertResponse(t, call(http.MethodGet, redirect, nil).Result(), http.StatusOK,
		"Se retiraron los registros de la selección confirmada.")
	assertResponse(t, call(http.MethodPost, path, form).Result(), http.StatusConflict, "La selección cambió")
	for _, id := range []string{"informe-retirar", "importado-sustituido"} {
		if _, err := store.entry(ctx, id); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("el informe %s sigue presente: %v", id, err)
		}
	}
	for _, id := range []string{"ejecucion-retirar", "ejecucion-anterior-compartida"} {
		if _, err := store.scanRun(ctx, id); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("la ejecución %s sigue presente: %v", id, err)
		}
	}
	for _, id := range []string{"informe-incidente", "informe-compartido", "informe-activo", "informe-corte"} {
		if _, err := store.entry(ctx, id); err != nil {
			t.Errorf("el informe %s se perdió: %v", id, err)
		}
	}
	for _, id := range []string{"ejecucion-incidente", "ejecucion-vinculada", "ejecucion-reciente-compartida", "ejecucion-activa"} {
		run, err := store.scanRun(ctx, id)
		if err != nil || run.ReportID == "" {
			t.Errorf("se perdió la ejecución conservada %s o su informe: %+v (%v)", id, run, err)
		}
	}
}
