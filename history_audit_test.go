package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestHistoryEvidenceAuditUsesSavedFingerprints(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	folder := t.TempDir()
	store, err := openHistory(ctx, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	app := newApp(store, "127.0.0.1:8080")
	reportID, err := app.persistReport(ctx, "Ejemplo", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	const route = "/historial/copia/revisar-evidencias"
	call := localTestHandler(app)
	assertResponse(t, call(http.MethodGet, "/historial/copia", nil).Result(), http.StatusOK, "Comprobar evidencias del historial actual")
	assertResponse(t, call(http.MethodPost, route, nil).Result(), http.StatusForbidden)
	assertResponse(t, call(http.MethodPost, route+"?formato=json", nil).Result(), http.StatusForbidden)
	guest := httptest.NewRecorder()
	app.handler().ServeHTTP(guest, httptest.NewRequest(http.MethodPost, "http://"+app.host+route, nil))
	assertResponse(t, guest.Result(), http.StatusUnauthorized)

	form := url.Values{"csrf": {app.csrfKey}}
	assertResponse(t, call(http.MethodPost, route, form).Result(), http.StatusOK, "Las huellas registradas coinciden.")
	if _, err := store.db.ExecContext(ctx, `UPDATE imports SET original_xml = 'XML cambiado', html_sha256 = '' WHERE id = ?`, reportID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `INSERT INTO scan_runs
		(id, target, ports, profile_name, state, started_at, finished_at, partial_xml_sha256)
		VALUES ('parcial-ausente', '127.0.0.1', '443', '', 'cancelado', 1000, 2000, ?)`, sha256Hex([]byte("<nmaprun>"))); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := auditHistoryEvidence(ctx, folder, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := &backupEvidenceCheck{Unrecorded: 1, Changed: 1, Missing: 1, Issues: []backupEvidenceIssue{
		{ID: reportID, Kind: "report_xml", Problem: "changed"},
		{ID: "parcial-ausente", Kind: "partial_xml", Problem: "missing"},
	}}
	if audit.SchemaVersion != 1 || audit.HistorySchema != historySchemaVersion || !reflect.DeepEqual(audit.Evidence, want) {
		t.Fatalf("comprobación inesperada: %+v", audit.Evidence)
	}

	assertResponse(t, call(http.MethodPost, route, form).Result(), http.StatusUnprocessableEntity,
		"/informes/"+reportID+"/evidencias", "/escaneos/parcial-ausente", "Huella distinta", "Ausente")
	download := call(http.MethodPost, route+"?formato=json", form)
	if download.Code != http.StatusOK || download.Header().Get("Content-Type") != "application/json" ||
		!strings.Contains(download.Header().Get("Content-Disposition"), "auditoria-evidencias.json") {
		t.Fatalf("la auditoría JSON devolvió %d (%s)", download.Code, download.Header().Get("Content-Type"))
	}
	var document historyEvidenceAudit
	if err := json.Unmarshal(download.Body.Bytes(), &document); err != nil || !reflect.DeepEqual(document, audit) {
		t.Fatalf("el JSON del navegador perdió resultados: %+v (%v)", document, err)
	}
	copied := filepath.Join(t.TempDir(), "copia")
	if _, err := createHistoryBackup(ctx, folder, copied); err != nil {
		t.Fatal(err)
	}
	certificate, err := verifyHistoryBackupFile(ctx, filepath.Join(copied, historyFilename), "", true)
	if err != nil || !reflect.DeepEqual(certificate.Evidence, want) {
		t.Fatalf("la verificación de la copia obtuvo %+v (%v)", certificate.Evidence, err)
	}
	after, err := os.ReadFile(store.path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("la auditoría modificó el archivo del historial: %v", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := auditHistoryEvidence(canceled, folder, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("la comprobación cancelada devolvió %v", err)
	}
}

func TestEvidenceAuditKeepsCountsWhenDetailsAreLimited(t *testing.T) {
	t.Parallel()
	ctx, directory := t.Context(), t.TempDir()
	store, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	// La evidencia grande comprueba que se leen todos los fragmentos incluso si se limitan las discrepancias.
	if err := store.save(ctx, historyEntry{ID: "informe-válido", Source: "Inventario ficticio"},
		sha256Hex(exampleXML), exampleXML, bytes.Repeat([]byte("A"), (4<<20)+37)); err != nil {
		t.Fatal(err)
	}

	const affected = webEvidenceIssueLimit + 17
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for index := range affected {
		id := fmt.Sprintf("informe-%03d", index)
		if _, err := tx.ExecContext(ctx, `INSERT INTO imports
			(id, source, version, imported_at, hosts, open_ports, xml_sha256, original_xml, report_html)
			VALUES (?, 'Inventario incompleto', '', 0, 0, 0, '', X'', X'')`, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	result, err := auditHistoryEvidence(ctx, directory, 3)
	if err != nil || result.Evidence.Verified != 2 || result.Evidence.Missing != affected*2 ||
		!result.Evidence.HasIssues() || len(result.Evidence.Issues) != 3 || result.Evidence.Omitted != affected*2-3 {
		t.Fatalf("la auditoría limitada perdió recuentos: %+v (%v)", result.Evidence, err)
	}
	for i, issue := range result.Evidence.Issues {
		if issue.ID != fmt.Sprintf("informe-%03d", i) || issue.Kind != "report_xml" {
			t.Fatalf("orden de discrepancias inesperado: %+v", issue)
		}
	}

	const route = "/historial/copia/revisar-evidencias"
	call := localTestHandler(a)
	form := url.Values{"csrf": {a.csrfKey}}
	view := assertResponse(t, call(http.MethodPost, route, form).Result(),
		http.StatusUnprocessableEntity, "primeras 100 discrepancias", "se omiten 134", "informe-099")
	if strings.Contains(view, "informe-100") {
		t.Fatal("la vista devolvió discrepancias por encima del límite")
	}
	download := call(http.MethodPost, route+"?formato=json", form)
	var document historyEvidenceAudit
	if err := json.Unmarshal(download.Body.Bytes(), &document); err != nil || download.Code != http.StatusOK ||
		document.Evidence == nil || document.Evidence.Missing != affected*2 || len(document.Evidence.Issues) != webEvidenceIssueLimit ||
		document.Evidence.Omitted != affected*2-webEvidenceIssueLimit {
		t.Fatalf("la descarga de auditoría perdió los recuentos: %+v (%v)", document.Evidence, err)
	}
	data, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	webCopy, err := verifyHistoryBackupFromReader(ctx, bytes.NewReader(data), backupVerificationOptions{
		expectedHash: sha256Hex(data), checkEvidence: true, issueLimit: webEvidenceIssueLimit,
	})
	if err != nil || webCopy.Evidence.Verified != 2 || webCopy.Evidence.Missing != affected*2 ||
		len(webCopy.Evidence.Issues) != webEvidenceIssueLimit || webCopy.Evidence.Omitted != affected*2-webEvidenceIssueLimit {
		t.Fatalf("la verificación web de la copia no aplicó el mismo límite: %+v (%v)", webCopy.Evidence, err)
	}
	completeCopy, err := verifyHistoryBackupFile(ctx, store.path, sha256Hex(data), true)
	if err != nil || len(completeCopy.Evidence.Issues) != affected*2 || completeCopy.Evidence.Omitted != 0 {
		t.Fatalf("se perdió el listado completo por terminal: %+v (%v)", completeCopy.Evidence, err)
	}
}

func TestHistoryEvidenceAuditReadsBytesAcrossChunkBoundary(t *testing.T) {
	t.Parallel()
	ctx, directory := t.Context(), t.TempDir()
	store, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	sizes := []int64{backupEvidenceChunkSize - 1, backupEvidenceChunkSize, backupEvidenceChunkSize + 1}
	for _, size := range sizes {
		id := fmt.Sprintf("informe-%d", size)
		html := bytes.Repeat([]byte("X"), int(size))
		copy(html, []byte("á\x00é"))
		if err := store.save(ctx, historyEntry{ID: id, Source: "Informe ficticio"}, sha256Hex(exampleXML), exampleXML, html); err != nil {
			t.Fatal(err)
		}
		if _, err := store.db.ExecContext(ctx, `UPDATE imports SET report_html = CAST(report_html AS TEXT) WHERE id = ?`, id); err != nil {
			t.Fatal(err)
		}
	}
	audit, err := auditHistoryEvidence(ctx, directory, 0)
	if err != nil || audit.Evidence.Verified != 6 || audit.Evidence.HasIssues() {
		t.Fatalf("la auditoría no conservó los bytes alrededor del límite: %+v (%v)", audit, err)
	}
	id := fmt.Sprintf("informe-%d", sizes[2])
	changed := bytes.Repeat([]byte("X"), int(sizes[2]))
	copy(changed, []byte("á\x00é"))
	changed[len(changed)-1] = 'Y'
	if _, err := store.db.ExecContext(ctx, `UPDATE imports SET report_html = CAST(? AS TEXT) WHERE id = ?`, changed, id); err != nil {
		t.Fatal(err)
	}
	audit, err = auditHistoryEvidence(ctx, directory, 0)
	if err != nil || audit.Evidence.Verified != 5 || audit.Evidence.Changed != 1 ||
		len(audit.Evidence.Issues) != 1 || audit.Evidence.Issues[0].ID != id {
		t.Fatalf("la auditoría perdió una modificación en el último fragmento: %+v (%v)", audit, err)
	}
}
