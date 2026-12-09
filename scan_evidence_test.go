package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScanPartialXMLChecksSavedFingerprint(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	store, err := openHistory(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()

	spec, err := parseScan("127.0.0.1", "443")
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now().UTC()
	job := scanJob{ID: "parcial", Spec: spec, State: "en curso", StartedAt: started}
	if err := store.beginScan(ctx, job, ""); err != nil {
		t.Fatal(err)
	}
	job.State, job.FinishedAt = "cancelado", started
	job.Diagnostic.Output = "diagnóstico de prueba"
	partial := []byte("<nmaprun>")
	if err := store.finishScan(ctx, job, partial); err != nil {
		t.Fatal(err)
	}
	const route = "/escaneos/parcial"
	hashed := sha256Hex(partial)
	assertBundle := func(a *app, expectedXML []byte, hash, issue string) {
		t.Helper()
		response := localTestHandler(a)(http.MethodGet, route+"/evidencias.zip", nil)
		if response.Code != http.StatusOK {
			t.Fatalf("descarga de evidencias: %d %s", response.Code, response.Body)
		}
		var output bytes.Buffer
		options := evidenceCLIOptions{RunID: job.ID}
		if valid, err := options.write(ctx, &output, filepath.Dir(a.history.path)); err != nil || !valid {
			t.Fatalf("exportación desde terminal: %t, %v", valid, err)
		}
		if !bytes.Equal(output.Bytes(), response.Body.Bytes()) {
			t.Fatal("los ZIP de la ejecución difieren")
		}
		files := readTestZip(t, response.Body.Bytes())
		var summary scanRunSummary
		if err := json.Unmarshal(files[runSummaryName], &summary); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(files[partialXMLName], expectedXML) || summary.PartialXMLSHA256 != hash ||
			summary.PartialXMLIssue != issue || (summary.PartialXMLFile != "") != (len(expectedXML) > 0) ||
			string(files[diagnosticName]) != "diagnóstico de prueba\n" {
			t.Fatalf("estado de la evidencia: %+v", summary)
		}
	}

	a := newApp(store, "127.0.0.1:8080")
	call := localTestHandler(a)
	assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK, hashed, "Descargar XML parcial")
	assertResponse(t, call(http.MethodGet, route+"/xml-parcial", nil).Result(), http.StatusOK, string(partial))
	assertBundle(a, partial, hashed, "")

	for _, test := range []struct {
		name string
		data any
		err  error
	}{
		{"bytes modificados", []byte("<otro-xml>"), errArtifactMismatch},
		{"archivo ausente", nil, errArtifactMissing},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := store.db.ExecContext(ctx, "UPDATE scan_runs SET partial_xml = ? WHERE id = ?", test.data, job.ID); err != nil {
				t.Fatal(err)
			}
			details := assertResponse(t, call(http.MethodGet, route, nil).Result(), http.StatusOK, test.err.Error(), "Descargar evidencias ZIP")
			if strings.Contains(details, "Descargar XML parcial") {
				t.Fatal("se ofreció descargar un XML parcial que no pudo verificarse")
			}
			assertResponse(t, call(http.MethodGet, route+"/xml-parcial", nil).Result(), http.StatusConflict, test.err.Error())
			assertBundle(a, nil, "", test.err.Error())
		})
	}

	// Una copia del esquema 12 conserva el XML tal como se guardaba antes de que hubiera huellas.
	dropHistoryIndexes(t, store.db)
	if _, err := store.db.ExecContext(ctx, "UPDATE scan_runs SET partial_xml = ? WHERE id = ?", partial, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `ALTER TABLE scan_runs DROP COLUMN partial_xml_sha256; ALTER TABLE scan_profiles DROP COLUMN edit_revision; ALTER TABLE scan_profiles DROP COLUMN modified_at; ALTER TABLE scan_settings DROP COLUMN retention_days; DROP TABLE report_host_terms; DROP TABLE retention_holds; PRAGMA user_version = 12`); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(root, "copia-12.db")
	if _, err := store.db.ExecContext(ctx, "VACUUM INTO ?", backup); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(root, "restaurado")
	if err := restoreHistory(ctx, backup, restored, restoreOptions{}); err != nil {
		t.Fatal(err)
	}
	newStore, err := openHistory(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	defer newStore.db.Close()
	recovered := newApp(newStore, a.host)
	assertResponse(t, localTestHandler(recovered)(http.MethodGet, route, nil).Result(), http.StatusOK,
		"XML parcial sin huella original", "Descargar XML parcial")
	assertBundle(recovered, partial, "", "")
}
