package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestRetentionHoldReasonRejectsAConcurrentOlderForm(t *testing.T) {
	t.Parallel()
	ctx, directory := t.Context(), t.TempDir()
	first, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer first.db.Close()
	app := newApp(first, "127.0.0.1:8080")
	id, err := app.persistReport(ctx, "Importación de prueba", exampleXML, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.changeRetentionHold(ctx, id, "informe", true); err != nil {
		t.Fatal(err)
	}
	initial, err := first.retentionHolds(ctx, 1, "")
	if err != nil || len(initial.Entries) != 1 {
		t.Fatalf("no apareció la protección: %+v (%v)", initial, err)
	}
	protectedAt := initial.Entries[0].ProtectedAt.UnixMilli()
	second, err := openHistory(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer second.db.Close()

	start := make(chan struct{})
	results := make(chan error, 2)
	go func() {
		<-start
		results <- first.setRetentionHoldReason(ctx, id, "informe", protectedAt, "", "Revisión anual")
	}()
	go func() {
		<-start
		results <- second.setRetentionHoldReason(ctx, id, "informe", protectedAt, "", "Conservar el original")
	}()
	close(start)
	saved, stale := 0, 0
	for range 2 {
		switch err := <-results; {
		case err == nil:
			saved++
		case errors.Is(err, errChangedRetentionHoldReason):
			stale++
		default:
			t.Fatal(err)
		}
	}
	if saved != 1 || stale != 1 {
		t.Fatalf("guardados %d, rechazados %d", saved, stale)
	}
	page, err := first.retentionHolds(ctx, 1, "")
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Reason == "" ||
		page.Entries[0].ProtectedAt.UnixMilli() != protectedAt {
		t.Fatalf("cambió la protección o se perdió el motivo: %+v (%v)", page, err)
	}
	if err := second.setRetentionHoldReason(ctx, id, "informe", protectedAt-1, page.Entries[0].Reason, "Revisión obsoleta"); !errors.Is(err, errChangedRetentionHoldReason) {
		t.Fatalf("se aceptó una protección anterior: %v", err)
	}
}

func TestRetentionHoldSearchFiltersBeforePagination(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for index := 0; index <= retentionPerPage+2; index++ {
		id := fmt.Sprintf("informe-%02d", index)
		reason := "Auditoría de prueba"
		if index == retentionPerPage+2 {
			reason = "Contexto distinto"
		}
		entry := historyEntry{ID: id, Source: "Informe ficticio " + id}
		if err := saveHistoryEntry(ctx, tx, entry, sha256Hex(exampleXML), exampleXML, []byte("Informe")); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO retention_holds (report_id, protected_at, reason) VALUES (?, ?, ?)`,
			id, 1000+index, reason); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(newApp(store, "127.0.0.1:8080"))
	term := url.Values{"q": {"AUDITORÍA"}}
	first := assertResponse(t, call(http.MethodGet, retentionHoldsPath+"?"+term.Encode(), nil).Result(), http.StatusOK,
		"Página 1 de 2", "pagina=2&amp;q=AUDITOR%C3%8DA", "Auditoría de prueba")
	if strings.Contains(first, "Contexto distinto") {
		t.Fatal("la primera página incluyó una protección ajena a la búsqueda")
	}
	term.Set("pagina", "2")
	second := assertResponse(t, call(http.MethodGet, retentionHoldsPath+"?"+term.Encode(), nil).Result(), http.StatusOK,
		"Página 2 de 2", "informe-00", "informe-01", "q=AUDITOR%C3%8DA")
	if strings.Contains(second, "/informes/informe-02") {
		t.Fatal("la segunda página incluyó resultados de la anterior")
	}
	response := call(http.MethodGet, retentionHoldsPath+".json?"+term.Encode(), nil)
	var document struct {
		Total       int             `json:"total"`
		Protections []retentionHold `json:"protections"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil || document.Total != retentionPerPage+2 ||
		len(document.Protections) != document.Total {
		t.Fatalf("la descarga no conservó todas las coincidencias: %d (%v)", document.Total, err)
	}
}
