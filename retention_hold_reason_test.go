package main

import (
	"errors"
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
	initial, err := first.retentionHolds(ctx, 1)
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
	page, err := first.retentionHolds(ctx, 1)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].Reason == "" ||
		page.Entries[0].ProtectedAt.UnixMilli() != protectedAt {
		t.Fatalf("cambió la protección o se perdió el motivo: %+v (%v)", page, err)
	}
	if err := second.setRetentionHoldReason(ctx, id, "informe", protectedAt-1, page.Entries[0].Reason, "Revisión obsoleta"); !errors.Is(err, errChangedRetentionHoldReason) {
		t.Fatalf("se aceptó una protección anterior: %v", err)
	}
}
