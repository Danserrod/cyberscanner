package main

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func dropHistoryIndexes(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, index := range historyIndexes {
		if _, err := db.ExecContext(t.Context(), "DROP INDEX "+index.Name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHistoryIndexesUsedByTheListsAndValidatedOnRestore(t *testing.T) {
	t.Parallel()
	ctx, root := t.Context(), t.TempDir()
	store, err := openHistory(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()

	queries := []struct {
		SQL, Index string
		Args       []any
	}{
		{selectHistoryEntry + historyOrder + " LIMIT 25", "imports_by_date", nil},
		{selectScanRun + " ORDER BY started_at DESC, rowid DESC LIMIT 25", "scans_by_date", nil},
		{selectScanRun + " WHERE target = ? ORDER BY started_at DESC, rowid DESC LIMIT 25", "scans_by_target_date", []any{"127.0.0.1"}},
		{"SELECT id FROM scan_runs WHERE report_id = ?", "scans_by_report", []any{"prueba"}},
	}
	for _, query := range queries {
		var id, parent, unused int
		var detail string
		err := store.db.QueryRowContext(ctx, "EXPLAIN QUERY PLAN "+query.SQL, query.Args...).Scan(&id, &parent, &unused, &detail)
		if err != nil || !strings.Contains(detail, query.Index) {
			t.Fatalf("plan esperado con %s: %q (%v)", query.Index, detail, err)
		}
	}

	valid := filepath.Join(root, "copia-valida.db")
	if _, err := store.db.ExecContext(ctx, "VACUUM INTO ?", valid); err != nil {
		t.Fatal(err)
	}
	if err := validateHistoryBackup(ctx, valid); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, "DROP INDEX imports_by_date; CREATE INDEX imports_by_date ON imports(hosts)"); err != nil {
		t.Fatal(err)
	}
	invalid := filepath.Join(root, "copia-indice-distinto.db")
	if _, err := store.db.ExecContext(ctx, "VACUUM INTO ?", invalid); err != nil {
		t.Fatal(err)
	}
	if err := validateHistoryBackup(ctx, invalid); !errors.Is(err, errHistoryObjects) {
		t.Fatalf("la comprobación admitió un índice distinto: %v", err)
	}
}
