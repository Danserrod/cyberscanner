package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"unicode/utf8"
)

type hostIndexRebuild struct {
	SchemaVersion  int `json:"schema_version"`
	ReportsIndexed int `json:"reports_indexed"`
	TermsIndexed   int `json:"terms_indexed"`
}

func rebuildHostIndex(ctx context.Context, directory string) (hostIndexRebuild, error) {
	result := hostIndexRebuild{SchemaVersion: 1}
	path, err := filepath.Abs(filepath.Join(directory, historyFilename))
	if err != nil {
		return result, err
	}
	db, err := sql.Open("sqlite", historyDSN(path, "mode=rw&_pragma=busy_timeout%285000%29&_pragma=foreign_keys%281%29&_pragma=trusted_schema%280%29&_txlock=immediate"))
	if err != nil {
		return result, err
	}
	defer db.Close()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var schema int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema); err != nil {
		return result, err
	}
	if schema != historySchemaVersion {
		return result, errors.New("Abre el historial con esta versión de CyberScanner para actualizarlo antes de reconstruir el índice.")
	}
	if err := validateHistoryObjects(ctx, tx, schema); err != nil {
		return result, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM report_host_terms"); err != nil {
		return result, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT id, host_search FROM imports ORDER BY id")
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, search string
		if err := rows.Scan(&id, &search); err != nil {
			return result, err
		}
		if !utf8.ValidString(search) {
			return result, fmt.Errorf("Los términos guardados del informe %s contienen texto ilegible.", id)
		}
		if err := saveReportHostTerms(ctx, tx, id, search); err != nil {
			return result, err
		}
		result.ReportsIndexed++
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM report_host_terms").Scan(&result.TermsIndexed); err != nil {
		return result, err
	}
	return result, tx.Commit()
}
