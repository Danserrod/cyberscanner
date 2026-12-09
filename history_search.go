package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

const createReportHostTermsSQL = `CREATE TABLE report_host_terms (
	term TEXT NOT NULL,
	report_id TEXT NOT NULL REFERENCES imports(id) ON UPDATE CASCADE ON DELETE CASCADE,
	PRIMARY KEY (term, report_id)
) WITHOUT ROWID`

var reportHostTermsByReport = historyIndex{"report_host_terms_by_report", "report_host_terms(report_id)"}

const insertReportHostTermsSQL = `INSERT OR IGNORE INTO report_host_terms (term, report_id)
	SELECT value, ? FROM json_each(?)`

func migrateReportHostTerms(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, createReportHostTermsSQL); err != nil {
		return err
	}
	insert, err := tx.PrepareContext(ctx, insertReportHostTermsSQL)
	if err != nil {
		return err
	}
	defer insert.Close()
	rows, err := tx.QueryContext(ctx, "SELECT id, host_search FROM imports WHERE host_search != ''")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, search string
		if err := rows.Scan(&id, &search); err != nil {
			return err
		}
		if err := insertReportHostTerms(ctx, insert.ExecContext, id, search); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, reportHostTermsByReport.createSQL())
	return err
}

func saveReportHostTerms(ctx context.Context, tx *sql.Tx, id, search string) error {
	return insertReportHostTerms(ctx, func(ctx context.Context, args ...any) (sql.Result, error) {
		return tx.ExecContext(ctx, insertReportHostTermsSQL, args...)
	}, id, search)
}

func insertReportHostTerms(ctx context.Context, exec func(context.Context, ...any) (sql.Result, error), id, search string) error {
	terms := reportHostSearchTerms(search)
	if len(terms) == 0 {
		return nil
	}
	encoded, err := json.Marshal(terms)
	if err != nil {
		return err
	}
	_, err = exec(ctx, id, string(encoded))
	return err
}

func reportHostSearchTerms(search string) []string {
	return strings.FieldsFunc(search, func(r rune) bool { return r == '\n' })
}

func inventoryHostSearch(inv inventory) string {
	seen := make(map[string]struct{})
	var search strings.Builder
	search.WriteByte('\n')
	add := func(value string) {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" || strings.ContainsAny(value, "\r\n") {
			return
		}
		if _, exists := seen[value]; exists {
			return
		}
		seen[value] = struct{}{}
		search.WriteString(value)
		search.WriteByte('\n')
	}
	for _, host := range inv.Hosts {
		for _, addr := range host.Addresses {
			if ip, err := netip.ParseAddr(addr.Value); err == nil {
				add(addr.Value)
				add(ip.Unmap().String())
			}
		}
		for _, name := range host.Names {
			add(name.Name)
		}
	}
	return search.String()
}

func migrateHistoryHostSearch(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `ALTER TABLE imports ADD COLUMN host_search TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	return updateSavedInventories(ctx, tx, func(id string, inv inventory) error {
		_, err := tx.ExecContext(ctx, `UPDATE imports SET host_search = ? WHERE id = ?`, inventoryHostSearch(inv), id)
		return err
	})
}

func migrateObservedDates(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `ALTER TABLE imports ADD COLUMN observed_at INTEGER`); err != nil {
		return err
	}
	return updateSavedInventories(ctx, tx, func(id string, inv inventory) error {
		date := inv.startTime()
		if date.IsZero() {
			return nil
		}
		_, err := tx.ExecContext(ctx, `UPDATE imports SET observed_at = ? WHERE id = ?`, date.UnixMilli(), id)
		return err
	})
}

func updateSavedInventories(ctx context.Context, tx *sql.Tx, update func(string, inventory) error) error {
	var after string
	for {
		var id string
		var original []byte
		err := tx.QueryRowContext(ctx, `SELECT id, original_xml FROM imports
			WHERE id > ? AND length(original_xml) <= ? ORDER BY id LIMIT 1`, after, maxXMLSize).Scan(&id, &original)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		after = id
		inv, err := readInventory(original)
		if err != nil {
			continue
		}
		if err := update(id, inv); err != nil {
			return err
		}
	}
}
