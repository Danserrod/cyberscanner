package main

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

type historyIndex struct {
	Name, On string
}

func (index historyIndex) createSQL() string {
	return "CREATE INDEX " + index.Name + " ON " + index.On
}

var historyIndexes = [...]historyIndex{
	{"imports_by_date", "imports(imported_at)"},
	{"scans_by_date", "scan_runs(started_at)"},
	{"scans_by_target_date", "scan_runs(target, started_at)"},
	{"scans_by_report", "scan_runs(report_id) WHERE report_id IS NOT NULL"},
}

var errHistoryObjects = errors.New("el archivo no contiene las tablas e índices de una copia de CyberScanner")

func validateHistoryObjects(ctx context.Context, tx *sql.Tx, schema int) error {
	tables := map[string]bool{"imports": true, "scan_profiles": true, "scan_runs": true}
	if schema >= 12 {
		tables["scan_settings"] = true
	}
	if schema >= 17 {
		tables["retention_holds"] = true
	}
	if schema >= 18 {
		tables["report_host_terms"] = true
	}
	indexes := make(map[string]string)
	if schema >= 15 {
		for _, index := range historyIndexes {
			indexes[index.Name] = index.createSQL()
		}
	}
	if schema >= 18 {
		indexes[reportHostTermsByReport.Name] = reportHostTermsByReport.createSQL()
	}
	holdDefinition := createRetentionHoldsSQL
	if schema >= 19 {
		holdDefinition = createRetentionHoldsWithReasonSQL
	}

	rows, err := tx.QueryContext(ctx, `SELECT type, name, coalesce(sql, '') FROM sqlite_schema WHERE name NOT LIKE 'sqlite\_%' ESCAPE '\'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, name, definition string
		if err := rows.Scan(&kind, &name, &definition); err != nil {
			return err
		}
		switch kind {
		case "table":
			if !tables[name] || !strings.HasPrefix(strings.ToUpper(strings.TrimLeft(definition, " ")), "CREATE TABLE ") {
				return errHistoryObjects
			}
			if name == "retention_holds" && definition != holdDefinition {
				return errHistoryObjects
			}
			if name == "report_host_terms" && definition != createReportHostTermsSQL {
				return errHistoryObjects
			}
			delete(tables, name)
		case "index":
			if expected, ok := indexes[name]; !ok || definition != expected {
				return errHistoryObjects
			}
			delete(indexes, name)
		default:
			return errHistoryObjects
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(tables) != 0 || len(indexes) != 0 {
		return errHistoryObjects
	}
	return nil
}
