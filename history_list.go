package main

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"strings"

	"modernc.org/sqlite"
)

func init() {
	// SQLite lower() solo transforma ASCII. Conserva la búsqueda Unicode del historial.
	sqlite.MustRegisterDeterministicScalarFunction("cyberscanner_lower", 1,
		func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			switch value := args[0].(type) {
			case string:
				return strings.ToLower(value), nil
			case []byte:
				return strings.ToLower(string(value)), nil
			default:
				return nil, nil
			}
		})
}

type reportList struct {
	Entries                     []historyEntry
	Total, Matched, Page, Pages int
	EvidenceBytes               int64
}

func (store *historyStore) reportPage(ctx context.Context, filter historyFilter, page int) (reportList, error) {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return reportList{}, err
	}
	defer tx.Rollback()

	var list reportList
	const stats = "SELECT count(*), coalesce(sum(" + historyEvidenceSize + "), 0) FROM imports"
	if err := tx.QueryRowContext(ctx, stats).Scan(&list.Total, &list.EvidenceBytes); err != nil {
		return reportList{}, err
	}
	where, args := filter.sqlConditions()
	list.Matched = list.Total
	if where != "" {
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM imports"+where, args...).Scan(&list.Matched); err != nil {
			return reportList{}, err
		}
	}
	list.Pages = max(1, (list.Matched+reportsPerPage-1)/reportsPerPage)
	list.Page = min(max(1, page), list.Pages)
	rows, err := tx.QueryContext(ctx, selectHistoryEntry+where+filter.order()+" LIMIT ? OFFSET ?",
		append(args, reportsPerPage, (list.Page-1)*reportsPerPage)...)
	if err != nil {
		return reportList{}, err
	}
	list.Entries, err = readHistoryEntries(rows)
	if err != nil {
		return reportList{}, err
	}
	return list, tx.Commit()
}

func (filter historyFilter) order() string {
	if filter.BySize {
		return " ORDER BY (" + historyEvidenceSize + ") DESC, imported_at DESC, rowid DESC"
	}
	return historyOrder
}
