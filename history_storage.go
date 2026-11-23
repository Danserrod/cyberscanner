package main

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const historyWriteSpaceMessage = "No hay espacio suficiente en el volumen del historial."

func historyStorageFull(err error) bool {
	var sqliteError *sqlite.Error
	return volumeFull(err) || (errors.As(err, &sqliteError) && sqliteError.Code() == sqlite3.SQLITE_FULL)
}

type historyStorage struct {
	Path                                    string
	DatabaseSize, ReusableSize, VolumeFree  string
	ReportSize, PartialSize, DiagnosticSize string
}

func (store *historyStore) storage(ctx context.Context) (historyStorage, error) {
	const query = `SELECT (SELECT coalesce(sum(` + historyEvidenceSize + `), 0) FROM imports),
		coalesce(sum(octet_length(partial_xml)), 0), coalesce(sum(octet_length(diagnostic)), 0),
		(SELECT freelist_count * page_size FROM pragma_freelist_count(), pragma_page_size())
		FROM scan_runs`
	var reports, partial, diagnostics, reusable int64
	if err := store.db.QueryRowContext(ctx, query).Scan(&reports, &partial, &diagnostics, &reusable); err != nil {
		return historyStorage{}, err
	}
	info, err := os.Stat(store.path)
	if err != nil {
		return historyStorage{}, err
	}
	storage := historyStorage{
		Path: store.path, DatabaseSize: formatByteSize(info.Size()), ReusableSize: formatByteSize(reusable),
		ReportSize: formatByteSize(reports), PartialSize: formatByteSize(partial), DiagnosticSize: formatByteSize(diagnostics),
	}
	resolvedPath, err := filepath.EvalSymlinks(store.path)
	if err == nil {
		if available, err := volumeAvailableBytes(filepath.Dir(resolvedPath)); err == nil {
			storage.VolumeFree = formatByteSize(int64(min(available, math.MaxInt64)))
		}
	}
	return storage, nil
}
