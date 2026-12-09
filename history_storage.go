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

func historyBusy(err error) bool {
	var sqliteError *sqlite.Error
	if !errors.As(err, &sqliteError) {
		return false
	}
	code := sqliteError.Code() & 0xff
	return code == sqlite3.SQLITE_BUSY || code == sqlite3.SQLITE_LOCKED
}

type historyStorage struct {
	SchemaVersion     int     `json:"schema_version"`
	Path              string  `json:"path"`
	DatabaseBytes     int64   `json:"database_bytes"`
	WALBytes          int64   `json:"wal_bytes"`
	SharedMemoryBytes int64   `json:"shared_memory_bytes"`
	JournalBytes      int64   `json:"journal_bytes"`
	TotalBytes        int64   `json:"total_sqlite_bytes"`
	ReusableBytes     int64   `json:"reusable_bytes"`
	ReportBytes       int64   `json:"report_bytes"`
	PartialBytes      int64   `json:"partial_xml_bytes"`
	DiagnosticBytes   int64   `json:"diagnostic_bytes"`
	VolumeFree        *uint64 `json:"volume_free_bytes"`
}

func (store *historyStore) storage(ctx context.Context) (historyStorage, error) {
	const query = `SELECT (SELECT coalesce(sum(` + historyEvidenceSize + `), 0) FROM imports),
		coalesce(sum(octet_length(partial_xml)), 0), coalesce(sum(octet_length(diagnostic)), 0),
		(SELECT freelist_count * page_size FROM pragma_freelist_count(), pragma_page_size())
		FROM scan_runs`
	storage := historyStorage{SchemaVersion: 1, Path: store.path}
	if err := store.db.QueryRowContext(ctx, query).Scan(&storage.ReportBytes, &storage.PartialBytes,
		&storage.DiagnosticBytes, &storage.ReusableBytes); err != nil {
		return historyStorage{}, err
	}
	resolved, err := filepath.EvalSymlinks(store.path)
	if err != nil {
		return historyStorage{}, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return historyStorage{}, err
	}
	storage.DatabaseBytes = info.Size()
	storage.TotalBytes = storage.DatabaseBytes
	for _, file := range []struct {
		suffix string
		bytes  *int64
	}{{"-wal", &storage.WALBytes}, {"-shm", &storage.SharedMemoryBytes}, {"-journal", &storage.JournalBytes}} {
		info, err := os.Stat(resolved + file.suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return historyStorage{}, err
		}
		if info.Mode().IsRegular() {
			*file.bytes = info.Size()
			storage.TotalBytes += *file.bytes
		}
	}
	if available, err := volumeAvailableBytes(filepath.Dir(resolved)); err == nil {
		storage.VolumeFree = &available
	}
	return storage, nil
}

type historyStorageView struct {
	Path                                    string
	DatabaseSize, AuxiliarySize, TotalSize  string
	ReusableSize, VolumeFree                string
	ReportSize, PartialSize, DiagnosticSize string
}

func (storage historyStorage) view() historyStorageView {
	view := historyStorageView{
		Path: storage.Path, DatabaseSize: formatByteSize(storage.DatabaseBytes), TotalSize: formatByteSize(storage.TotalBytes),
		ReusableSize: formatByteSize(storage.ReusableBytes), ReportSize: formatByteSize(storage.ReportBytes),
		PartialSize: formatByteSize(storage.PartialBytes), DiagnosticSize: formatByteSize(storage.DiagnosticBytes),
	}
	if related := storage.TotalBytes - storage.DatabaseBytes; related > 0 {
		view.AuxiliarySize = formatByteSize(related)
	}
	if storage.VolumeFree != nil {
		view.VolumeFree = formatByteSize(int64(min(*storage.VolumeFree, math.MaxInt64)))
	}
	return view
}
