package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxRecoveryQuery = 255

var errInvalidRecoveryQuery = errors.New("La búsqueda de copias admite hasta 255 caracteres de texto.")

type recoveryIndexEntry struct {
	ID             string          `json:"id"`
	RecoveredAtUTC time.Time       `json:"recovered_at_utc"`
	Bytes          int64           `json:"bytes"`
	Label          string          `json:"label,omitempty"`
	Origin         *recoveryOrigin `json:"origin,omitempty"`
}

type recoveryIndex struct {
	SchemaVersion int                  `json:"schema_version"`
	Total         int                  `json:"total"`
	Matched       int                  `json:"matched"`
	Recoveries    []recoveryIndexEntry `json:"recoveries"`
}

func parseRecoveryQuery(value string) (string, error) {
	term := strings.TrimSpace(value)
	if !utf8.ValidString(term) || utf8.RuneCountInString(term) > maxRecoveryQuery {
		return "", errInvalidRecoveryQuery
	}
	return term, nil
}

func (entry recoveryEntry) matchesQuery(term string) bool {
	return term == "" || strings.Contains(strings.ToLower(entry.ID), term) || strings.Contains(strings.ToLower(entry.Label), term) ||
		(entry.Origin != nil && (strings.Contains(strings.ToLower(entry.Origin.Name), term) || strings.Contains(entry.Origin.SHA256, term)))
}

func (entry recoveryEntry) indexEntry() recoveryIndexEntry {
	return recoveryIndexEntry{
		ID: entry.ID, RecoveredAtUTC: entry.recoveredAt(), Bytes: entry.DBBytes,
		Label: entry.Label, Origin: entry.Origin,
	}
}

func (recovery *browserRecovery) exportRecoveryIndex(ctx context.Context, query string, csv bool) ([]byte, error) {
	term, err := parseRecoveryQuery(query)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := recovery.entries()
	if err != nil {
		return nil, err
	}
	index := recoveryIndex{SchemaVersion: 1, Total: len(entries), Recoveries: []recoveryIndexEntry{}}
	term = strings.ToLower(term)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry.loadMetadata()
		if entry.matchesQuery(term) {
			index.Recoveries = append(index.Recoveries, entry.indexEntry())
		}
	}
	index.Matched = len(index.Recoveries)
	if csv {
		return index.csv()
	}
	data, err := json.Marshal(index)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func (index recoveryIndex) csv() ([]byte, error) {
	var output bytes.Buffer
	writer := newSpreadsheetCSV(&output, []string{
		"copia_id", "recuperada_utc", "bytes_sqlite", "nombre", "archivo_origen", "sha256_origen",
	})
	for _, entry := range index.Recoveries {
		var origin, digest string
		if entry.Origin != nil {
			origin, digest = entry.Origin.Name, entry.Origin.SHA256
		}
		writeSpreadsheetRecord(writer, []string{
			entry.ID, entry.RecoveredAtUTC.Format(time.RFC3339Nano), strconv.FormatInt(entry.Bytes, 10), entry.Label, origin, digest,
		})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
