package main

import (
	"context"
	"encoding/json"
	"errors"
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

func (recovery *browserRecovery) recoveryIndexJSON(ctx context.Context, query string) ([]byte, error) {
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
	data, err := json.Marshal(index)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
