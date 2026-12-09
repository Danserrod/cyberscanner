package main

import "context"

type retentionSettingsDocument struct {
	SchemaVersion int `json:"schema_version"`
	SuggestedDays int `json:"suggested_days"`
	MinimumDays   int `json:"minimum_days"`
	MaximumDays   int `json:"maximum_days"`
}

func readRetentionSettings(ctx context.Context, directory string) (retentionSettingsDocument, error) {
	store, err := openHistoryReadOnly(ctx, directory)
	if err != nil {
		return retentionSettingsDocument{}, err
	}
	defer store.db.Close()
	days, err := store.suggestedRetentionDays(ctx)
	return newRetentionSettingsDocument(days), err
}

func updateRetentionSettings(ctx context.Context, directory, value string) (retentionSettingsDocument, error) {
	days, err := readRetentionDays(value)
	if err != nil {
		return retentionSettingsDocument{}, err
	}
	store, err := openHistoryForMaintenance(ctx, directory)
	if err != nil {
		return retentionSettingsDocument{}, err
	}
	defer store.db.Close()
	if err := store.saveSuggestedRetentionDays(ctx, days); err != nil {
		return retentionSettingsDocument{}, err
	}
	return newRetentionSettingsDocument(days), nil
}

func newRetentionSettingsDocument(days int) retentionSettingsDocument {
	return retentionSettingsDocument{SchemaVersion: 1, SuggestedDays: days, MinimumDays: 1, MaximumDays: maxRetentionDays}
}
