package main

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
)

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
