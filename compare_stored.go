package main

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
)

var errComparisonNoObservations = errors.New("Los informes elegidos carecen de observaciones para esa dirección.")

type storedComparison struct {
	Base, Current comparisonReport
	Result        inventoryComparison
}

func readComparisonTarget(value string) (netip.Addr, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Addr{}, nil
	}
	target, err := netip.ParseAddr(value)
	if err != nil || target.Zone() != "" {
		return netip.Addr{}, errors.New("Introduce una dirección IPv4 o IPv6 individual para la comparación.")
	}
	return target.Unmap(), nil
}

func (store *historyStore) compareStoredReports(ctx context.Context, baseID, currentID string, target netip.Addr) (storedComparison, error) {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return storedComparison{}, err
	}
	defer tx.Rollback()

	base, baseInventory, err := readStoredComparisonReport(ctx, tx, baseID)
	if err != nil {
		return storedComparison{}, err
	}
	current, currentInventory, err := readStoredComparisonReport(ctx, tx, currentID)
	if err != nil {
		return storedComparison{}, err
	}
	if target.IsValid() {
		baseInventory.Hosts = hostsAtAddress(baseInventory, target)
		currentInventory.Hosts = hostsAtAddress(currentInventory, target)
		if len(baseInventory.Hosts) == 0 && len(currentInventory.Hosts) == 0 {
			return storedComparison{}, errComparisonNoObservations
		}
	}
	result := storedComparison{
		Base: describeComparisonReport(base, baseInventory), Current: describeComparisonReport(current, currentInventory),
		Result: compareInventories(baseInventory, currentInventory),
	}
	return result, tx.Commit()
}

func readStoredComparisonReport(ctx context.Context, tx *sql.Tx, id string) (historyEntry, inventory, error) {
	entry, err := readHistoryEntry(tx.QueryRowContext(ctx, selectHistoryEntry+` WHERE id = ?`, id))
	if err != nil {
		return historyEntry{}, inventory{}, err
	}
	var xml, greetings []byte
	var digest string
	if err := tx.QueryRowContext(ctx, `SELECT original_xml, greeting_services, xml_sha256 FROM imports WHERE id = ?`, id).
		Scan(&xml, &greetings, &digest); err != nil {
		return historyEntry{}, inventory{}, err
	}
	result, err := verifiedReportInventory(xml, greetings, digest)
	return entry, result, err
}
