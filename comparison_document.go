package main

import (
	"encoding/json"
	"net/netip"
	"time"
)

type comparisonDocumentReport struct {
	ID          string    `json:"report_id"`
	Source      string    `json:"source"`
	RecordedAt  time.Time `json:"recorded_at"`
	ObservedAt  time.Time `json:"observed_at,omitzero"`
	GroupedOpen bool      `json:"has_grouped_open_ports"`
}

type comparisonDocumentChange struct {
	Address            netip.Addr       `json:"address"`
	Port               uint16           `json:"port"`
	Protocol           string           `json:"protocol"`
	Description        string           `json:"description"`
	Base               *portObservation `json:"base,omitempty"`
	Compared           *portObservation `json:"compared,omitempty"`
	CertificateChanged bool             `json:"certificate_changed,omitempty"`
}

type comparisonDocument struct {
	SchemaVersion              int                         `json:"schema_version"`
	Address                    netip.Addr                  `json:"address,omitzero"`
	Base                       comparisonDocumentReport    `json:"base"`
	Compared                   comparisonDocumentReport    `json:"compared"`
	OpenOnlyInBase             int                         `json:"open_only_in_base"`
	OpenOnlyInCompared         int                         `json:"open_only_in_compared"`
	ServicesChanged            int                         `json:"services_changed"`
	CertificatesCompared       int                         `json:"certificates_compared"`
	CertificatesChanged        int                         `json:"certificates_changed"`
	Unchanged                  int                         `json:"unchanged"`
	AddressesOnlyInBase        []netip.Addr                `json:"addresses_only_in_base"`
	AddressesOnlyInCompared    []netip.Addr                `json:"addresses_only_in_compared"`
	Changes                    []comparisonDocumentChange  `json:"changes"`
	OperatingSystemDifferences []operatingSystemDifference `json:"os_estimate_differences,omitempty"`
}

func comparisonJSON(base, current comparisonReport, result inventoryComparison, target netip.Addr) ([]byte, error) {
	doc := comparisonDocument{
		SchemaVersion: 1, Address: target, Base: comparisonReportJSON(base), Compared: comparisonReportJSON(current),
		OpenOnlyInBase: result.OnlyBase, OpenOnlyInCompared: result.OnlyCurrent, ServicesChanged: result.Updated,
		CertificatesCompared: result.ComparedCertificates, CertificatesChanged: result.ChangedCertificates, Unchanged: result.Same,
		AddressesOnlyInBase:        append([]netip.Addr{}, result.AddressesOnlyBase...),
		AddressesOnlyInCompared:    append([]netip.Addr{}, result.AddressesOnlyCurrent...),
		Changes:                    comparisonChangesJSON(result.Differences),
		OperatingSystemDifferences: result.OperatingSystemDifferences,
	}
	return json.MarshalIndent(doc, "", "  ")
}

func comparisonChangesJSON(differences []portDifference) []comparisonDocumentChange {
	changes := make([]comparisonDocumentChange, 0, len(differences))
	for _, difference := range differences {
		change := comparisonDocumentChange{
			Address: difference.Endpoint.IP, Port: difference.Endpoint.Port, Protocol: difference.Endpoint.Protocol,
			Description: difference.Label, CertificateChanged: difference.CertificateChanged,
		}
		if difference.Base.Protocol != "" {
			change.Base = &difference.Base
		}
		if difference.Current.Protocol != "" {
			change.Compared = &difference.Current
		}
		changes = append(changes, change)
	}
	return changes
}

func comparisonReportJSON(report comparisonReport) comparisonDocumentReport {
	entry := report.Entry
	return comparisonDocumentReport{
		ID: entry.ID, Source: entry.Source, RecordedAt: entry.ImportedAt.UTC(),
		ObservedAt: report.ObservedAt.UTC(), GroupedOpen: report.HasGroupedOpen,
	}
}
