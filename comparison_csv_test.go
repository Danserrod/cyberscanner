package main

import (
	"encoding/csv"
	"net/netip"
	"strings"
	"testing"
)

func TestComparisonCSVRetainsScopeAndBothTLSFingerprints(t *testing.T) {
	t.Parallel()
	address := netip.MustParseAddr("2001:db8::20")
	before, after := strings.Repeat("a", 64), strings.Repeat("b", 64)
	base := comparisonReport{Entry: historyEntry{ID: "base"}}
	current := comparisonReport{Entry: historyEntry{ID: "comparado"}}
	result := inventoryComparison{
		Differences: []portDifference{{Endpoint: endpoint{IP: address, Protocol: "tcp", Port: 443},
			Label: "Certificado cambiado", CertificateChanged: true,
			Base:    portObservation{Service: observedService{Name: "https"}, TLSCertificate: &tlsCertificate{SHA256: before}},
			Current: portObservation{Service: observedService{Name: "https"}, TLSCertificate: &tlsCertificate{SHA256: after}}}},
		AddressesOnlyBase: []netip.Addr{netip.MustParseAddr("192.0.2.15")},
	}
	data, err := comparisonCSV(base, current, result, address)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(data), "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][2] != address.String() || rows[1][12] != before ||
		rows[1][17] != after || rows[1][18] != "si" || rows[2][4] != "direccion" {
		t.Fatalf("CSV de comparación inesperado: %v (%v)", rows, err)
	}
}
