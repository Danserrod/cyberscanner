package main

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"
)

func TestInventoryCSVIncludesGroupedPortsAndTreatsLeadingFormulaCharactersAsText(t *testing.T) {
	t.Parallel()
	xml := []byte(`<nmaprun scanner="nmap"><host><status state="up"/>
		<address addr="192.0.2.1" addrtype="ipv4"/><address addr="2001:db8::1" addrtype="ipv6"/>
		<hostnames><hostname name="  =texto"/></hostnames><ports>
		<extraports state="closed" count="8"/><port protocol="tcp" portid="443"><state state="open"/>
		<service name="https" product="Texto, con coma" method="probed"/></port></ports></host>
		<host><status state="down"/><address addr="192.0.2.2" addrtype="ipv4"/></host></nmaprun>`)
	evidence := storedEvidence{Original: xml, XMLSHA256: sha256Hex(xml), Entry: historyEntry{
		ID: "informe-prueba", ImportedAt: time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC),
	}}
	data, err := evidence.reportCSV()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("\ufeff")) || !bytes.Contains(data, []byte("\r\n")) {
		t.Fatal("la salida no usa UTF-8 ni los finales de línea de la tabla")
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(data), "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("filas exportadas: %v (%v)", rows, err)
	}
	if rows[1][3] != "192.0.2.1, 2001:db8::1" || rows[1][4] != "'  =texto" || rows[1][8] != "443" ||
		rows[1][11] != "Texto, con coma" || rows[2][6] != "grupo" || rows[2][15] != "8" || rows[3][6] != "equipo" {
		t.Fatalf("el CSV perdió información: %v", rows)
	}
}
