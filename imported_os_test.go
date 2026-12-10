package main

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"
)

func TestImportedOperatingSystemEstimatesPreserveHistoricalInterpretation(t *testing.T) {
	t.Parallel()
	xml := []byte(`<nmaprun scanner="nmap"><host><address addr="192.0.2.10" addrtype="ipv4"/><os>
		<osmatch name="  Sistema &lt;b&gt; QA " accuracy="84"/>
		<osmatch name="Alternativa" accuracy="95"/>
		<osmatch name="Sistema &lt;b&gt; QA" accuracy="95"/>
		<osmatch name="Tercera" accuracy="23"/>
		<osmatch name="Cuarta" accuracy="22"/>
		<osmatch name="Ignorada" accuracy="101"/>
		<osmatch name="Sin porcentaje" accuracy="desconocido"/>
	</os></host><runstats><finished exit="success"/></runstats></nmaprun>`)
	compiled, err := compileReport("inventario.xml", xml, nil)
	if err != nil {
		t.Fatal(err)
	}
	if compiled.xmlHash != sha256Hex(xml) || !bytes.Contains(compiled.html, []byte("Sistema &lt;b&gt; QA")) ||
		bytes.Contains(compiled.html, []byte("Sin porcentaje")) || bytes.Contains(compiled.html, []byte("Ignorada")) {
		t.Fatal("El informe perdió la huella o mostró coincidencias que debían quedar fuera.")
	}
	want := []operatingSystemEstimate{
		{Name: "Alternativa", Accuracy: 95}, {Name: "Sistema <b> QA", Accuracy: 95},
		{Name: "Tercera", Accuracy: 23}, {Name: "Cuarta", Accuracy: 22},
	}
	stored, err := readReportInventory(xml, compiled.entry.observationData)
	if err != nil || len(stored.Hosts) != 1 || !slices.Equal(stored.Hosts[0].OperatingSystems, want) {
		t.Fatalf("Estimaciones recuperadas inesperadas: %+v, %v", stored, err)
	}
	old, err := readReportInventory(xml, nil)
	if err != nil || len(old.Hosts) != 1 || len(old.Hosts[0].OperatingSystems) != 0 {
		t.Fatalf("La lectura cambió la interpretación de una evidencia anterior: %+v, %v", old, err)
	}
	job := scanJob{}
	live, err := compileReport("ejecución local", xml, &job)
	if err != nil || bytes.Contains(live.html, []byte("Estimaciones de sistema operativo")) {
		t.Fatalf("Las estimaciones aparecieron en una ejecución local: %v", err)
	}
}

func TestCompareOperatingSystemEstimatesUsesOnlyComparableAddresses(t *testing.T) {
	t.Parallel()
	base := []operatingSystemEstimate{{Name: "Sistema A", Accuracy: 90}, {Name: "Sistema B", Accuracy: 90}}
	reordered := []operatingSystemEstimate{base[1], base[0]}
	changed := []operatingSystemEstimate{{Name: "Sistema C", Accuracy: 93}, {Name: "Sistema B", Accuracy: 90}}
	first := inventory{Hosts: []host{
		{Addresses: []address{{Value: "192.0.2.1", Type: "ipv4"}}, OperatingSystems: base},
		{Addresses: []address{{Value: "192.0.2.2", Type: "ipv4"}}, OperatingSystems: base},
		{Addresses: []address{{Value: "192.0.2.3", Type: "ipv4"}}, OperatingSystems: base},
		{Addresses: []address{{Value: "192.0.2.4", Type: "ipv4"}}, OperatingSystems: base},
		{Addresses: []address{{Value: "192.0.2.4", Type: "ipv4"}}, OperatingSystems: changed},
	}}
	second := inventory{Hosts: []host{
		{Addresses: []address{{Value: "192.0.2.1", Type: "ipv4"}}, OperatingSystems: reordered},
		{Addresses: []address{{Value: "192.0.2.2", Type: "ipv4"}}},
		{Addresses: []address{{Value: "192.0.2.3", Type: "ipv4"}}, OperatingSystems: changed},
		{Addresses: []address{{Value: "192.0.2.4", Type: "ipv4"}}, OperatingSystems: base},
	}}
	result := compareInventories(first, second)
	if got := result.OperatingSystemDifferences; len(got) != 1 || got[0].Address != netip.MustParseAddr("192.0.2.3") ||
		!slices.Equal(got[0].Base, base) || !slices.Equal(got[0].Compared, changed) {
		t.Fatalf("Comparación inesperada de estimaciones: %+v", got)
	}
}
