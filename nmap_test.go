package main

import "testing"

func TestReadInventory(t *testing.T) {
	t.Parallel()
	inv, err := readInventory(exampleXML)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Hosts) != 2 || len(inv.Hosts[0].Ports) != 2 || len(inv.Hosts[1].Addresses) != 2 {
		t.Fatalf("inventario inesperado: %+v", inv)
	}
	firstPort := inv.Hosts[0].Ports[0]
	if inv.Hosts[0].State.Value != "up" || firstPort.State.Value != "open" || firstPort.Service.Product != "OpenSSH" {
		t.Fatalf("observaciones inesperadas: %+v", firstPort)
	}
	if inv.sourceStatus() != "Completado según el archivo" {
		t.Fatalf("estado inesperado: %s", inv.sourceStatus())
	}
}

func TestReadInventoryRejectsInvalidFiles(t *testing.T) {
	t.Parallel()
	for _, data := range []string{
		"", `<otro scanner="nmap"/>`, `<nmaprun scanner="otro"/>`,
		`<nmaprun scanner="nmap"><host>`, `<nmaprun scanner="nmap"/><nmaprun scanner="nmap"/>`,
		`<!DOCTYPE nmaprun [<!ENTITY externa SYSTEM "file:///ejemplo.txt">]><nmaprun scanner="nmap" version="&externa;"/>`,
	} {
		if _, err := readInventory([]byte(data)); err == nil {
			t.Errorf("aceptó un documento no válido: %q", data)
		}
	}
}
