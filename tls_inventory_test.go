package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCertificateScriptRejectsModifiedCopy(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), certificateScriptFile)
	approved := []byte("copia de prueba")
	digest := sha256Hex(approved)
	if err := os.WriteFile(path, approved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCertificateScript(path, digest); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("copia modificada"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyCertificateScript(path, digest); err != errCertificateScript {
		t.Fatalf("copia modificada: %v", err)
	}
}

func TestInventoryReadsStructuredCertificateOnOpenTCP(t *testing.T) {
	t.Parallel()
	hash := strings.Repeat("ab", 32)
	fields := "<table key=\"subject\"><elem key=\"commonName\"> tls.fixture </elem></table>" +
		"<table key=\"issuer\"><elem key=\"commonName\">Fixture CA</elem></table>" +
		"<table key=\"validity\"><elem key=\"notBefore\">2026-11-19T00:00:00</elem><elem key=\"notAfter\">2026-11-21T00:00:00</elem></table>" +
		"<elem key=\"sha256\">" + strings.ToUpper(hash) + "</elem>"
	inv, err := readInventory([]byte(`<nmaprun scanner="nmap"><host><ports>
		<port protocol="tcp" portid="443"><state state="open"/><script id="fixture">` + fields + `</script>
			<script id="ssl-cert" output="Texto sin estructurar">` + fields + `</script></port>
		<port protocol="tcp" portid="8443"><state state="closed"/><script id="ssl-cert">` + fields + `</script></port>
		<port protocol="tcp" portid="9443"><state state="open"/><script id="fixture">` + fields + `</script></port>
		<port protocol="udp" portid="443"><state state="open"/><script id="ssl-cert">` + fields + `</script></port>
		</ports></host></nmaprun>`))
	if err != nil {
		t.Fatal(err)
	}
	ports := inv.Hosts[0].Ports
	want := tlsCertificate{Subject: "tls.fixture", Issuer: "Fixture CA", NotBefore: "2026-11-19T00:00:00", NotAfter: "2026-11-21T00:00:00", SHA256: hash}
	if got := ports[0].TLSCertificate; got == nil || *got != want {
		t.Fatalf("certificado observado: %+v", got)
	}
	for _, port := range ports[1:] {
		if port.TLSCertificate != nil {
			t.Errorf("certificado fuera del contexto esperado en %d/%s", port.Number, port.Protocol)
		}
	}
}
