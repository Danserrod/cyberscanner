package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCertificateScriptRejectsModifiedCopy(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), certificateScriptFile)
	approved := []byte("copia de prueba")
	digest := sha256Hex(approved)
	if err := os.WriteFile(path, approved, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readCertificateScriptSHA256(path); err != nil || got != digest {
		t.Fatalf("copia original: %s (%v)", got, err)
	}
	if err := os.WriteFile(path, []byte("copia modificada"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readCertificateScriptSHA256(path); err != nil || got == digest || isReviewedCertificateScript(got) {
		t.Fatalf("copia modificada: %s (%v)", got, err)
	}
	if !isReviewedCertificateScript(reviewedCertificateScript) || !isReviewedCertificateScript(reviewedMintCertificateScript) {
		t.Fatal("faltan las huellas de las copias revisadas")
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

func TestMintCertificateFingerprintPersistsWithoutReinterpretingAnImport(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tls.fixture"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	xml := []byte(`<nmaprun scanner="nmap" version="7.94SVN"><host><address addr="127.0.0.1" addrtype="ipv4"/><ports>` +
		`<port protocol="tcp" portid="443"><state state="open"/><script id="ssl-cert">` +
		`<table key="subject"><elem key="commonName">tls.fixture</elem></table><elem key="pem">` + string(certificate) +
		`</elem></script></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>`)
	want := sha256Hex(der)
	imported, err := compileReport("inventario importado", xml, nil)
	if err != nil || bytes.Contains(imported.html, []byte(want)) || len(imported.entry.observationData) != 0 {
		t.Fatalf("la importación cambió el tratamiento del certificado: %v", err)
	}
	job := scanJob{Invocation: &scanInvocation{CertificateScriptSHA256: reviewedMintCertificateScript}}
	completed, err := compileReport("inventario revisado", xml, &job)
	if err != nil || !bytes.Contains(completed.html, []byte(want)) {
		t.Fatalf("falta el SHA-256 en el informe nuevo: %v", err)
	}
	for _, test := range []struct {
		metadata []byte
		want     string
	}{{imported.entry.observationData, ""}, {completed.entry.observationData, want}} {
		inv, err := readReportInventory(xml, test.metadata)
		if err != nil {
			t.Fatal(err)
		}
		result := inv.Hosts[0].Ports[0].TLSCertificate
		if result == nil || result.SHA256 != test.want {
			t.Errorf("certificado recuperado: %+v, se esperaba la huella %q", result, test.want)
		}
	}
	if got := certificatePEMFingerprint([]nseElement{{Key: "pem", Value: string(certificate) + string(certificate)}}); got != "" {
		t.Fatalf("se aceptaron dos certificados en un solo campo: %q", got)
	}
}

func TestCertificateProfileRequiresReviewAfterCapabilityChanges(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	available, approvedDir, digest := true, t.TempDir(), reviewedCertificateScript
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.certificateSource = func(string) (certificateInstallation, error) {
		if !available {
			return certificateInstallation{}, errCertificateScript
		}
		return certificateInstallation{directory: approvedDir, scriptSHA256: digest}, nil
	}
	call := localTestHandler(a)
	form := url.Values{
		"csrf": {a.csrfKey}, "name": {"Inventario TLS"}, "ports": {"443"}, "read_certificate": {"yes"},
	}
	assertResponse(t, call(http.MethodPost, "/perfiles/crear", form).Result(), http.StatusSeeOther)
	profiles, err := history.profiles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(profiles, func(profile scanProfile) bool { return profile.Name == "Inventario TLS" })
	if index < 0 {
		t.Fatal("no se guardó el perfil TLS")
	}
	profile := profiles[index]
	input := url.Values{
		"csrf": {a.csrfKey}, "target": {"127.0.0.1"}, "profile": {profile.ID}, "ports": {"443"},
	}
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK, "--script ssl-cert.nse")
	start := url.Values{"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"}}
	digest = reviewedMintCertificateScript
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", start).Result(), http.StatusConflict, errCertificateReview.Error())
	digest = reviewedCertificateScript
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK, "--script ssl-cert.nse")
	start.Set("review", a.scanner.review.ID)
	available = false
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", start).Result(), http.StatusConflict, errCertificateReview.Error())
	available = true
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", start).Result(), http.StatusConflict, errReviewExpired.Error())

	available = false
	assertResponse(t, call(http.MethodGet, "/escaneos/nuevo", nil).Result(), http.StatusOK,
		"Inventario TLS · Revisar certificado TLS", errCertificateScript.Error(),
		`name="read_certificate" type="checkbox" value="yes" aria-describedby="certificate-hint" disabled`,
		"<code>discovery</code>")
	input.Set("read_certificate", "no")
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusUnprocessableEntity, "Este perfil requiere revisión")
	input.Del("profile")
	input.Set("read_certificate", "yes")
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusUnprocessableEntity, errCertificateScript.Error())

	editURL := "/perfiles/" + profile.ID + "/editar"
	form.Set("revision", strconv.FormatInt(profile.Revision, 10))
	assertResponse(t, call(http.MethodGet, editURL, nil).Result(), http.StatusOK,
		"Requiere revisión", `name="read_certificate" type="checkbox" value="yes" aria-describedby="certificate-hint" checked`)
	assertResponse(t, call(http.MethodPost, editURL, form).Result(), http.StatusUnprocessableEntity, "desmarca Leer certificado TLS")
	got, err := history.profile(ctx, profile.ID)
	if err != nil || got != profile || !got.ReadCertificate {
		t.Fatalf("el perfil cambió sin guardar: %+v (%v)", got, err)
	}
	form.Del("read_certificate")
	assertResponse(t, call(http.MethodPost, editURL, form).Result(), http.StatusSeeOther)
	input.Set("profile", profile.ID)
	page := assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK, "Certificado TLS</dt><dd>Desactivado")
	if strings.Contains(page, "--script") {
		t.Fatal("el escaneo básico incluyó opciones NSE")
	}
}
