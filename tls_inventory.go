package main

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	certificateScriptFile         = "ssl-cert.nse"
	reviewedCertificateScript     = "d093d98b58d9091bc6a5080fc469153161882e282d699061e89d8ca58644b86c"
	reviewedMintCertificateScript = "d5e6846289d1b8d4a0945b7a1080e6a3dc2041c7591f0faaef3794ae7f207b1b"
)

var errCertificateScript = errors.New("La instalación de Nmap necesita la copia revisada de ssl-cert. El archivo falta o su huella no coincide.")
var errCertificateReview = errors.New("La instalación necesaria para leer certificados TLS cambió. Vuelve a revisar el escaneo.")

type certificateInstallation struct {
	directory, scriptSHA256 string
}

func (s *scanner) resolveCertificateInstallation() (certificateInstallation, error) {
	executable, err := s.resolve()
	if err != nil {
		return certificateInstallation{}, err
	}
	return s.certificateSource(executable)
}

func (s *scanner) certificateIssue(executable string) string {
	if executable == "" {
		return "Para leer certificados TLS se necesita una instalación de Nmap disponible."
	}
	if _, err := s.certificateSource(executable); err != nil {
		return err.Error()
	}
	return ""
}

func detectCertificateInstallation(executable string) (certificateInstallation, error) {
	data := "/usr/share/nmap"
	if runtime.GOOS == "windows" {
		data = filepath.Dir(executable)
	}
	data, err := filepath.EvalSymlinks(data)
	if err != nil || !filepath.IsAbs(data) {
		return certificateInstallation{}, errCertificateScript
	}
	digest, err := readCertificateScriptSHA256(filepath.Join(data, "scripts", certificateScriptFile))
	if err != nil || !isReviewedCertificateScript(digest) {
		return certificateInstallation{}, errCertificateScript
	}
	return certificateInstallation{directory: data, scriptSHA256: digest}, nil
}

func isReviewedCertificateScript(digest string) bool {
	return digest == reviewedCertificateScript || digest == reviewedMintCertificateScript
}

func readCertificateScriptSHA256(file string) (string, error) {
	const scriptLimit = 64 << 10
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scriptLimit {
		return "", errCertificateScript
	}
	input, err := os.Open(file)
	if err != nil {
		return "", errCertificateScript
	}
	defer input.Close()
	data, err := io.ReadAll(io.LimitReader(input, scriptLimit+1))
	if err != nil || len(data) > scriptLimit {
		return "", errCertificateScript
	}
	return sha256Hex(data), nil
}

type tlsCertificate struct {
	Subject   string `json:"subject,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

type nseElement struct {
	Key   string `xml:"key,attr"`
	Value string `xml:",chardata"`
}

type nseTable struct {
	Key      string       `xml:"key,attr"`
	Elements []nseElement `xml:"elem"`
}

type nsePortResult struct {
	ID       string       `xml:"id,attr"`
	Tables   []nseTable   `xml:"table"`
	Elements []nseElement `xml:"elem"`
}

func readTLSCertificate(results []nsePortResult, fingerprintFromPEM bool) *tlsCertificate {
	for _, result := range results {
		if result.ID != "ssl-cert" {
			continue
		}
		var cert tlsCertificate
		for _, table := range result.Tables {
			switch table.Key {
			case "subject":
				cert.Subject = certificateValue(table.Elements, "commonName")
			case "issuer":
				cert.Issuer = certificateValue(table.Elements, "commonName")
			case "validity":
				cert.NotBefore = certificateValue(table.Elements, "notBefore")
				cert.NotAfter = certificateValue(table.Elements, "notAfter")
			}
		}
		hash := certificateValue(result.Elements, "sha256")
		if bytes, err := hex.DecodeString(hash); err == nil && len(bytes) == 32 {
			cert.SHA256 = strings.ToLower(hash)
		} else if hash == "" && fingerprintFromPEM {
			cert.SHA256 = certificatePEMFingerprint(result.Elements)
		}
		if cert != (tlsCertificate{}) {
			return &cert
		}
	}
	return nil
}

func certificatePEMFingerprint(elements []nseElement) string {
	const maxCertificatePEM = 64 << 10
	for _, element := range elements {
		if element.Key != "pem" {
			continue
		}
		value := strings.TrimSpace(element.Value)
		if len(value) > maxCertificatePEM || !strings.HasPrefix(value, "-----BEGIN CERTIFICATE-----") {
			return ""
		}
		block, rest := pem.Decode([]byte(value))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 {
			return ""
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return ""
		}
		return sha256Hex(certificate.Raw)
	}
	return ""
}

func certificateValue(elements []nseElement, key string) string {
	for _, element := range elements {
		if element.Key == key {
			value := []rune(strings.Join(strings.Fields(element.Value), " "))
			if len(value) > 256 {
				return string(value[:255]) + "…"
			}
			return string(value)
		}
	}
	return ""
}
