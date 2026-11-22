package main

import (
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const certificateScriptFile = "ssl-cert.nse"
const reviewedCertificateScript = "d093d98b58d9091bc6a5080fc469153161882e282d699061e89d8ca58644b86c"

var errCertificateScript = errors.New("La instalación de Nmap necesita la copia revisada de ssl-cert. El archivo falta o su huella no coincide.")
var errCertificateReview = errors.New("La instalación necesaria para leer certificados TLS cambió. Vuelve a revisar el escaneo.")

func (s *scanner) resolveCertificateDirectory() (string, error) {
	executable, err := s.resolve()
	if err != nil {
		return "", err
	}
	return s.certificateDirectory(executable)
}

func (s *scanner) certificateIssue(executable string) string {
	if executable == "" {
		return "Para leer certificados TLS se necesita una instalación de Nmap disponible."
	}
	if _, err := s.certificateDirectory(executable); err != nil {
		return err.Error()
	}
	return ""
}

func certificateDataDirectory(executable string) (string, error) {
	data := "/usr/share/nmap"
	if runtime.GOOS == "windows" {
		data = filepath.Dir(executable)
	}
	data, err := filepath.EvalSymlinks(data)
	if err != nil || !filepath.IsAbs(data) {
		return "", errCertificateScript
	}
	if err := verifyCertificateScript(filepath.Join(data, "scripts", certificateScriptFile), reviewedCertificateScript); err != nil {
		return "", err
	}
	return data, nil
}

func verifyCertificateScript(file, digest string) error {
	const scriptLimit = 64 << 10
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > scriptLimit {
		return errCertificateScript
	}
	input, err := os.Open(file)
	if err != nil {
		return errCertificateScript
	}
	defer input.Close()
	data, err := io.ReadAll(io.LimitReader(input, scriptLimit+1))
	if err != nil || len(data) > scriptLimit || sha256Hex(data) != digest {
		return errCertificateScript
	}
	return nil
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

func readTLSCertificate(results []nsePortResult) *tlsCertificate {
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
		}
		if cert != (tlsCertificate{}) {
			return &cert
		}
	}
	return nil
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
