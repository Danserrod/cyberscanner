package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	evidenceReportName   = "informe.html"
	evidenceXMLName      = "nmap/resultado.xml"
	evidenceJSONName     = "evidencias.json"
	evidenceManifestName = "hashes.sha256"
)

type storedEvidence struct {
	Entry           historyEntry
	Original        []byte
	observationData []byte
	Report          []byte
	XMLSHA256       string
	HTMLSHA256      string
	Execution       *evidenceExecution
	Diagnostic      scanDiagnostic
}

type evidenceSummary struct {
	SchemaVersion     int                 `json:"schema_version"`
	ReportID          string              `json:"report_id"`
	Source            string              `json:"source"`
	RecordedAt        time.Time           `json:"recorded_at"`
	ScanStartedAt     time.Time           `json:"scan_started_at,omitzero"`
	NmapVersion       string              `json:"nmap_version,omitempty"`
	ScanExit          string              `json:"scan_exit,omitempty"`
	HostCount         int                 `json:"host_count"`
	OpenPortCount     int                 `json:"open_port_count"`
	OriginalXMLSHA256 string              `json:"original_xml_sha256"`
	Hosts             []host              `json:"hosts"`
	Execution         *evidenceExecution  `json:"execution,omitempty"`
	Diagnostic        *evidenceDiagnostic `json:"diagnostic,omitempty"`
}

type evidenceDiagnostic struct {
	ExitCode  *int   `json:"exit_code,omitempty"`
	File      string `json:"file,omitempty"`
	Truncated bool   `json:"truncated"`
}

type evidenceExecution struct {
	Invocation      *scanInvocation `json:"invocation,omitempty"`
	ID              string          `json:"id"`
	Target          string          `json:"target"`
	Profile         string          `json:"profile,omitempty"`
	TCPPorts        []uint16        `json:"requested_tcp_ports"`
	StartedAt       time.Time       `json:"started_at"`
	FinishedAt      time.Time       `json:"finished_at"`
	DurationMillis  int64           `json:"duration_ms"`
	State           string          `json:"state"`
	ReadGreeting    bool            `json:"read_service_greeting,omitempty"`
	ReadCertificate bool            `json:"read_tls_certificate,omitempty"`
}

func (store *historyStore) evidence(ctx context.Context, id string, includeHTML bool) (storedEvidence, error) {
	htmlColumns := "NULL, ''"
	if includeHTML {
		htmlColumns = "i.report_html, coalesce(i.html_sha256, '')"
	}
	var evidence storedEvidence
	entry := &evidence.Entry
	entry.ID = id
	var recordedAt, startedAt, finishedAt int64
	var run evidenceExecution
	var ports string
	var invocation []byte
	err := store.db.QueryRowContext(ctx, `SELECT i.source, i.version, i.imported_at, i.hosts, i.open_ports,
		i.xml_sha256, i.original_xml, `+htmlColumns+`,
		coalesce(s.id, ''), coalesce(s.target, ''), coalesce(s.profile_name, ''), coalesce(s.ports, ''),
		coalesce(s.started_at, 0), coalesce(s.finished_at, 0), coalesce(s.state, ''),
		s.exit_code, coalesce(s.diagnostic, ''), coalesce(s.diagnostic_truncated, 0), coalesce(s.read_greeting, 0), coalesce(s.read_certificate, 0), coalesce(s.invocation, 'null'), i.greeting_services
		FROM imports i LEFT JOIN scan_runs s ON s.report_id = i.id WHERE i.id = ?`, id).Scan(
		&entry.Source, &entry.Version, &recordedAt, &entry.Hosts, &entry.OpenPorts,
		&evidence.XMLSHA256, &evidence.Original, &evidence.Report, &evidence.HTMLSHA256,
		&run.ID, &run.Target, &run.Profile, &ports, &startedAt, &finishedAt, &run.State,
		&evidence.Diagnostic.ExitCode, &evidence.Diagnostic.Output, &evidence.Diagnostic.Truncated, &run.ReadGreeting, &run.ReadCertificate, &invocation, &evidence.observationData)
	if err != nil {
		return storedEvidence{}, err
	}
	entry.ImportedAt = time.UnixMilli(recordedAt).UTC()
	if run.ID != "" {
		if err := json.Unmarshal(invocation, &run.Invocation); err != nil {
			return storedEvidence{}, err
		}
		run.TCPPorts, err = evidencePorts(ports)
		if err != nil {
			return storedEvidence{}, err
		}
		run.StartedAt = time.UnixMilli(startedAt).UTC()
		run.FinishedAt = time.UnixMilli(finishedAt).UTC()
		run.DurationMillis = max(0, finishedAt-startedAt)
		evidence.Execution = &run
	}
	return evidence, nil
}

func evidencePorts(saved string) ([]uint16, error) {
	fields := strings.Split(saved, ",")
	ports := make([]uint16, 0, len(fields))
	for _, field := range fields {
		port, err := strconv.ParseUint(field, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("puerto TCP guardado no válido: %q", field)
		}
		ports = append(ports, uint16(port))
	}
	return ports, nil
}

var (
	errArtifactMissing     = errors.New("El archivo guardado no está disponible.")
	errArtifactHashMissing = errors.New("Falta la huella guardada del XML original.")
	errArtifactMismatch    = errors.New("El archivo guardado no coincide con su huella original.")
)

type evidenceFingerprint struct {
	Saved, Actual string
	Missing       bool
}

func artifactFingerprint(data []byte, saved string) evidenceFingerprint {
	if len(data) == 0 {
		return evidenceFingerprint{Saved: saved, Missing: true}
	}
	return evidenceFingerprint{Saved: saved, Actual: sha256Hex(data)}
}

func (fingerprint evidenceFingerprint) check(requireSaved bool) error {
	switch {
	case fingerprint.Missing:
		return errArtifactMissing
	case requireSaved && fingerprint.Saved == "":
		return errArtifactHashMissing
	case fingerprint.Changed():
		return errArtifactMismatch
	default:
		return nil
	}
}

func isArtifactError(err error) bool {
	return errors.Is(err, errArtifactMissing) || errors.Is(err, errArtifactHashMissing) || errors.Is(err, errArtifactMismatch)
}

func (fingerprint evidenceFingerprint) Changed() bool {
	return fingerprint.Saved != "" && fingerprint.Saved != fingerprint.Actual
}

func verifiedReportInventory(xml, metadata []byte, hash string) (inventory, error) {
	if err := artifactFingerprint(xml, hash).check(true); err != nil {
		return inventory{}, err
	}
	return readReportInventory(xml, metadata)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func reportWithEvidenceLinks(report []byte, includeDiagnosticFile bool) []byte {
	links := `    <section class="panel" aria-labelledby="evidence-files-title">
      <h2 id="evidence-files-title">Archivos de evidencias</h2>
      <ul class="evidence-files">
        <li><a href="` + evidenceXMLName + `" download>XML original de Nmap</a></li>
        <li><a href="` + evidenceJSONName + `" download>Inventario JSON</a></li>
        <li><a href="` + evidenceManifestName + `" download>Manifiesto SHA-256</a></li>
`
	if includeDiagnosticFile {
		links += `        <li><a href="` + diagnosticName + `" download>Diagnóstico de Nmap</a></li>
`
	}
	links += `      </ul>
    </section>
`
	// El HTML guardado es inmutable. Solo se añade esta sección a la copia del ZIP.
	end := bytes.LastIndex(report, []byte("  </main>"))
	if end < 0 {
		end = len(report)
	}
	return bytes.Join([][]byte{report[:end], []byte(links), report[end:]}, nil)
}

func (evidence storedEvidence) normalizedJSON(includeDiagnostic bool) ([]byte, bool, error) {
	inv, err := readReportInventory(evidence.Original, evidence.observationData)
	if err != nil {
		return nil, false, err
	}
	entry := evidence.Entry
	hosts := inv.Hosts
	if hosts == nil {
		hosts = []host{}
	}
	summary := evidenceSummary{
		SchemaVersion: 1, ReportID: entry.ID, Source: entry.Source, RecordedAt: entry.ImportedAt,
		ScanStartedAt: inv.startTime(), NmapVersion: entry.Version, ScanExit: inv.Finished.Exit,
		HostCount: entry.Hosts, OpenPortCount: entry.OpenPorts, OriginalXMLSHA256: evidence.XMLSHA256,
		Hosts: hosts, Execution: evidence.Execution,
	}
	diagnostic := evidence.Diagnostic
	if includeDiagnostic && diagnostic.Available() {
		summary.Diagnostic = &evidenceDiagnostic{ExitCode: diagnostic.ExitCode, Truncated: diagnostic.Truncated}
		if diagnostic.Output != "" {
			summary.Diagnostic.File = diagnosticName
		}
	}
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, false, err
	}
	return append(data, '\n'), summary.Diagnostic != nil && summary.Diagnostic.File != "", nil
}

func (evidence storedEvidence) reportJSON() ([]byte, error) {
	if err := artifactFingerprint(evidence.Original, evidence.XMLSHA256).check(true); err != nil {
		return nil, err
	}
	data, _, err := evidence.normalizedJSON(false)
	return data, err
}

func createEvidenceZip(evidence storedEvidence, includeDiagnostic bool) ([]byte, error) {
	data, hasDiagnosticFile, err := evidence.normalizedJSON(includeDiagnostic)
	if err != nil {
		return nil, err
	}
	files := []evidenceFile{
		{evidenceReportName, reportWithEvidenceLinks(evidence.Report, hasDiagnosticFile)},
		{evidenceXMLName, evidence.Original},
		{evidenceJSONName, data},
	}
	if hasDiagnosticFile {
		files = append(files, evidenceFile{diagnosticName, []byte(evidence.Diagnostic.Output + "\n")})
	}
	return zipEvidence(files)
}

type evidenceFile struct {
	name string
	data []byte
}

func zipEvidence(files []evidenceFile) ([]byte, error) {
	var archive, manifest bytes.Buffer
	writer := zip.NewWriter(&archive)
	for _, file := range files {
		fmt.Fprintf(&manifest, "%s  %s\n", sha256Hex(file.data), file.name)
		if err := writeZipFile(writer, file.name, file.data); err != nil {
			return nil, err
		}
	}
	if err := writeZipFile(writer, evidenceManifestName, manifest.Bytes()); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
}

func writeZipFile(writer *zip.Writer, name string, data []byte) error {
	file, err := writer.Create(name)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	return err
}
