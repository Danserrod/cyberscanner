package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

type storedEvidence struct {
	Entry     historyEntry
	Original  []byte
	Report    []byte
	XMLSHA256 string
}

type evidenceSummary struct {
	SchemaVersion     int       `json:"schema_version"`
	ReportID          string    `json:"report_id"`
	Source            string    `json:"source"`
	RecordedAt        time.Time `json:"recorded_at"`
	ScanStartedAt     time.Time `json:"scan_started_at,omitzero"`
	NmapVersion       string    `json:"nmap_version,omitempty"`
	ScanExit          string    `json:"scan_exit,omitempty"`
	HostCount         int       `json:"host_count"`
	OpenPortCount     int       `json:"open_port_count"`
	OriginalXMLSHA256 string    `json:"original_xml_sha256"`
	Hosts             []host    `json:"hosts"`
}

func (store *historyStore) evidence(ctx context.Context, id string) (storedEvidence, error) {
	var evidence storedEvidence
	entry := &evidence.Entry
	entry.ID = id
	var recordedAt int64
	err := store.db.QueryRowContext(ctx, `SELECT source, version, imported_at, hosts, open_ports,
		xml_sha256, original_xml, report_html FROM imports WHERE id = ?`, id).Scan(
		&entry.Source, &entry.Version, &recordedAt, &entry.Hosts, &entry.OpenPorts,
		&evidence.XMLSHA256, &evidence.Original, &evidence.Report)
	entry.ImportedAt = time.UnixMilli(recordedAt).UTC()
	return evidence, err
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func createEvidenceZip(evidence storedEvidence) ([]byte, error) {
	inv, err := readInventory(evidence.Original)
	if err != nil {
		return nil, errInvalidInventory
	}
	entry := evidence.Entry
	hosts := inv.Hosts
	if hosts == nil {
		hosts = []host{}
	}
	summary, err := json.MarshalIndent(evidenceSummary{
		SchemaVersion: 1, ReportID: entry.ID, Source: entry.Source, RecordedAt: entry.ImportedAt,
		ScanStartedAt: inv.startTime(), NmapVersion: entry.Version, ScanExit: inv.Finished.Exit,
		HostCount: entry.Hosts, OpenPortCount: entry.OpenPorts, OriginalXMLSHA256: evidence.XMLSHA256,
		Hosts: hosts,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	files := []struct {
		name string
		data []byte
	}{
		{"informe.html", evidence.Report},
		{"nmap/resultado.xml", evidence.Original},
		{"evidencias.json", append(summary, '\n')},
	}
	var archive, manifest bytes.Buffer
	writer := zip.NewWriter(&archive)
	for _, file := range files {
		fmt.Fprintf(&manifest, "%s  %s\n", sha256Hex(file.data), file.name)
		if err := writeZipFile(writer, file.name, file.data); err != nil {
			return nil, err
		}
	}
	if err := writeZipFile(writer, "hashes.sha256", manifest.Bytes()); err != nil {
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
