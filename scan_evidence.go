package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

const (
	incompleteSummaryName = "ejecucion.json"
	partialXMLName        = "nmap/resultado-parcial.xml"
	diagnosticName        = "nmap/diagnostico.txt"
)

var errNoIncompleteEvidence = errors.New("El ZIP de ejecución incompleta está disponible para escaneos cerrados sin completar.")

type incompleteScanSummary struct {
	SchemaVersion int `json:"schema_version"`
	evidenceExecution
	Message             string `json:"message,omitempty"`
	ExitCode            *int   `json:"exit_code,omitempty"`
	DiagnosticTruncated bool   `json:"diagnostic_truncated"`
	DiagnosticFile      string `json:"diagnostic_file,omitempty"`
	PartialXMLFile      string `json:"partial_xml_file,omitempty"`
}

func (store *historyStore) incompleteScanEvidence(ctx context.Context, id string) (scanJob, []byte, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return scanJob{}, nil, err
	}
	defer tx.Rollback()
	job, err := readScanRun(tx.QueryRowContext(ctx, selectScanRun+` WHERE id = ?`, id))
	if err != nil {
		return scanJob{}, nil, err
	}
	if !job.CanExportIncomplete() {
		return scanJob{}, nil, errNoIncompleteEvidence
	}
	var partial []byte
	if job.HasPartialXML {
		if err := tx.QueryRowContext(ctx, `SELECT partial_xml FROM scan_runs WHERE id = ?`, id).Scan(&partial); err != nil {
			return scanJob{}, nil, err
		}
	}
	return job, partial, tx.Commit()
}

func createIncompleteScanZip(job scanJob, partial []byte) ([]byte, error) {
	ports, err := evidencePorts(job.Spec.Ports)
	if err != nil {
		return nil, err
	}
	summary := incompleteScanSummary{
		SchemaVersion: 1,
		evidenceExecution: evidenceExecution{
			ID: job.ID, Target: job.Spec.Target.String(), Profile: job.Spec.ProfileName, TCPPorts: ports,
			StartedAt: job.StartedAt.UTC(), FinishedAt: job.FinishedAt.UTC(), State: job.State,
			DurationMillis:  max(0, job.FinishedAt.UnixMilli()-job.StartedAt.UnixMilli()),
			ReadGreeting:    job.Spec.ReadGreeting,
			ReadCertificate: job.Spec.ReadCertificate,
			Invocation:      job.Invocation,
		},
		Message: job.Message, ExitCode: job.Diagnostic.ExitCode, DiagnosticTruncated: job.Diagnostic.Truncated,
	}
	files := []evidenceFile{{name: incompleteSummaryName}}
	if job.Diagnostic.Output != "" {
		summary.DiagnosticFile = diagnosticName
		files = append(files, evidenceFile{diagnosticName, []byte(job.Diagnostic.Output + "\n")})
	}
	if len(partial) != 0 {
		summary.PartialXMLFile = partialXMLName
		files = append(files, evidenceFile{partialXMLName, partial})
	}
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, err
	}
	files[0].data = append(data, '\n')
	return zipEvidence(files)
}

func (a *app) downloadIncompleteScanEvidence(w http.ResponseWriter, r *http.Request) {
	job, partial, err := a.history.incompleteScanEvidence(r.Context(), r.PathValue("id"))
	if errors.Is(err, errNoIncompleteEvidence) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if respondLookupError(w, r, err) {
		return
	}
	archive, err := createIncompleteScanZip(job, partial)
	if err != nil {
		serverError(w, err)
		return
	}
	downloadZip(w, "ejecucion-"+job.ID+".zip", archive)
}
