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
	PartialXMLSHA256    string `json:"partial_xml_sha256,omitempty"`
	PartialXMLIssue     string `json:"partial_xml_issue,omitempty"`
}

type incompleteScanEvidence struct {
	Job          scanJob
	PartialXML   []byte
	PartialIssue string
}

func (store *historyStore) incompleteScanEvidence(ctx context.Context, id string) (incompleteScanEvidence, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return incompleteScanEvidence{}, err
	}
	defer tx.Rollback()
	job, err := readScanRun(tx.QueryRowContext(ctx, selectScanRun+` WHERE id = ?`, id))
	if err != nil {
		return incompleteScanEvidence{}, err
	}
	if !job.CanExportIncomplete() {
		return incompleteScanEvidence{}, errNoIncompleteEvidence
	}
	evidence := incompleteScanEvidence{Job: job}
	if job.HasPartialXML {
		evidence.PartialXML, err = readStoredArtifact(tx.QueryRowContext(ctx, selectPartialXML, id), false)
		if isArtifactError(err) {
			evidence.PartialIssue = err.Error()
		} else if err != nil {
			return incompleteScanEvidence{}, err
		}
	}
	return evidence, tx.Commit()
}

func createIncompleteScanZip(evidence incompleteScanEvidence) ([]byte, error) {
	job := evidence.Job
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
		PartialXMLIssue: evidence.PartialIssue,
	}
	files := []evidenceFile{{name: incompleteSummaryName}}
	if job.Diagnostic.Output != "" {
		summary.DiagnosticFile = diagnosticName
		files = append(files, evidenceFile{diagnosticName, []byte(job.Diagnostic.Output + "\n")})
	}
	if len(evidence.PartialXML) != 0 {
		summary.PartialXMLFile = partialXMLName
		summary.PartialXMLSHA256 = job.PartialXMLSHA256
		files = append(files, evidenceFile{partialXMLName, evidence.PartialXML})
	}
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, err
	}
	files[0].data = append(data, '\n')
	return zipEvidence(files)
}

func (a *app) downloadIncompleteScanEvidence(w http.ResponseWriter, r *http.Request) {
	evidence, err := a.history.incompleteScanEvidence(r.Context(), r.PathValue("id"))
	if errors.Is(err, errNoIncompleteEvidence) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if respondLookupError(w, r, err) {
		return
	}
	archive, err := createIncompleteScanZip(evidence)
	if err != nil {
		serverError(w, err)
		return
	}
	downloadZip(w, "ejecucion-"+evidence.Job.ID+".zip", archive)
}
