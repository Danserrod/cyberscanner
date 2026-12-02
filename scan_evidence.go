package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
)

const (
	runSummaryName = "ejecucion.json"
	partialXMLName = "nmap/resultado-parcial.xml"
	diagnosticName = "nmap/diagnostico.txt"
)

var errNoRunEvidence = errors.New("El ZIP de ejecución está disponible al terminar un escaneo que carece de informe asociado.")

type scanRunSummary struct {
	SchemaVersion int `json:"schema_version"`
	evidenceExecution
	Message             string `json:"message,omitempty"`
	ReportUnavailable   bool   `json:"report_unavailable,omitempty"`
	ResultNotSaved      bool   `json:"result_not_saved,omitempty"`
	SessionXML          bool   `json:"session_xml,omitempty"`
	ExitCode            *int   `json:"exit_code,omitempty"`
	DiagnosticTruncated bool   `json:"diagnostic_truncated"`
	DiagnosticFile      string `json:"diagnostic_file,omitempty"`
	PartialXMLFile      string `json:"partial_xml_file,omitempty"`
	PartialXMLSHA256    string `json:"partial_xml_sha256,omitempty"`
	PartialXMLIssue     string `json:"partial_xml_issue,omitempty"`
}

type scanRunEvidence struct {
	Job          scanJob
	PartialXML   []byte
	PartialIssue string
}

func (store *historyStore) scanRunEvidence(ctx context.Context, id string) (scanRunEvidence, error) {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return scanRunEvidence{}, err
	}
	defer tx.Rollback()
	job, err := readScanRun(tx.QueryRowContext(ctx, selectScanRun+` WHERE id = ?`, id))
	if err != nil {
		return scanRunEvidence{}, err
	}
	if !job.CanExportRunEvidence() {
		return scanRunEvidence{}, errNoRunEvidence
	}
	evidence := scanRunEvidence{Job: job}
	if job.HasPartialXML {
		evidence.PartialXML, err = readStoredArtifact(tx.QueryRowContext(ctx, selectPartialXML, id), false)
		if isArtifactError(err) {
			evidence.PartialIssue = err.Error()
		} else if err != nil {
			return scanRunEvidence{}, err
		}
	}
	return evidence, tx.Commit()
}

func createScanRunZip(evidence scanRunEvidence) ([]byte, error) {
	job := evidence.Job
	ports, err := evidencePorts(job.Spec.Ports)
	if err != nil {
		return nil, err
	}
	summary := scanRunSummary{
		SchemaVersion: 1,
		evidenceExecution: evidenceExecution{
			ID: job.ID, Target: job.Spec.Target.String(), Profile: job.Spec.ProfileName, TCPPorts: ports,
			StartedAt: job.StartedAt.UTC(), FinishedAt: job.FinishedAt.UTC(), State: job.State,
			DurationMillis:  job.durationMillis(),
			ReadGreeting:    job.Spec.ReadGreeting,
			ReadCertificate: job.Spec.ReadCertificate,
			Invocation:      job.Invocation,
		},
		Message: job.Message, ExitCode: job.Diagnostic.ExitCode, DiagnosticTruncated: job.Diagnostic.Truncated,
		PartialXMLIssue: evidence.PartialIssue, ReportUnavailable: job.ReportUnavailable(),
		ResultNotSaved: job.ResultNotSaved, SessionXML: len(job.SessionXML) != 0,
	}
	files := []evidenceFile{{name: runSummaryName}}
	if job.Diagnostic.Output != "" {
		summary.DiagnosticFile = diagnosticName
		files = append(files, evidenceFile{diagnosticName, []byte(job.Diagnostic.Output + "\n")})
	}
	if len(evidence.PartialXML) != 0 {
		summary.PartialXMLFile = partialXMLName
		summary.PartialXMLSHA256 = job.PartialXMLSHA256
		if summary.SessionXML {
			summary.PartialXMLSHA256 = sha256Hex(evidence.PartialXML)
		}
		files = append(files, evidenceFile{partialXMLName, evidence.PartialXML})
	}
	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, err
	}
	files[0].data = append(data, '\n')
	return zipEvidence(files)
}

func (a *app) downloadScanRunEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	live := a.scanner.current()
	var evidence scanRunEvidence
	var err error
	if live.ID == id && live.HasSessionEvidence() {
		evidence = scanRunEvidence{Job: live, PartialXML: live.SessionXML}
	} else {
		evidence, err = a.history.scanRunEvidence(r.Context(), id)
	}
	if errors.Is(err, errNoRunEvidence) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if respondLookupError(w, r, err) {
		return
	}
	archive, err := createScanRunZip(evidence)
	if err != nil {
		serverError(w, err)
		return
	}
	downloadZip(w, "ejecucion-"+evidence.Job.ID+".zip", archive)
}
