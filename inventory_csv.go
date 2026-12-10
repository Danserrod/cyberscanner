package main

import (
	"bytes"
	"encoding/csv"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func (evidence storedEvidence) reportCSV() ([]byte, error) {
	inventory, err := verifiedReportInventory(evidence.Original, evidence.observationData, evidence.XMLSHA256)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	writer := newSpreadsheetCSV(&output, []string{"informe_id", "registrado_utc", "equipo", "direcciones", "nombres", "estado_equipo",
		"tipo_fila", "protocolo", "puerto", "estado_puerto", "servicio", "producto", "version_servicio", "metodo", "tls_sha256", "cantidad"})
	for index, machine := range inventory.Hosts {
		addresses := make([]string, 0, len(machine.Addresses))
		for _, address := range machine.Addresses {
			addresses = append(addresses, address.Value)
		}
		names := make([]string, 0, len(machine.Names))
		for _, name := range machine.Names {
			names = append(names, name.Name)
		}
		base := []string{evidence.Entry.ID, evidence.Entry.ImportedAt.UTC().Format(time.RFC3339Nano), strconv.Itoa(index + 1),
			strings.Join(addresses, ", "), strings.Join(names, ", "), machine.State.Value}
		for _, port := range machine.Ports {
			writeSpreadsheetRecord(writer, append(base, "puerto", port.Protocol, strconv.Itoa(int(port.Number)), port.State.Value,
				port.Service.Name, port.Service.Product, port.Service.Version, port.Service.Method, csvTLSFingerprint(port), ""))
		}
		for _, group := range machine.Grouped {
			writeSpreadsheetRecord(writer, append(base, "grupo", "", "", group.State, "", "", "", "", "", strconv.Itoa(group.Count)))
		}
		if len(machine.Ports) == 0 && len(machine.Grouped) == 0 {
			writeSpreadsheetRecord(writer, append(base, "equipo", "", "", "", "", "", "", "", "", ""))
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func csvTLSFingerprint(port portObservation) string {
	if port.TLSCertificate == nil {
		return ""
	}
	return port.TLSCertificate.SHA256
}

func newSpreadsheetCSV(output *bytes.Buffer, header []string) *csv.Writer {
	output.WriteString("\ufeff")
	return newSpreadsheetRecordWriter(output, header)
}

func newSpreadsheetRecordWriter(output io.Writer, header []string) *csv.Writer {
	writer := csv.NewWriter(output)
	writer.UseCRLF = true
	_ = writer.Write(header)
	return writer
}

func writeSpreadsheetRecord(writer *csv.Writer, fields []string) error {
	for index, value := range fields {
		fields[index] = spreadsheetCell(value)
	}
	return writer.Write(fields)
}

func spreadsheetCell(value string) string {
	visible := strings.TrimLeftFunc(value, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf)
	})
	first, _ := utf8.DecodeRuneInString(visible)
	if strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") || strings.HasPrefix(value, "\n") || strings.ContainsRune("=+-@＝＋－＠", first) {
		return "'" + value
	}
	return value
}

func (a *app) downloadReportCSV(w http.ResponseWriter, r *http.Request) {
	a.downloadReportData(w, r, "csv", "text/csv; charset=utf-8", storedEvidence.reportCSV)
}
