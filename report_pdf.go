package main

import (
	"bytes"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"codeberg.org/go-pdf/fpdf"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
)

const (
	pdfMargin = 18.
	pdfWidth  = 174.
)

func newReportPDF(title string) *fpdf.Fpdf {
	doc := fpdf.New("P", "mm", "A4", "")
	doc.SetCatalogSort(true)
	doc.SetMargins(pdfMargin, 25, pdfMargin)
	doc.SetAutoPageBreak(true, 21)
	doc.SetCellMargin(0)
	doc.SetTitle(title, true)
	doc.SetCreator("CyberScanner", true)
	doc.SetLang("es")
	doc.AddUTF8FontFromBytes("Go", "", goregular.TTF)
	doc.AddUTF8FontFromBytes("Go", "B", gobold.TTF)
	doc.SetHeaderFunc(func() {
		doc.SetXY(pdfMargin, 12)
		doc.SetFont("Go", "B", 10)
		doc.SetTextColor(18, 96, 76)
		doc.CellFormat(pdfWidth, 5, "CyberScanner", "", 0, "L", false, 0, "")
		doc.SetDrawColor(208, 226, 217)
		doc.Line(pdfMargin, 20, pdfMargin+pdfWidth, 20)
		doc.SetXY(pdfMargin, 25)
	})
	doc.SetFooterFunc(func() {
		doc.SetY(-16)
		doc.SetFont("Go", "", 9)
		doc.SetTextColor(83, 100, 97)
		doc.CellFormat(pdfWidth, 5, fmt.Sprintf("Página %d", doc.PageNo()), "", 0, "R", false, 0, "")
	})
	doc.AddPage()
	doc.SetFont("Go", "B", 23)
	doc.SetTextColor(23, 47, 41)
	doc.MultiCell(pdfWidth, 10, title, "", "L", false)
	doc.Ln(4)
	return doc
}

func pdfHeading(doc *fpdf.Fpdf, text string) {
	_, height := doc.GetPageSize()
	if doc.GetY()+20 > height-21 {
		doc.AddPage()
	}
	doc.Ln(3)
	doc.SetFont("Go", "B", 13)
	doc.SetTextColor(18, 96, 76)
	doc.MultiCell(pdfWidth, 6, pdfText(text), "", "L", false)
}

func pdfParagraph(doc *fpdf.Fpdf, text string) {
	doc.SetFont("Go", "", 10)
	doc.SetTextColor(23, 40, 37)
	doc.MultiCell(pdfWidth, 4.8, pdfText(text), "", "L", false)
}

func pdfText(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		// La fuente incrustada y el subconjunto PDF usan caracteres del plano básico.
		if r > 0xFFFF {
			return '�'
		}
		return r
	}, text)
}

func pdfAddressList(doc *fpdf.Fpdf, label string, addresses []netip.Addr) {
	if len(addresses) == 0 {
		return
	}
	values := make([]string, len(addresses))
	for i, address := range addresses {
		values[i] = address.String()
	}
	pdfParagraph(doc, label+strings.Join(values, ", "))
}

func inventoryPDF(evidence storedEvidence, inv inventory) ([]byte, error) {
	doc := newReportPDF("Informe de inventario")
	entry := evidence.Entry
	pdfParagraph(doc, "Informe: "+entry.Source)
	pdfParagraph(doc, fmt.Sprintf("Equipos registrados: %d  ·  Puertos abiertos: %d", entry.Hosts, entry.OpenPorts))
	pdfParagraph(doc, "Fecha del escaneo: "+inv.startedAt())
	pdfParagraph(doc, "Registro: "+entry.Date())
	pdfParagraph(doc, "Estado de origen: "+inv.sourceStatus())
	if entry.Version != "" {
		pdfParagraph(doc, "Versión de Nmap: "+entry.Version)
	}
	if run := evidence.Execution; run != nil {
		pdfParagraph(doc, "IP revisada: "+run.Target)
		pdfParagraph(doc, "Estado de la ejecución: "+run.State)
		pdfParagraph(doc, "Duración registrada: "+(time.Duration(run.DurationMillis)*time.Millisecond).String())
		if invocation := run.Invocation; invocation != nil {
			if invocation.TargetName != "" {
				pdfParagraph(doc, "Nombre DNS revisado: "+invocation.TargetName)
			}
			pdfAddressList(doc, "Direcciones resueltas: ", invocation.ResolvedAddresses)
			if invocation.TargetCIDR != "" {
				pdfParagraph(doc, "Bloque CIDR revisado "+invocation.TargetCIDR)
				pdfAddressList(doc, "Direcciones del bloque introducido\n", invocation.RequestedAddresses)
			} else {
				pdfAddressList(doc, "Direcciones de la lista introducida\n", invocation.RequestedAddresses)
			}
			if invocation.NmapVersion != "" {
				pdfParagraph(doc, "Versión de Nmap comprobada: "+invocation.NmapVersion)
			}
			if invocation.NmapExecutableSHA256 != "" {
				pdfParagraph(doc, "SHA-256 del ejecutable de Nmap "+invocation.NmapExecutableSHA256)
			}
			pdfParagraph(doc, "Plataforma de ejecución: "+invocation.Platform)
			pdfParagraph(doc, "Permiso declarado el "+invocation.ConfirmedDate())
			if invocation.TimeoutSeconds > 0 {
				pdfParagraph(doc, fmt.Sprintf("Límite de duración: %d segundos", invocation.TimeoutSeconds))
			}
			pdfParagraph(doc, "Parámetros registrados de Nmap: "+invocation.NmapParameters())
		}
		if run.Profile != "" {
			profile := run.Profile
			if invocation := run.Invocation; invocation != nil && invocation.ProfileRevision > 0 {
				profile += fmt.Sprintf(" (revisión %d)", invocation.ProfileRevision)
			}
			pdfParagraph(doc, "Perfil: "+profile)
		}
		var ports []string
		for _, port := range run.TCPPorts {
			ports = append(ports, strconv.Itoa(int(port)))
		}
		pdfParagraph(doc, "Puertos TCP solicitados: "+strings.Join(ports, ", "))
		if run.ReadGreeting {
			pdfParagraph(doc, "Lectura de saludos: activada")
		}
		if run.ReadCertificate {
			pdfParagraph(doc, "Lectura de certificados TLS: activada")
		}
	}
	pdfParagraph(doc, "SHA-256 del XML: "+evidence.XMLSHA256)
	if len(inv.Hosts) == 0 {
		pdfHeading(doc, "Equipos y servicios")
		pdfParagraph(doc, "El informe no contiene equipos.")
	}
	for _, record := range inv.Hosts {
		name := "Equipo sin identificar"
		if len(record.Names) > 0 && record.Names[0].Name != "" {
			name = record.Names[0].Name
		} else if len(record.Addresses) > 0 && record.Addresses[0].Value != "" {
			name = record.Addresses[0].Value
		}
		pdfHeading(doc, name)
		var addresses []string
		for _, address := range record.Addresses {
			addresses = append(addresses, address.Value)
		}
		if len(addresses) > 0 {
			pdfParagraph(doc, "Direcciones: "+strings.Join(addresses, ", "))
		}
		if len(record.OperatingSystems) != 0 {
			pdfParagraph(doc, "Estimaciones de sistema operativo en el XML")
			for _, estimate := range record.OperatingSystems {
				pdfParagraph(doc, fmt.Sprintf("%s · %d %% de coincidencia según Nmap", estimate.Name, estimate.Accuracy))
			}
		}
		for _, port := range record.Ports {
			pdfParagraph(doc, fmt.Sprintf("%d/%s  ·  %s", port.Number, port.Protocol, pdfObservation(port)))
			if cert := port.TLSCertificate; cert != nil {
				pdfParagraph(doc, "Certificado TLS")
				for _, field := range []struct{ label, value string }{
					{"Nombre común", cert.Subject}, {"Nombre común del emisor", cert.Issuer},
					{"Válido desde", cert.NotBefore}, {"Válido hasta", cert.NotAfter}, {"Huella SHA-256", cert.SHA256},
				} {
					if field.value != "" {
						pdfParagraph(doc, field.label+": "+field.value)
					}
				}
			}
		}
		for _, group := range record.Grouped {
			pdfParagraph(doc, fmt.Sprintf("Nmap agrupó %d puertos con estado %s.", group.Count, group.State))
		}
		if len(record.Ports) == 0 && len(record.Grouped) == 0 {
			pdfParagraph(doc, "El informe no registra puertos para este equipo.")
		}
	}
	var result bytes.Buffer
	err := doc.Output(&result)
	return result.Bytes(), err
}

func pdfObservation(port portObservation) string {
	if port.State.Value == "" {
		return "Sin detalle de este puerto"
	}
	parts := []string{port.State.Value}
	if service := port.Service.Detail(); service != "" {
		parts = append(parts, service)
	}
	if method := port.Service.MethodLabel(); method != "" {
		parts = append(parts, method)
	}
	return strings.Join(parts, " · ")
}

func comparisonPDF(base, current comparisonReport, result inventoryComparison, target netip.Addr) ([]byte, error) {
	doc := newReportPDF("Comparación de inventarios")
	if target.IsValid() {
		pdfParagraph(doc, "Dirección comparada "+target.String())
	}
	pdfParagraph(doc, "Base: "+base.Entry.Source+" · "+base.Date)
	pdfParagraph(doc, "Comparado: "+current.Entry.Source+" · "+current.Date)
	pdfParagraph(doc, fmt.Sprintf("Abiertos solo en el base: %d  ·  Solo en el comparado: %d", result.OnlyBase, result.OnlyCurrent))
	pdfParagraph(doc, fmt.Sprintf("Datos de servicio distintos: %d  ·  Sin diferencias observadas: %d", result.Updated, result.Same))
	if result.ComparedCertificates > 0 {
		pdfParagraph(doc, fmt.Sprintf("Certificados TLS distintos: %d  ·  Pares de huellas comparados: %d", result.ChangedCertificates, result.ComparedCertificates))
		pdfParagraph(doc, "Un puerto puede incluir cambios de servicio y de certificado.")
	} else {
		pdfParagraph(doc, "Sin pares de huellas TLS para el mismo puerto abierto.")
	}
	if target.IsValid() {
		pdfParagraph(doc, "Un puerto ausente puede estar agrupado o fuera del alcance.")
	} else {
		pdfParagraph(doc, "Los puertos se comparan usando una IP estable por equipo, con preferencia por IPv4. Un puerto ausente puede estar agrupado o fuera del alcance.")
	}
	if base.HasGroupedOpen || current.HasGroupedOpen {
		pdfParagraph(doc, "Nmap agrupó puertos abiertos en al menos uno de los informes.")
	}
	for _, change := range result.Differences {
		pdfHeading(doc, fmt.Sprintf("%s  ·  %d/%s", change.Endpoint.IP, change.Endpoint.Port, change.Endpoint.Protocol))
		pdfParagraph(doc, change.Label)
		pdfParagraph(doc, "Base: "+pdfObservation(change.Base))
		if change.CertificateChanged {
			pdfParagraph(doc, "SHA-256: "+change.Base.TLSCertificate.SHA256)
		}
		pdfParagraph(doc, "Comparado: "+pdfObservation(change.Current))
		if change.CertificateChanged {
			pdfParagraph(doc, "SHA-256: "+change.Current.TLSCertificate.SHA256)
		}
	}
	if len(result.OperatingSystemDifferences) != 0 {
		pdfHeading(doc, "Diferencias en las estimaciones de sistema operativo")
		for _, difference := range result.OperatingSystemDifferences {
			pdfParagraph(doc, difference.Address.String())
			for _, estimate := range difference.Base {
				pdfParagraph(doc, fmt.Sprintf("Base: %s · %d %%", estimate.Name, estimate.Accuracy))
			}
			for _, estimate := range difference.Compared {
				pdfParagraph(doc, fmt.Sprintf("Comparado: %s · %d %%", estimate.Name, estimate.Accuracy))
			}
		}
	}
	if len(result.AddressesOnlyBase) > 0 || len(result.AddressesOnlyCurrent) > 0 {
		pdfHeading(doc, "Direcciones presentes en un solo informe")
		for _, ip := range result.AddressesOnlyBase {
			pdfParagraph(doc, "Solo en el base: "+ip.String())
		}
		for _, ip := range result.AddressesOnlyCurrent {
			pdfParagraph(doc, "Solo en el comparado: "+ip.String())
		}
	}
	var output bytes.Buffer
	err := doc.Output(&output)
	return output.Bytes(), err
}

func (a *app) downloadReportPDF(w http.ResponseWriter, r *http.Request) {
	evidence, err := a.history.evidence(r.Context(), r.PathValue("id"), false)
	if respondLookupError(w, r, err) {
		return
	}
	data, err := evidence.reportPDF()
	if isArtifactError(err) {
		respondArtifactError(w, r, err)
		return
	}
	if errors.Is(err, errInvalidInventory) {
		http.Error(w, errInvalidInventory.Error(), http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	downloadPDF(w, "informe-"+evidence.Entry.ID+".pdf", data)
}

func (evidence storedEvidence) reportPDF() ([]byte, error) {
	inv, err := verifiedReportInventory(evidence.Original, evidence.observationData, evidence.XMLSHA256)
	if isArtifactError(err) {
		return nil, err
	}
	if err != nil {
		return nil, errInvalidInventory
	}
	return inventoryPDF(evidence, inv)
}

func downloadPDF(w http.ResponseWriter, name string, data []byte) {
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}
