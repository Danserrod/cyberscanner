package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode"
)

const maxXMLSize = 4 << 20

var errInvalidInventory = errors.New("El archivo no es una salida XML de Nmap válida o está incompleto.")

//go:embed web/*.html web/style.css web/scan.js examples/nmap-ejemplo.xml
var assets embed.FS

var (
	pages      = template.Must(template.ParseFS(assets, "web/*.html"))
	stylesheet = asset("web/style.css")
	exampleXML = asset("examples/nmap-ejemplo.xml")
)

type app struct {
	history    *historyStore
	recovery   *browserRecovery
	recovered  bool
	scanner    *scanner
	host       string
	cookieName string
	launchKey  string
	sessionKey string
	csrfKey    string
}

type reportView struct {
	Entry     historyEntry
	Inventory inventory
	StartedAt string
	Status    string
	XMLHash   string
	Style     template.CSS
	Scan      *scanJob
}

func asset(name string) []byte {
	data, err := assets.ReadFile(name)
	if err != nil {
		panic(err)
	}
	return data
}

func newApp(history *historyStore, host string) *app {
	_, port, _ := net.SplitHostPort(host)
	a := &app{
		history: history, host: host, cookieName: "cyberscanner_" + port,
		launchKey: rand.Text(), sessionKey: rand.Text(), csrfKey: rand.Text(),
	}
	a.scanner = &scanner{
		store: history, timeout: time.Minute, resolve: findNmap, run: runNmap,
		certificateSource: detectCertificateInstallation,
		probeVersion:      probeInstalledNmap,
		lookupIP:          net.DefaultResolver.LookupNetIP,
		save: func(ctx context.Context, job scanJob, data []byte) (string, error) {
			return a.persistReport(ctx, "Nmap · "+job.Spec.Target.String(), data, &job)
		},
	}
	return a
}

func (a *app) launchURL() string { return "http://" + a.host + "/inicio/" + a.launchKey }

func (a *app) handler() http.Handler {
	routes := http.NewServeMux()
	routes.HandleFunc("GET /inicio/{key}", a.startSession)
	routes.HandleFunc("GET /{$}", a.withSession(a.home))
	routes.HandleFunc("GET /comparar", a.withSession(a.compareReports))
	routes.HandleFunc("GET /configuracion", a.withSession(a.viewScanSettings))
	routes.HandleFunc("POST /configuracion", a.withSession(a.saveScanSettings))
	routes.HandleFunc("POST /configuracion/caducidad", a.withSession(a.saveRetentionSettings))
	routes.HandleFunc("GET /evidencias/verificar", a.withSession(a.viewEvidenceZipCheck))
	routes.HandleFunc("POST /evidencias/verificar", a.withSession(a.verifyEvidenceZip))
	routes.HandleFunc("GET /historial/copia", a.withSession(a.viewBackup))
	routes.HandleFunc("POST /historial/copia/revisar-evidencias", a.withSession(a.auditCurrentHistory))
	routes.HandleFunc("POST /historial/copia/revisar-indice", a.withSession(a.auditHostHistoryIndex))
	routes.HandleFunc("POST /historial/copia/reconstruir-indice", a.withSession(a.rebuildHostIndexInBrowser))
	routes.HandleFunc("GET /historial/copia/compactar", a.withSession(a.reviewHistoryCompaction))
	routes.HandleFunc("POST /historial/copia/compactar", a.withSession(a.compactHistoryInBrowser))
	routes.HandleFunc("GET /historial/copia/caducidad.json", a.withSession(a.downloadRetentionPreview))
	routes.HandleFunc("GET /historial/copia/caducidad.csv", a.withSession(a.downloadRetentionPreview))
	routes.HandleFunc("POST /historial/copia/caducidad.db", a.withSession(a.downloadRetentionArchive))
	routes.HandleFunc("GET "+retentionHoldsPath, a.withSession(a.viewRetentionHolds))
	routes.HandleFunc("GET "+retentionHoldsPath+".json", a.withSession(a.downloadRetentionHolds))
	routes.HandleFunc("GET "+retentionHoldsPath+".csv", a.withSession(a.downloadRetentionHolds))
	routes.HandleFunc("POST "+retentionHoldsPath, a.withSession(a.changeRetentionHold))
	routes.HandleFunc("POST "+retentionHoldsPath+"/motivo", a.withSession(a.editRetentionHoldReason))
	routes.HandleFunc("GET "+retentionRemovalPath, a.withSession(a.reviewRetentionRemoval))
	routes.HandleFunc("POST "+retentionRemovalPath, a.withSession(a.confirmRetentionRemoval))
	routes.HandleFunc("GET /historial/equipo", a.withSession(a.viewHostHistory))
	routes.HandleFunc("GET /historial/informes.csv", a.withSession(a.downloadReportListCSV))
	routes.HandleFunc("POST /historial/copia", a.withSession(a.downloadHistoryBackup))
	if a.recovery != nil {
		routes.HandleFunc("POST /historial/copia/recuperar", a.withSession(a.restoreBackupInBrowser))
		routes.HandleFunc("POST /historial/copia/guardar-recuperacion", a.withSession(a.saveBackupInBrowser))
		routes.HandleFunc("POST /historial/copia/guardar-local", a.withSession(a.saveFullHistoryInBrowser))
		routes.HandleFunc("POST /historial/copia/verificar", a.withSession(a.verifyBackupInBrowser))
		routes.HandleFunc("POST /historial/copia/abrir", a.withSession(a.openRecoveredHistory))
		routes.HandleFunc("POST /historial/copia/descargar-recuperacion", a.withSession(a.downloadRecoveredHistory))
		routes.HandleFunc("POST /historial/copia/verificar-recuperacion", a.withSession(a.verifyRecoveredHistory))
		routes.HandleFunc("POST /historial/copia/nombrar-recuperacion", a.withSession(a.renameRecoveredHistory))
		routes.HandleFunc("POST /historial/copia/recuperaciones.json", a.withSession(a.downloadRecoveryIndex))
		routes.HandleFunc("POST /historial/copia/recuperaciones.csv", a.withSession(a.downloadRecoveryIndex))
		routes.HandleFunc("POST /historial/copia/cerrar", a.withSession(a.closeRecoveredHistory))
	}
	routes.HandleFunc("GET /diagnostico", a.withSession(a.diagnoseNmap))
	routes.HandleFunc("GET /estilos.css", a.withSession(a.style))
	routes.HandleFunc("GET /escaneo.js", a.withSession(a.scanScript))
	routes.HandleFunc("GET /perfiles", a.withSession(a.viewProfiles))
	routes.HandleFunc("GET /perfiles/{id}/{action}", a.withSession(a.profileAction))
	routes.HandleFunc("POST /perfiles/crear", a.withSession(a.saveProfile))
	routes.HandleFunc("POST /perfiles/importar", a.withSession(a.importProfile))
	routes.HandleFunc("POST /perfiles/vista-previa", a.withSession(a.previewProfile))
	routes.HandleFunc("POST /perfiles/{id}/vista-previa", a.withSession(a.previewProfile))
	routes.HandleFunc("POST /perfiles/{id}/editar", a.withSession(a.saveProfile))
	routes.HandleFunc("POST /perfiles/{id}/eliminar", a.withSession(a.deleteProfile))
	routes.HandleFunc("GET /escaneos/nuevo", a.withSession(a.newScan))
	routes.HandleFunc("GET /escaneos", a.withSession(a.listScans))
	routes.HandleFunc("POST /escaneos/cargar-plantilla", a.withSession(a.loadScanTemplate))
	routes.HandleFunc("POST /escaneos/revisar", a.withSession(a.reviewScan))
	routes.HandleFunc("POST /escaneos/editar-revision", a.withSession(a.editScanReview))
	routes.HandleFunc("POST /escaneos/iniciar", a.withSession(a.startScan))
	routes.HandleFunc("GET /escaneos/{id}", a.withSession(a.viewScan))
	routes.HandleFunc("GET /escaneos/{id}/estado", a.withSession(a.scanStatus))
	routes.HandleFunc("GET /escaneos/{id}/configuracion", a.withSession(a.loadRecordedScan))
	routes.HandleFunc("GET /escaneos/{id}/xml-parcial", a.withSession(a.downloadPartialScan))
	routes.HandleFunc("GET /escaneos/{id}/evidencias.zip", a.withSession(a.downloadScanRunEvidence))
	routes.HandleFunc("POST /escaneos/{id}/cancelar", a.withSession(a.cancelScan))
	routes.HandleFunc("GET /escaneos/{id}/eliminar", a.withSession(a.confirmScanDeletion))
	routes.HandleFunc("POST /escaneos/{id}/eliminar", a.withSession(a.deleteScan))
	routes.HandleFunc("GET /ejemplo.xml", a.withSession(a.downloadExample))
	routes.HandleFunc("POST /importar", a.withSession(a.importXML))
	routes.HandleFunc("POST /importar-ejemplo", a.withSession(a.importExample))
	routes.HandleFunc("GET /informes/{id}", a.withSession(a.viewReport))
	routes.HandleFunc("GET /informes/{id}/descargar", a.withSession(a.downloadReport))
	routes.HandleFunc("GET /informes/{id}/informe.pdf", a.withSession(a.downloadReportPDF))
	routes.HandleFunc("GET /informes/{id}/inventario.json", a.withSession(a.downloadReportJSON))
	routes.HandleFunc("GET /informes/{id}/inventario.csv", a.withSession(a.downloadReportCSV))
	routes.HandleFunc("GET /informes/{id}/xml", a.withSession(a.downloadOriginal))
	routes.HandleFunc("GET /informes/{id}/evidencias", a.withSession(a.viewEvidence))
	routes.HandleFunc("GET /informes/{id}/evidencias.zip", a.withSession(a.downloadEvidence))
	routes.HandleFunc("GET /informes/{id}/eliminar", a.withSession(a.confirmReportDeletion))
	routes.HandleFunc("POST /informes/{id}/eliminar", a.withSession(a.deleteReport))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cache-Control", "no-store")
		if r.Host != a.host {
			http.Error(w, "Dirección local no válida.", http.StatusBadRequest)
			return
		}
		routes.ServeHTTP(w, r)
	})
}

func (a *app) startSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !sameToken(r.PathValue("key"), a.launchKey) {
		http.NotFound(w, r)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: a.cookieName, Value: a.sessionKey, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *app) withSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(a.cookieName)
		if err != nil || !sameToken(cookie.Value, a.sessionKey) {
			http.Error(w, "Abre el enlace de sesión que aparece en la terminal de CyberScanner.", http.StatusUnauthorized)
			return
		}
		origin := r.Header.Get("Origin")
		site := r.Header.Get("Sec-Fetch-Site")
		if (origin != "" && origin != "http://"+a.host) || site == "cross-site" ||
			(r.Method == http.MethodPost && site == "same-site") {
			http.Error(w, "Origen no permitido.", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func sameToken(received, expected string) bool {
	return subtle.ConstantTimeCompare([]byte(received), []byte(expected)) == 1
}

func (a *app) home(w http.ResponseWriter, r *http.Request) {
	a.renderHome(w, r, http.StatusOK, "")
}

func (a *app) renderHome(w http.ResponseWriter, r *http.Request, status int, message string) {
	history, err := a.homeHistory(r)
	if err != nil {
		serverError(w, err)
		return
	}
	if status == http.StatusOK && history.FilterError != "" {
		status = http.StatusUnprocessableEntity
	}
	view := struct {
		History    homeHistory
		CSRF       string
		MaxImports int
		Error      string
		Scan       scanJob
		Recovered  bool
	}{History: history, CSRF: a.csrfKey, MaxImports: maxImportBatch, Error: message, Scan: a.scanner.current(), Recovered: a.recovered}
	renderPage(w, status, "home.html", view)
}

func renderPage(w http.ResponseWriter, status int, name string, view any) {
	var page bytes.Buffer
	if err := pages.ExecuteTemplate(&page, name, view); err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(page.Bytes())
}

func (a *app) style(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Write(stylesheet)
}

func (a *app) downloadExample(w http.ResponseWriter, _ *http.Request) {
	download(w, "nmap-ejemplo.xml", exampleXML)
}

func (a *app) importExample(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || !sameToken(r.PostForm.Get("csrf"), a.csrfKey) {
		http.Error(w, "La solicitud de importación no es válida. Recarga la página.", http.StatusForbidden)
		return
	}
	a.saveImport(w, r, "nmap-ejemplo.xml", exampleXML)
}

func sourceName(name string) string {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, name))
	if name == "" || name == "." || name == "/" {
		return "resultado.xml"
	}
	if runes := []rune(name); len(runes) > 160 {
		return string(runes[:157]) + "…"
	}
	return name
}

func (a *app) saveImport(w http.ResponseWriter, r *http.Request, source string, data []byte) {
	id, err := a.persistReport(r.Context(), source, data, nil)
	if err != nil {
		a.renderImportError(w, r, err)
		return
	}
	http.Redirect(w, r, "/informes/"+id, http.StatusSeeOther)
}

type compiledReport struct {
	entry   historyEntry
	xmlHash string
	html    []byte
}

func compileReport(source string, data []byte, job *scanJob) (compiledReport, error) {
	var observations reportObservations
	if job != nil {
		observations.serviceGreetings = job.Greetings
		if job.Invocation != nil && job.Invocation.CertificateScriptSHA256 == reviewedMintCertificateScript {
			observations.CertificateScriptSHA256 = job.Invocation.CertificateScriptSHA256
		}
	}
	inv, err := readInventoryWithCertificates(data, observations.CertificateScriptSHA256 != "")
	if err != nil {
		return compiledReport{}, errInvalidInventory
	}
	if job != nil && inv.Finished.Exit != "success" {
		return compiledReport{}, errors.New("Nmap no confirmó que el escaneo se completara.")
	}
	observations.ImportedOperatingSystems = inv.applyImportedOperatingSystems(job == nil)
	entry := historyEntry{
		ID: rand.Text(), Source: source, Version: inv.Version,
		ImportedAt: time.Now().UTC(), Hosts: len(inv.Hosts),
		ObservedAt: inv.startTime(),
		HostSearch: inventoryHostSearch(inv),
	}
	if len(observations.Services) != 0 || observations.CertificateScriptSHA256 != "" || observations.ImportedOperatingSystems {
		entry.observationData, err = json.Marshal(observations)
		if err != nil {
			return compiledReport{}, err
		}
		observations.apply(&inv)
	}
	for _, host := range inv.Hosts {
		for _, port := range host.Ports {
			if port.State.Value == "open" {
				entry.OpenPorts++
			}
		}
		for _, group := range host.Grouped {
			if group.State == "open" && group.Count > 0 && group.Count <= 65535 {
				entry.OpenPorts += group.Count
			}
		}
	}
	view := reportView{
		Entry: entry, Inventory: inv, StartedAt: inv.startedAt(), Status: inv.sourceStatus(),
		XMLHash: sha256Hex(data), Style: template.CSS(stylesheet), Scan: job,
	}
	var report bytes.Buffer
	if err := pages.ExecuteTemplate(&report, "report.html", view); err != nil {
		return compiledReport{}, err
	}
	return compiledReport{entry: entry, xmlHash: view.XMLHash, html: report.Bytes()}, nil
}

func (a *app) persistReport(ctx context.Context, source string, data []byte, job *scanJob) (string, error) {
	report, err := compileReport(source, data, job)
	if err != nil {
		return "", err
	}
	if job == nil {
		err = a.history.save(ctx, report.entry, report.xmlHash, data, report.html)
	} else {
		err = a.history.saveCompletedScan(ctx, *job, report.entry, report.xmlHash, data, report.html)
	}
	if err != nil {
		return "", err
	}
	return report.entry.ID, nil
}

func (a *app) viewReport(w http.ResponseWriter, r *http.Request) {
	report, err := a.history.report(r.Context(), r.PathValue("id"))
	if respondArtifactError(w, r, err) {
		return
	}
	// Una copia SQLite puede contener HTML de origen desconocido.
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(report)
}

func (a *app) downloadReport(w http.ResponseWriter, r *http.Request) {
	report, err := a.history.report(r.Context(), r.PathValue("id"))
	if !respondArtifactError(w, r, err) {
		download(w, "informe-cyberscanner.html", report)
	}
}

func (a *app) downloadOriginal(w http.ResponseWriter, r *http.Request) {
	original, err := a.history.original(r.Context(), r.PathValue("id"))
	if !respondArtifactError(w, r, err) {
		download(w, "resultado-nmap.xml", original)
	}
}

func download(w http.ResponseWriter, filename string, content []byte) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Write(content)
}

func respondLookupError(w http.ResponseWriter, r *http.Request, err error) bool {
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
	} else if err != nil {
		serverError(w, err)
	}
	return err != nil
}

func serverError(w http.ResponseWriter, err error) {
	log.Printf("CyberScanner: %v", err)
	http.Error(w, "No se pudo completar la operación. Consulta la terminal de CyberScanner.", http.StatusInternalServerError)
}
