package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

type scanForm struct {
	Target, Ports, CSRF, Error, Dependency string
	ProfileID                              string
	ResolvedAddresses                      []netip.Addr
	ReadGreeting                           bool
	ReadCertificate                        bool
	CertificateIssue                       string
	Profiles                               []scanProfile
	Timeout                                int
	Review                                 *scanReview
	Current                                scanJob
}

var scanScript = asset("web/scan.js")

func (a *app) renderScanForm(w http.ResponseWriter, r *http.Request, status int, form scanForm) {
	form.CSRF = a.csrfKey
	form.Current = a.scanner.current()
	form.Timeout = int(a.scanner.timeout.Seconds())
	executable, err := a.scanner.resolve()
	if err != nil && form.Dependency == "" {
		form.Dependency = err.Error()
	}
	if form.Review == nil {
		form.CertificateIssue = a.scanner.certificateIssue(executable)
		profiles, err := a.history.profiles(r.Context())
		if err != nil {
			serverError(w, err)
			return
		}
		form.Profiles = profiles
	}
	renderPage(w, status, "scan.html", form)
}

func (a *app) newScan(w http.ResponseWriter, r *http.Request) {
	a.renderScanForm(w, r, http.StatusOK, scanForm{Ports: "22,80,443"})
}

func (a *app) checkForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || !sameToken(r.PostForm.Get("csrf"), a.csrfKey) {
		http.Error(w, "La solicitud no es válida. Recarga la página.", http.StatusForbidden)
		return false
	}
	return true
}

func (a *app) reviewScan(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	form := scanForm{Target: r.PostForm.Get("target"), Ports: r.PostForm.Get("ports"), ProfileID: r.PostForm.Get("profile"), ReadGreeting: r.PostForm.Get("read_greeting") == "yes", ReadCertificate: r.PostForm.Get("read_certificate") == "yes"}
	ports, name := form.Ports, ""
	if form.ProfileID != "" {
		profile, err := a.history.profile(r.Context(), form.ProfileID)
		if errors.Is(err, sql.ErrNoRows) {
			form.ProfileID = ""
			form.Error = "Ese perfil ya no está disponible. Elige otro o indica los puertos."
			a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
			return
		}
		if err != nil {
			serverError(w, err)
			return
		}
		ports, name = profile.Ports, profile.Name
		form.ReadGreeting, form.ReadCertificate = profile.ReadGreeting, profile.ReadCertificate
	}
	ports, err := normalizeScanPorts(ports)
	if err != nil {
		form.Error = err.Error()
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
		return
	}
	ip, destination, err := a.scanner.scanTarget(r.Context(), form.Target, r.PostForm.Get("target_ip"))
	form.ResolvedAddresses = destination.Addresses
	if err != nil {
		form.Error = err.Error()
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
		return
	}
	if !ip.IsValid() {
		a.renderScanForm(w, r, http.StatusOK, form)
		return
	}
	spec := scanSpec{Target: ip, Ports: ports}
	diagnostic := a.scanner.diagnose(r.Context())
	if !diagnostic.Available {
		form.Dependency = diagnostic.Message()
		a.renderScanForm(w, r, http.StatusServiceUnavailable, form)
		return
	}
	spec.ProfileName, spec.ReadGreeting, spec.ReadCertificate = name, form.ReadGreeting, form.ReadCertificate
	if spec.ReadCertificate {
		if spec.certificateDataDir, err = a.scanner.certificateDirectory(diagnostic.Path); err != nil {
			form.Error = "La lectura de certificados TLS requiere revisar la instalación de Nmap o desactivar la opción."
			if form.ProfileID != "" {
				form.Error = "Este perfil requiere revisión. Edita su opción de certificado TLS o revisa la instalación de Nmap."
			}
			a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
			return
		}
	}
	review := a.scanner.prepare(spec, diagnostic, destination)
	form.Review = &review
	a.renderScanForm(w, r, http.StatusOK, form)
}

func (a *app) startScan(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	if r.PostForm.Get("authorized") != "yes" {
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, scanForm{Error: "Confirma que tienes permiso para escanear el objetivo."})
		return
	}
	id, err := a.scanner.start(r.Context(), r.PostForm.Get("review"))
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, errReviewExpired) || errors.Is(err, errScanBusy) || errors.Is(err, errCertificateReview) || errors.Is(err, errNmapReview) || errors.Is(err, errTargetReview) {
			status = http.StatusConflict
		}
		a.renderScanForm(w, r, status, scanForm{Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/escaneos/"+id, http.StatusSeeOther)
}

func (a *app) viewScan(w http.ResponseWriter, r *http.Request) {
	job, owned, err := a.scanJob(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	view := struct {
		CSRF      string
		Job       scanJob
		CanCancel bool
	}{CSRF: a.csrfKey, Job: job, CanCancel: owned && job.State == "en curso"}
	renderPage(w, http.StatusOK, "scan-job.html", view)
}

func (a *app) scanStatus(w http.ResponseWriter, r *http.Request) {
	job, _, err := a.scanJob(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, job.State)
}

func (a *app) scanJob(ctx context.Context, id string) (scanJob, bool, error) {
	live := a.scanner.current()
	if live.ID == id && live.Active() {
		return live, true, nil
	}
	stored, err := a.history.scanRun(ctx, id)
	if err == nil && stored.Active() && live.ID == id {
		return live, false, nil
	}
	return stored, false, err
}

func (a *app) listScans(w http.ResponseWriter, r *http.Request) {
	jobs, err := a.history.scanRuns(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	query := r.URL.Query()
	view := struct {
		Jobs                 []scanJob
		Total                int
		Target, State, Error string
		States               []string
		Deleted              bool
	}{
		Jobs: jobs, Total: len(jobs), Deleted: query.Get("eliminada") == "1",
		Target: strings.TrimSpace(query.Get("objetivo")), State: query.Get("estado"),
		States: []string{"en curso", "completado", "cancelado", "fallido", "tiempo agotado", "interrumpido"},
	}
	var target netip.Addr
	if view.Target != "" {
		ip, err := netip.ParseAddr(view.Target)
		if err != nil || ip.Zone() != "" {
			view.Error = "Introduce una dirección IPv4 o IPv6 válida."
		} else {
			target = ip.Unmap()
		}
	}
	if view.State != "" && !slices.Contains(view.States, view.State) {
		view.Error = "Elige un estado de la lista."
	}
	if view.Error != "" {
		renderPage(w, http.StatusUnprocessableEntity, "scan-runs.html", view)
		return
	}
	if target.IsValid() || view.State != "" {
		view.Jobs = slices.DeleteFunc(jobs, func(job scanJob) bool {
			return (target.IsValid() && job.Spec.Target != target) ||
				(view.State != "" && job.State != view.State)
		})
	}
	renderPage(w, http.StatusOK, "scan-runs.html", view)
}

func (a *app) confirmScanDeletion(w http.ResponseWriter, r *http.Request) {
	job, err := a.history.scanRun(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	if !job.CanDelete() {
		http.Error(w, errScanStillActive.Error(), http.StatusConflict)
		return
	}
	view := struct {
		Job  scanJob
		CSRF string
	}{Job: job, CSRF: a.csrfKey}
	renderPage(w, http.StatusOK, "delete-scan.html", view)
}

func (a *app) deleteScan(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	err := a.history.deleteScanRun(r.Context(), r.PathValue("id"))
	if errors.Is(err, errScanStillActive) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if !respondLookupError(w, r, err) {
		http.Redirect(w, r, "/escaneos?eliminada=1", http.StatusSeeOther)
	}
}

func (a *app) downloadPartialScan(w http.ResponseWriter, r *http.Request) {
	data, err := a.history.partialScanXML(r.Context(), r.PathValue("id"))
	if !respondLookupError(w, r, err) {
		download(w, "nmap-xml-parcial.xml", data)
	}
}

func (a *app) cancelScan(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	id := r.PathValue("id")
	if !a.scanner.stop(id) {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/escaneos/"+id, http.StatusSeeOther)
}

func (a *app) scanScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(scanScript)
}
