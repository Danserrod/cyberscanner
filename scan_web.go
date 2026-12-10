package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

type scanForm struct {
	Target, Ports, CSRF, Error, Dependency string
	ProfileID, FromRun, Notice             string
	ReviewedProfileRevision                int64
	Destination                            scanDestination
	SelectableAddresses                    []netip.Addr
	ReadGreeting                           bool
	ReadCertificate                        bool
	CertificateIssue                       string
	Profiles                               []scanProfile
	Templates                              []profileTemplate
	TimeoutInput                           string
	Review                                 *scanReview
	Current                                scanJob
}

var scanScript = asset("web/scan.js")

func (a *app) renderScanForm(w http.ResponseWriter, r *http.Request, status int, form scanForm) {
	form.CSRF = a.csrfKey
	form.Current = a.scanner.current()
	if form.Review == nil {
		form.Templates = profileTemplates
		if form.Dependency == "" {
			diagnostic := a.scanner.diagnose(r.Context())
			if !diagnostic.Available {
				form.Dependency = diagnostic.Message()
			}
			form.CertificateIssue = a.scanner.certificateIssue(diagnostic)
		} else {
			form.CertificateIssue = form.Dependency
		}
		profiles, err := a.history.profiles(r.Context())
		if err != nil {
			serverError(w, err)
			return
		}
		form.Profiles = profiles
		if form.ReviewedProfileRevision > 0 && !slices.ContainsFunc(profiles, func(profile scanProfile) bool {
			return profile.ID == form.ProfileID && profile.Revision == form.ReviewedProfileRevision
		}) {
			form.ProfileID = ""
			form.Notice = "Se recuperaron los valores revisados como escaneo personalizado porque el perfil cambió."
		}
	}
	renderPage(w, status, "scan.html", form)
}

func (a *app) newScan(w http.ResponseWriter, r *http.Request) {
	a.renderScanForm(w, r, http.StatusOK, scanForm{Ports: "22,80,443"})
}

func (a *app) loadScanTemplate(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	form := readScanForm(r)
	template, ok := findProfileTemplate(r.PostForm.Get("template"))
	if !ok {
		form.Error = "Elige una de las plantillas de escaneo disponibles."
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
		return
	}
	form.ProfileID = ""
	form.Ports = template.Form.Ports
	form.TimeoutInput = strconv.Itoa(template.Form.EffectiveTimeout())
	form.ReadGreeting = template.Form.ReadGreeting
	form.ReadCertificate = template.Form.ReadCertificate
	form.Notice = "Se cargó la plantilla «" + template.Form.Name + "». Puedes editar sus opciones antes de revisar el escaneo."
	a.renderScanForm(w, r, http.StatusOK, form)
}

func (a *app) editScanReview(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	review, err := a.scanner.takeReviewForEdit(r.PostForm.Get("review"))
	if err != nil {
		a.renderScanForm(w, r, http.StatusConflict, scanForm{Error: err.Error(), Ports: "22,80,443"})
		return
	}
	a.renderScanForm(w, r, http.StatusOK, editableScanReview(review))
}

func editableScanReview(review scanReview) scanForm {
	if review.ID == "" {
		return scanForm{}
	}
	spec := review.Spec
	target := spec.Target.String()
	switch {
	case review.Destination.Prefix.IsValid():
		target = review.Destination.Prefix.String()
	case review.Destination.ListInput != "":
		target = review.Destination.ListInput
	case review.Destination.Name != "":
		target = review.Destination.Name
	}
	return scanForm{
		Target: target, Ports: spec.Ports, TimeoutInput: strconv.Itoa(review.TimeoutSeconds()),
		ProfileID: spec.ProfileID, ReviewedProfileRevision: spec.ProfileRevision,
		ReadGreeting: spec.ReadGreeting, ReadCertificate: spec.ReadCertificate,
	}
}

func (a *app) loadRecordedScan(w http.ResponseWriter, r *http.Request) {
	job, err := a.history.scanRun(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	if !job.CanDelete() {
		http.Error(w, "La configuración estará disponible cuando termine la ejecución.", http.StatusConflict)
		return
	}
	spec, err := parseScan(job.Spec.Target.String(), job.Spec.Ports)
	if err != nil {
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, scanForm{Error: "La configuración guardada no puede cargarse."})
		return
	}
	form := scanForm{
		Target: spec.Target.String(), Ports: spec.Ports, FromRun: job.ID,
		ReadGreeting: job.Spec.ReadGreeting, ReadCertificate: job.Spec.ReadCertificate,
	}
	if inv := job.Invocation; inv != nil && inv.TimeoutSeconds >= minScanTimeout && inv.TimeoutSeconds <= maxScanTimeout {
		form.TimeoutInput = strconv.Itoa(inv.TimeoutSeconds)
	}
	a.renderScanForm(w, r, http.StatusOK, form)
}

func (a *app) checkForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil || !sameToken(r.PostForm.Get("csrf"), a.csrfKey) {
		http.Error(w, "La solicitud no es válida. Recarga la página.", http.StatusForbidden)
		return false
	}
	return true
}

func readScanForm(r *http.Request) scanForm {
	return scanForm{
		Target: r.PostForm.Get("target"), Ports: r.PostForm.Get("ports"), ProfileID: r.PostForm.Get("profile"),
		TimeoutInput: r.PostForm.Get("timeout_seconds"), ReadGreeting: r.PostForm.Get("read_greeting") == "yes",
		ReadCertificate: r.PostForm.Get("read_certificate") == "yes",
	}
}

func (a *app) reviewScan(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	form := readScanForm(r)
	ports, name := form.Ports, ""
	var timeout int
	var profileRevision int64
	var durationErr error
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
		timeout = profile.TimeoutSeconds
		profileRevision = profile.Revision
	} else {
		timeout, durationErr = parseScanTimeout(form.TimeoutInput)
	}
	if durationErr != nil {
		form.Error = durationErr.Error()
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
		return
	}
	ports, err := normalizeScanPorts(ports)
	if err != nil {
		form.Error = err.Error()
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
		return
	}
	policy, err := a.history.scanPolicy(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	ip, destination, err := a.scanner.scanTarget(r.Context(), form.Target, r.PostForm.Get("target_ip"))
	form.Destination = destination
	form.SelectableAddresses = slices.DeleteFunc(slices.Clone(destination.Addresses), func(addr netip.Addr) bool { return !policy.Allows(addr) })
	if err == nil && ((ip.IsValid() && !policy.Allows(ip)) || (!ip.IsValid() && len(form.SelectableAddresses) == 0)) {
		err = errScanPolicyTarget
	}
	if err != nil {
		form.Error = err.Error()
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
		return
	}
	if !ip.IsValid() {
		a.renderScanForm(w, r, http.StatusOK, form)
		return
	}
	spec := scanSpec{Target: ip, Ports: ports, TimeoutSeconds: timeout}
	diagnostic := a.scanner.diagnose(r.Context())
	if !diagnostic.Available {
		form.Dependency = diagnostic.Message()
		a.renderScanForm(w, r, http.StatusServiceUnavailable, form)
		return
	}
	spec.ProfileName, spec.ProfileID, spec.ProfileRevision = name, form.ProfileID, profileRevision
	spec.ReadGreeting, spec.ReadCertificate = form.ReadGreeting, form.ReadCertificate
	if spec.ReadCertificate {
		if spec.certificate, err = a.scanner.certificateForDiagnostic(diagnostic); err != nil {
			form.Error = "La lectura de certificados TLS requiere revisar la instalación de Nmap o desactivar la opción."
			if form.ProfileID != "" {
				form.Error = "Este perfil requiere revisión. Edita su opción de certificado TLS o revisa la instalación de Nmap."
			}
			a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
			return
		}
	}
	review := a.scanner.prepare(spec, diagnostic, destination, policy)
	form.Review = &review
	a.renderScanForm(w, r, http.StatusOK, form)
}

func (a *app) startScan(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	ticket := r.PostForm.Get("review")
	review := a.scanner.reviewForForm(ticket)
	if r.PostForm.Get("authorized") != "yes" {
		form := scanForm{Error: "Confirma que tienes permiso para escanear el objetivo."}
		if review.ID != "" {
			form.Review = &review
		}
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
		return
	}
	id, err := a.scanner.start(r.Context(), ticket)
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, errReviewExpired) || errors.Is(err, errScanBusy) || errors.Is(err, errCertificateReview) || errors.Is(err, errNmapReview) || errors.Is(err, errTargetReview) || errors.Is(err, errScanPolicyReview) {
			status = http.StatusConflict
		}
		form := editableScanReview(review)
		form.Error = err.Error()
		a.renderScanForm(w, r, status, form)
		return
	}
	http.Redirect(w, r, "/escaneos/"+id, http.StatusSeeOther)
}

func (a *app) viewScan(w http.ResponseWriter, r *http.Request) {
	job, owned, err := a.scanJob(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	var partialIssue string
	if job.HasPartialXML {
		_, err := a.history.partialScanXML(r.Context(), job.ID)
		if isArtifactError(err) {
			partialIssue = err.Error()
		} else if respondLookupError(w, r, err) {
			return
		}
	}
	hold, err := a.retentionHoldControl(r.Context(), job.ID, "ejecucion")
	if err != nil {
		serverError(w, err)
		return
	}
	view := struct {
		CSRF          string
		Job           scanJob
		CanCancel     bool
		PartialIssue  string
		ElapsedMillis int64
		Hold          retentionHoldControl
	}{CSRF: a.csrfKey, Job: job, CanCancel: owned && job.State == "en curso", PartialIssue: partialIssue, Hold: hold}
	if job.Active() {
		view.ElapsedMillis = max(0, time.Since(job.StartedAt).Milliseconds())
	}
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
	if live.ID == id && (live.Active() || live.ResultNotSaved) {
		return live, true, nil
	}
	stored, err := a.history.scanRun(ctx, id)
	if err == nil && live.ID == id {
		if stored.Active() {
			return live, false, nil
		}
		stored.SessionXML = live.SessionXML
	}
	return stored, false, err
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
	if isArtifactError(err) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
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
