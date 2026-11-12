package main

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
)

type scanForm struct {
	Target, Ports, CSRF, Error, Dependency string
	ProfileID                              string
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
	if _, err := a.scanner.resolve(); err != nil {
		form.Dependency = err.Error()
	}
	if form.Review == nil {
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
	form := scanForm{Target: r.PostForm.Get("target"), Ports: r.PostForm.Get("ports"), ProfileID: r.PostForm.Get("profile")}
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
	}
	spec, err := parseScan(form.Target, ports)
	if err != nil {
		form.Error = err.Error()
		a.renderScanForm(w, r, http.StatusUnprocessableEntity, form)
		return
	}
	spec.ProfileName = name
	review := a.scanner.prepare(spec)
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
		if errors.Is(err, errReviewExpired) || errors.Is(err, errScanBusy) {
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
	renderPage(w, http.StatusOK, "scan-runs.html", jobs)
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
