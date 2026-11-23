package main

import (
	"errors"
	"net/http"
	"net/netip"
)

type profileTemplate struct {
	Key, Description string
	Form             scanProfile
}

var profileTemplates = []profileTemplate{
	{
		Key: "tcp-rapido", Description: "Comprueba tres puertos TCP habituales en una dirección.",
		Form: scanProfile{Name: "TCP rápido", Ports: "22,80,443", TimeoutSeconds: 15},
	},
	{
		Key: "saludos", Description: "Lee los mensajes iniciales de SSH y SMTP en los puertos TCP abiertos.",
		Form: scanProfile{Name: "Saludos SSH y SMTP", Ports: "22,25,587", ReadGreeting: true, TimeoutSeconds: 30},
	},
}

type profilesPage struct {
	Templates        []profileTemplate
	Profiles         []scanProfile
	Form             scanProfile
	Delete           *scanProfile
	Preview          *profilePreview
	CSRF             string
	Error            string
	CertificateIssue string
}

type profilePreview struct {
	IPv4, IPv6 string
}

func (a *app) renderProfiles(w http.ResponseWriter, r *http.Request, status int, page profilesPage) {
	profiles, err := a.history.profiles(r.Context())
	if err != nil {
		serverError(w, err)
		return
	}
	page.Profiles, page.CSRF = profiles, a.csrfKey
	if page.Delete == nil && page.Form.ID == "" && page.Form.Name == "" {
		page.Templates = profileTemplates
	}
	executable, _ := a.scanner.resolve()
	page.CertificateIssue = a.scanner.certificateIssue(executable)
	renderPage(w, status, "profiles.html", page)
}

func (a *app) viewProfiles(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("plantilla")
	if key == "" {
		a.renderProfiles(w, r, http.StatusOK, profilesPage{})
		return
	}
	for _, template := range profileTemplates {
		if template.Key == key {
			a.renderProfiles(w, r, http.StatusOK, profilesPage{Form: template.Form})
			return
		}
	}
	a.renderProfiles(w, r, http.StatusUnprocessableEntity, profilesPage{Error: "Elige una de las plantillas de perfiles disponibles."})
}

func (a *app) profileAction(w http.ResponseWriter, r *http.Request) {
	profile, err := a.history.profile(r.Context(), r.PathValue("id"))
	if respondLookupError(w, r, err) {
		return
	}
	var page profilesPage
	switch r.PathValue("action") {
	case "editar":
		page.Form = profile
	case "duplicar":
		name := []rune("Copia de " + profile.Name)
		profile.ID, profile.Name = "", string(name[:min(len(name), maxProfileName)])
		page.Form = profile
	case "eliminar":
		page.Delete = &profile
	default:
		http.NotFound(w, r)
		return
	}
	a.renderProfiles(w, r, http.StatusOK, page)
}

func readProfileForm(r *http.Request) (scanProfile, error) {
	seconds, err := parseScanTimeout(r.PostForm.Get("timeout_seconds"))
	return scanProfile{
		ID: r.PathValue("id"), Name: r.PostForm.Get("name"), Ports: r.PostForm.Get("ports"),
		ReadGreeting: r.PostForm.Get("read_greeting") == "yes", ReadCertificate: r.PostForm.Get("read_certificate") == "yes",
		TimeoutSeconds: seconds,
	}, err
}

func (a *app) previewProfile(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	profile, err := readProfileForm(r)
	page := profilesPage{Form: profile}
	var spec scanSpec
	if err == nil {
		spec, err = parseScan("127.0.0.1", profile.Ports)
		spec.TimeoutSeconds = profile.TimeoutSeconds
	}
	if err == nil && page.Form.ReadCertificate {
		spec.ReadCertificate = true
		spec.certificateDataDir, err = a.scanner.resolveCertificateDirectory()
	}
	if err != nil {
		page.Error = err.Error()
		a.renderProfiles(w, r, http.StatusUnprocessableEntity, page)
		return
	}
	page.Preview = &profilePreview{IPv4: formatNmapArgs(spec.nmapArgs())}
	spec.Target = netip.IPv6Loopback()
	page.Preview.IPv6 = formatNmapArgs(spec.nmapArgs())
	a.renderProfiles(w, r, http.StatusOK, page)
}

func (a *app) saveProfile(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	profile, err := readProfileForm(r)
	if err == nil {
		err = profile.validate()
	}
	if err != nil {
		a.renderProfiles(w, r, http.StatusUnprocessableEntity, profilesPage{Form: profile, Error: err.Error()})
		return
	}
	if profile.ReadCertificate {
		executable, _ := a.scanner.resolve()
		if issue := a.scanner.certificateIssue(executable); issue != "" {
			a.renderProfiles(w, r, http.StatusUnprocessableEntity, profilesPage{Form: profile, Error: "Revisa la instalación de Nmap o desmarca Leer certificado TLS para guardar el perfil."})
			return
		}
	}
	err = a.history.saveProfile(r.Context(), profile)
	if errors.Is(err, errProfileNameTaken) {
		a.renderProfiles(w, r, http.StatusConflict, profilesPage{Form: profile, Error: err.Error()})
		return
	}
	if !respondLookupError(w, r, err) {
		http.Redirect(w, r, "/perfiles", http.StatusSeeOther)
	}
}

func (a *app) deleteProfile(w http.ResponseWriter, r *http.Request) {
	if !a.checkForm(w, r) {
		return
	}
	if err := a.history.deleteProfile(r.Context(), r.PathValue("id")); !respondLookupError(w, r, err) {
		http.Redirect(w, r, "/perfiles", http.StatusSeeOther)
	}
}
