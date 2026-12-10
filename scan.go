package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxScanPorts = 32
const minScanTimeout = 5
const maxScanTimeout = 60
const maxScanDiagnosticSize = 2048

var (
	errReviewExpired = errors.New("La revisión ha caducado. Vuelve a revisar la IP y los puertos.")
	errScanBusy      = errors.New("Ya hay un escaneo activo. Espera a que termine o cancélalo.")
	errScanAddress   = errors.New("El objetivo debe ser una dirección individual o de bucle local.")
	errScanOutput    = errors.New("La salida XML de Nmap supera el límite de 4 MiB.")
)

type scanSpec struct {
	Target          netip.Addr
	Ports           string
	ProfileName     string
	ProfileID       string
	ProfileRevision int64
	ReadGreeting    bool
	ReadCertificate bool
	TimeoutSeconds  int
	certificate     certificateInstallation
}

func parseScan(target, ports string) (scanSpec, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(target))
	if err != nil || ip.Zone() != "" {
		return scanSpec{}, errors.New("Introduce una única dirección IPv4 o IPv6, por ejemplo 127.0.0.1.")
	}
	ip = ip.Unmap()
	if !scanIPAllowed(ip) {
		return scanSpec{}, errScanAddress
	}
	normalized, err := normalizeScanPorts(ports)
	if err != nil {
		return scanSpec{}, err
	}
	return scanSpec{Target: ip, Ports: normalized}, nil
}

func scanIPAllowed(ip netip.Addr) bool {
	return ip.Zone() == "" && (ip.Unmap().IsGlobalUnicast() || ip.Unmap().IsLoopback())
}

func parseScanTimeout(value string) (int, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	seconds, err := strconv.Atoi(value)
	if err != nil || seconds < minScanTimeout || seconds > maxScanTimeout {
		return 0, errors.New("Introduce una duración entera de entre 5 y 60 segundos.")
	}
	return seconds, nil
}

func scanTimeoutSeconds(configured int) int {
	if configured == 0 {
		return maxScanTimeout
	}
	return configured
}

func (spec scanSpec) nmapArgs() []string {
	hostTimeout := strconv.Itoa(scanTimeoutSeconds(spec.TimeoutSeconds)+15) + "s"
	args := []string{"-sT", "-n", "-Pn", "--host-timeout", hostTimeout, "--no-stylesheet", "-p", spec.Ports, "-oX", "-"}
	if spec.ReadCertificate {
		args = append(args, "--datadir", spec.certificate.directory, "--script", certificateScriptFile, "--script-timeout", "6s")
	}
	if spec.Target.Is6() {
		args = append(args, "-6")
	}
	return append(args, spec.Target.String())
}

func formatNmapArgs(args []string) string {
	args = slices.Clone(args)
	for index, arg := range args {
		if strings.ContainsAny(arg, " \t\r\n\"") {
			args[index] = strconv.Quote(arg)
		}
	}
	return strings.Join(args, " ")
}

func normalizeScanPorts(ports string) (string, error) {
	fields := strings.Split(ports, ",")
	if len(fields) > maxScanPorts {
		return "", fmt.Errorf("Indica como máximo %d puertos TCP.", maxScanPorts)
	}
	seen := make(map[uint64]bool, len(fields))
	normalized := make([]string, 0, len(fields))
	for _, field := range fields {
		first, last, err := parsePortRange(field)
		if err != nil {
			return "", err
		}
		if last-first >= maxScanPorts {
			return "", fmt.Errorf("Indica como máximo %d puertos TCP.", maxScanPorts)
		}
		for port := first; port <= last; port++ {
			if seen[port] {
				continue
			}
			if len(normalized) == maxScanPorts {
				return "", fmt.Errorf("Indica como máximo %d puertos TCP.", maxScanPorts)
			}
			seen[port] = true
			normalized = append(normalized, strconv.FormatUint(port, 10))
		}
	}
	return strings.Join(normalized, ","), nil
}

func parsePortRange(field string) (first, last uint64, err error) {
	start, end, ranged := strings.Cut(field, "-")
	first, err = strconv.ParseUint(strings.TrimSpace(start), 10, 16)
	if err != nil || first == 0 {
		return 0, 0, errors.New("Escribe puertos o rangos con números entre 1 y 65535.")
	}
	if !ranged {
		return first, first, nil
	}
	last, err = strconv.ParseUint(strings.TrimSpace(end), 10, 16)
	if err != nil || last == 0 {
		return 0, 0, errors.New("Escribe puertos o rangos con números entre 1 y 65535.")
	}
	if last < first {
		return 0, 0, errors.New("Escribe los rangos de puertos de menor a mayor.")
	}
	return first, last, nil
}

func findNmap() (string, error) {
	path, err := exec.LookPath("nmap")
	if err == nil && filepath.IsAbs(path) {
		return resolveNmapPath(path)
	}
	if runtime.GOOS == "windows" {
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
			if root := os.Getenv(env); filepath.IsAbs(root) {
				if path, err := resolveNmapPath(filepath.Join(root, "Nmap", "nmap.exe")); err == nil {
					return path, nil
				}
			}
		}
	}
	return "", errors.New("No se encontró Nmap. Comprueba que esté instalado y disponible en PATH.")
}

func resolveNmapPath(path string) (string, error) {
	var err error
	path, err = filepath.EvalSymlinks(path)
	if err != nil || (runtime.GOOS == "windows" && !strings.EqualFold(filepath.Ext(path), ".exe")) {
		return "", errors.New("No se pudo localizar un ejecutable de Nmap válido.")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("No se pudo localizar un ejecutable de Nmap válido.")
	}
	return path, nil
}

func nmapCommand(ctx context.Context, executable string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Dir = filepath.Dir(executable)
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

type scanDiagnostic struct {
	ExitCode  *int
	Output    string
	Truncated bool
}

func (diagnostic scanDiagnostic) Available() bool {
	return diagnostic.ExitCode != nil || diagnostic.Output != "" || diagnostic.Truncated
}

func runNmap(ctx context.Context, executable string, args []string) ([]byte, scanDiagnostic, error) {
	processCtx, stop := context.WithCancel(ctx)
	defer stop()
	cmd := nmapCommand(processCtx, executable, args...)
	xml := limitedScanBuffer{limit: maxXMLSize, onLimit: stop}
	diagnostic := limitedScanBuffer{limit: maxScanDiagnosticSize}
	cmd.Stdout = &xml
	cmd.Stderr = &diagnostic
	err := runNmapProcess(cmd)
	details := scanDiagnostic{
		Output:    strings.TrimSpace(strings.ToValidUTF8(diagnostic.data.String(), "?")),
		Truncated: diagnostic.exceeded,
	}
	if cmd.ProcessState != nil {
		if code := cmd.ProcessState.ExitCode(); code >= 0 {
			details.ExitCode = &code
		}
	}
	if xml.exceeded {
		return xml.data.Bytes(), details, errScanOutput
	}
	if err != nil {
		return xml.data.Bytes(), details, fmt.Errorf("No se pudo completar la ejecución de Nmap: %w", err)
	}
	return xml.data.Bytes(), details, nil
}

type limitedScanBuffer struct {
	data     bytes.Buffer
	limit    int
	onLimit  func()
	exceeded bool
}

func (b *limitedScanBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.data.Len()
	if len(p) > remaining {
		b.exceeded = true
		if b.onLimit != nil {
			b.data.Write(p[:remaining])
			b.onLimit()
			return remaining, errScanOutput
		}
		b.data.Write(p[:remaining])
		return len(p), nil
	}
	return b.data.Write(p)
}

type scanReview struct {
	ID          string
	Spec        scanSpec
	Nmap        nmapDiagnostic
	Destination scanDestination
	Policy      scanPolicy
	timeout     time.Duration
	args        []string
	expires     time.Time
}

func (review scanReview) matches(id string) bool {
	return id != "" && sameToken(id, review.ID) && !time.Now().After(review.expires)
}

func (review scanReview) TimeoutSeconds() int {
	return int(review.timeout.Seconds())
}

func (review scanReview) NmapParameters() string {
	return formatNmapArgs(review.args)
}

func (review scanReview) CertificateScriptSHA256() string {
	return review.Spec.certificate.scriptSHA256
}

type scanInvocation struct {
	Args                    []string     `json:"nmap_args"`
	ConfirmedAt             time.Time    `json:"confirmed_at"`
	Platform                string       `json:"platform"`
	NmapVersion             string       `json:"nmap_version,omitempty"`
	NmapExecutableSHA256    string       `json:"nmap_executable_sha256,omitempty"`
	CertificateScriptSHA256 string       `json:"certificate_script_sha256,omitempty"`
	TargetName              string       `json:"target_name,omitempty"`
	ResolvedAddresses       []netip.Addr `json:"resolved_addresses,omitempty"`
	RequestedAddresses      []netip.Addr `json:"requested_addresses,omitempty"`
	TargetCIDR              string       `json:"target_cidr,omitempty"`
	TimeoutSeconds          int          `json:"timeout_seconds,omitempty"`
	ProfileID               string       `json:"profile_id,omitempty"`
	ProfileRevision         int64        `json:"profile_revision,omitempty"`
}

func (invocation scanInvocation) ConfirmedDate() string {
	return invocation.ConfirmedAt.UTC().Format(dateLayout)
}

func (invocation scanInvocation) NmapParameters() string {
	return formatNmapArgs(invocation.Args)
}

type scanJob struct {
	Invocation                    *scanInvocation
	PartialXMLSHA256              string
	ID, State, Message, ReportID  string
	Spec                          scanSpec
	StartedAt, FinishedAt         time.Time
	HasPartialXML, ResultNotSaved bool
	EvidenceBytes                 int64
	SessionXML                    []byte
	Diagnostic                    scanDiagnostic
	Greetings                     serviceGreetings
}

func (job scanJob) Active() bool {
	return job.State == "en curso" || job.State == "cancelando" || job.State == "guardando resultado"
}

func (job scanJob) StartedDate() string { return job.StartedAt.UTC().Format(dateLayout) }

func (job scanJob) FinishedDate() string {
	if job.FinishedAt.IsZero() {
		return ""
	}
	return job.FinishedAt.UTC().Format(dateLayout)
}

type scanner struct {
	mu                sync.Mutex
	store             *historyStore
	review            scanReview
	job               scanJob
	cancel            context.CancelFunc
	done              chan struct{}
	closed            bool
	timeout           time.Duration
	resolve           func() (string, error)
	probeVersion      nmapVersionProbe
	lookupIP          func(context.Context, string, string) ([]netip.Addr, error)
	certificateSource func(string) (certificateInstallation, error)
	run               func(context.Context, string, []string) ([]byte, scanDiagnostic, error)
	save              func(context.Context, scanJob, []byte) (string, error)
}

var errNmapReview = errors.New("La instalación de Nmap cambió. Vuelve a revisar el escaneo.")

func (s *scanner) prepare(spec scanSpec, diagnostic nmapDiagnostic, destination scanDestination, policy scanPolicy) scanReview {
	s.mu.Lock()
	defer s.mu.Unlock()
	timeout := min(s.timeout, time.Duration(scanTimeoutSeconds(spec.TimeoutSeconds))*time.Second)
	s.review = scanReview{ID: rand.Text(), Spec: spec, Nmap: diagnostic, Destination: destination, Policy: policy,
		args: spec.nmapArgs(), timeout: timeout, expires: time.Now().Add(5 * time.Minute)}
	return s.review
}

func (s *scanner) reviewForForm(id string) scanReview {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.review.matches(id) {
		return s.review
	}
	return scanReview{}
}

func (s *scanner) takeReviewForEdit(id string) (scanReview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.review.matches(id) {
		return scanReview{}, errReviewExpired
	}
	review := s.review
	s.review = scanReview{}
	return review, nil
}

func (s *scanner) start(ctx context.Context, reviewID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.done != nil {
		return "", errScanBusy
	}
	if !s.review.matches(reviewID) {
		return "", errReviewExpired
	}
	policy, err := s.store.scanPolicy(ctx)
	if err != nil {
		return "", err
	}
	if policy != s.review.Policy || !policy.Allows(s.review.Spec.Target) {
		s.review = scanReview{}
		return "", errScanPolicyReview
	}
	confirmedAt := time.Now().UTC().Truncate(time.Millisecond)
	destination := s.review.Destination
	if destination.Name != "" {
		current, err := s.resolveDestination(ctx, destination.Name)
		if err != nil || !slices.Equal(current.Addresses, destination.Addresses) {
			s.review = scanReview{}
			return "", errTargetReview
		}
	}
	diagnostic := s.diagnose(ctx)
	reviewed := s.review.Nmap
	if !diagnostic.Available || diagnostic.Path != reviewed.Path || diagnostic.Version != reviewed.Version ||
		diagnostic.Platform != reviewed.Platform || diagnostic.ExecutableSHA256 != reviewed.ExecutableSHA256 {
		s.review = scanReview{}
		if !diagnostic.Available {
			return "", fmt.Errorf("%w %s", errNmapReview, diagnostic.Message())
		}
		return "", errNmapReview
	}
	if s.review.Spec.ReadCertificate {
		certificate, err := s.certificateSource(diagnostic.Path)
		if err != nil || !filepath.IsAbs(certificate.directory) || certificate != s.review.Spec.certificate {
			s.review = scanReview{}
			return "", errCertificateReview
		}
	}
	lock, err := s.store.lockScan()
	if err != nil {
		return "", err
	}
	job := scanJob{
		ID: rand.Text(), State: "en curso", Spec: s.review.Spec, StartedAt: time.Now().UTC(),
		Invocation: &scanInvocation{
			Args: s.review.args, ConfirmedAt: confirmedAt,
			Platform: runtime.GOOS + "/" + runtime.GOARCH, NmapVersion: diagnostic.Version, NmapExecutableSHA256: diagnostic.ExecutableSHA256,
			TargetName: destination.Name, ResolvedAddresses: destination.Addresses,
			TimeoutSeconds: s.review.TimeoutSeconds(), ProfileID: s.review.Spec.ProfileID,
			ProfileRevision:         s.review.Spec.ProfileRevision,
			CertificateScriptSHA256: s.review.Spec.certificate.scriptSHA256,
		},
	}
	if destination.HasAddressSet() {
		job.Invocation.RequestedAddresses = destination.Addresses
		job.Invocation.ResolvedAddresses = nil
	}
	if destination.Prefix.IsValid() {
		job.Invocation.TargetCIDR = destination.Prefix.String()
	}
	if err := s.store.markInterruptedScans(ctx); err != nil {
		lock.Close()
		return "", fmt.Errorf("recuperar ejecuciones anteriores: %w", err)
	}
	if err := s.store.beginScan(ctx, job, policy); err != nil {
		lock.Close()
		if errors.Is(err, errScanPolicyReview) {
			s.review = scanReview{}
			return "", err
		}
		return "", fmt.Errorf("registrar el inicio del escaneo: %w", err)
	}
	runCtx, cancel := context.WithTimeout(context.Background(), s.review.timeout)
	s.job = job
	s.review = scanReview{}
	s.cancel = cancel
	s.done = make(chan struct{})
	go s.execute(runCtx, diagnostic.Path, job, lock)
	return job.ID, nil
}

func (s *scanner) execute(ctx context.Context, executable string, job scanJob, lock *scanLock) {
	data, diagnostic, err := s.run(ctx, executable, job.Invocation.Args)
	job.Diagnostic = diagnostic
	if err == nil && job.Spec.ReadGreeting && ctx.Err() == nil {
		if inv, parseErr := readInventory(data); parseErr == nil && inv.Finished.Exit == "success" {
			job.Greetings = collectServiceGreetings(ctx, job.Spec, inv)
		}
	}
	s.mu.Lock()
	contextErr := ctx.Err()
	s.cancel()
	job.FinishedAt = time.Now().UTC()
	switch {
	case errors.Is(contextErr, context.Canceled) && s.closed && s.job.State != "cancelando":
		job.State, job.Message = "interrumpido", "CyberScanner se cerró antes de completar el escaneo."
	case errors.Is(contextErr, context.Canceled):
		job.State, job.Message = "cancelado", "El escaneo se detuvo."
	case errors.Is(contextErr, context.DeadlineExceeded):
		job.State, job.Message = "tiempo agotado", "Se alcanzó el límite de duración del escaneo."
	case err != nil:
		job.State, job.Message = "fallido", err.Error()
	default:
		job.State, job.Message = "completado", "El informe se guardó en el historial."
	}
	// El proceso ya terminó; la ejecución sigue ocupada mientras se guarda su resultado.
	s.job.State = "guardando resultado"
	s.mu.Unlock()

	if job.State == "completado" {
		saveCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		reportID, saveErr := s.save(saveCtx, job, data)
		cancel()
		if saveErr != nil {
			job.State, job.Message = "fallido", saveErr.Error()
			if historyStorageFull(saveErr) {
				log.Printf("CyberScanner: guardar el informe de %s: %v", job.ID, saveErr)
				job.Message = historyWriteSpaceMessage
			}
		} else {
			job.ReportID = reportID
		}
	}
	if job.State != "completado" {
		saveCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := s.store.finishScan(saveCtx, job, data)
		if err != nil {
			job.SessionXML = data
			job.noteStorageFull(err)
		}
		if err != nil && len(data) != 0 && !errors.Is(err, sql.ErrNoRows) && saveCtx.Err() == nil {
			// Si SQLite no pudo guardar el XML, intenta conservar el estado y el diagnóstico.
			log.Printf("CyberScanner: guardar el XML de %s: %v", job.ID, err)
			job.Message += "\nNo se pudo guardar el XML disponible."
			data = nil
			err = s.store.finishScan(saveCtx, job, nil)
		}
		cancel()
		if err != nil {
			log.Printf("CyberScanner: registrar el estado de %s: %v", job.ID, err)
			job.ResultNotSaved = true
			job.noteStorageFull(err)
			job.Message += "\nNo se pudo guardar el estado en el historial."
		} else {
			job.HasPartialXML = len(data) != 0
		}
	}

	s.mu.Lock()
	lock.Close()
	s.job = job
	close(s.done)
	s.done = nil
	s.cancel = nil
	s.mu.Unlock()
}

func (job *scanJob) noteStorageFull(err error) {
	if historyStorageFull(err) && !strings.Contains(job.Message, historyWriteSpaceMessage) {
		job.Message += "\n" + historyWriteSpaceMessage
	}
}

func (s *scanner) current() scanJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.job
}

func (s *scanner) stop(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" || id != s.job.ID {
		return false
	}
	if s.job.State == "en curso" {
		s.job.State = "cancelando"
		s.cancel()
	}
	return true
}

func (s *scanner) shutdown() {
	s.mu.Lock()
	s.closed = true
	done := s.done
	if s.cancel != nil {
		s.cancel()
	}
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}
