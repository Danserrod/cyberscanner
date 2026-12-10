package main

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestDNSSelectionPinsOneAddressAndRechecksResolution(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	history, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer history.db.Close()
	a := newApp(history, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	v4, v6 := netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()
	answers := []netip.Addr{v6, v4, netip.MustParseAddr("::ffff:127.0.0.1")}
	a.scanner.lookupIP = func(_ context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip" || name != "equipo.example." {
			t.Errorf("consulta inesperada: %s %s", network, name)
		}
		return answers, nil
	}
	executed := make(chan []string, 1)
	a.scanner.run = func(_ context.Context, _ string, args []string) ([]byte, scanDiagnostic, error) {
		executed <- slices.Clone(args)
		return []byte(`<nmaprun scanner="nmap" version="7.991"><host><address addr="127.0.0.1" addrtype="ipv4"/></host><runstats><finished exit="success"/></runstats></nmaprun>`), scanDiagnostic{}, nil
	}
	call := localTestHandler(a)
	input := url.Values{"csrf": {a.csrfKey}, "target": {"Equipo.Example."}, "ports": {"443"}}
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK,
		"Direcciones resueltas", `name="target_ip" value="127.0.0.1"`, `name="target_ip" value="::1"`)
	if a.scanner.review.ID != "" {
		t.Fatal("se emitió una revisión antes de elegir una IP")
	}
	input.Set("target_ip", "127.0.0.9")
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusUnprocessableEntity, errTargetChoice.Error())
	input.Set("target_ip", v4.String())
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK,
		"Nombre DNS", "<code>equipo.example</code>", "<code>127.0.0.1</code>")

	ticket := url.Values{"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"}}
	answers = []netip.Addr{v4}
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusConflict, errTargetReview.Error())
	answers = []netip.Addr{v4, v6}
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusConflict, errReviewExpired.Error())
	assertResponse(t, call(http.MethodPost, "/escaneos/revisar", input).Result(), http.StatusOK)
	ticket.Set("review", a.scanner.review.ID)
	ticket.Set("target_ip", v6.String())
	answers = []netip.Addr{v6, v4, v4}
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusSeeOther)
	awaitScan(t, a.scanner)
	select {
	case args := <-executed:
		if args[len(args)-1] != v4.String() || strings.Contains(strings.Join(args, " "), "equipo.example") {
			t.Fatalf("destino real de la ejecución: %v", args)
		}
	default:
		t.Fatal("no se ejecutó el escaneo revisado")
	}
	result := a.scanner.current()
	saved, err := history.scanRun(ctx, result.ID)
	if err != nil || saved.Invocation == nil || saved.Invocation.TargetName != "equipo.example" ||
		!slices.Equal(saved.Invocation.ResolvedAddresses, []netip.Addr{v4, v6}) {
		t.Fatalf("destino guardado: %+v (%v)", saved.Invocation, err)
	}
}

func TestDNSNamesRejectAmbiguousOrUnsupportedInputs(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"", "router", "1.2.3.999", "equipo.example/24", "https://equipo.example",
		"equipo..example", "-equipo.example", "equipo_.example", "ñe.example", "K.example"} {
		if _, err := normalizeTargetName(input); err != errTargetName {
			t.Errorf("nombre ambiguo aceptado: %q (%v)", input, err)
		}
	}
	if name, err := normalizeTargetName("    EJEMPLO.example. "); err != nil || name != "ejemplo.example" {
		t.Errorf("normalización inesperada: %s (%v)", name, err)
	}
	s := scanner{lookupIP: func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("224.0.0.1")}, nil
	}}
	if _, err := s.resolveDestination(t.Context(), "equipo.example"); err != errTargetAnswers {
		t.Errorf("respuesta mixta aceptada: %v", err)
	}
}

func TestTargetListRequiresOneAllowedAddressBeforeRunning(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.lookupIP = func(context.Context, string, string) ([]netip.Addr, error) {
		t.Error("una lista de IP provocó una consulta DNS")
		return nil, errTargetLookup
	}
	var executed []string
	a.scanner.run = func(_ context.Context, _ string, args []string) ([]byte, scanDiagnostic, error) {
		executed = slices.Clone(args)
		return []byte(`<nmaprun scanner="nmap" version="7.991"><host><address addr="127.0.0.1" addrtype="ipv4"/></host><runstats><finished exit="success"/></runstats></nmaprun>`), scanDiagnostic{}, nil
	}
	if err := store.saveScanPolicy(ctx, scanPolicy("127.0.0.1\n::1")); err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	const reviewRoute = "/escaneos/revisar"
	form := url.Values{"csrf": {a.csrfKey}, "ports": {"443"}, "target": {"127.0.0.1, equipo.example"}}
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusUnprocessableEntity, errTargetList.Error())
	form.Set("target", strings.Repeat("127.0.0.1,", maxTargetAddresses)+"::1")
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusUnprocessableEntity, errTargetListMax.Error())
	form.Set("target", "127.0.0.1, ::ffff:127.0.0.1")
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusOK,
		"Direcciones únicas 1", "Disponibles 1", "Duplicados 1", `name="target_ip" value="127.0.0.1"`)
	if a.scanner.review.ID != "" {
		t.Fatal("una lista con una sola IP única omitió la selección explícita")
	}
	const targetList = "::1, 127.0.0.1, ::ffff:127.0.0.1, 192.0.2.21"
	form.Set("target", targetList)
	choices := assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusOK,
		"Direcciones de la lista", "Direcciones únicas 3", "Disponibles 2", "Duplicados 1", `name="target_ip" value="::1"`)
	if strings.Contains(choices, `name="target_ip" value="192.0.2.21"`) {
		t.Fatal("se ofreció como opción una IP fuera del alcance")
	}
	form.Set("target_ip", "127.0.0.2")
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusUnprocessableEntity, errTargetChoice.Error())
	form.Set("target_ip", "192.0.2.21")
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusUnprocessableEntity, errScanPolicyTarget.Error())
	form.Set("target_ip", "127.0.0.1")
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusOK,
		"Lista de destinos", "<code>"+targetList+"</code>", "<dt>IP objetivo</dt><dd><code>127.0.0.1</code>")
	ticket := url.Values{"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}}
	assertResponse(t, call(http.MethodPost, "/escaneos/editar-revision", ticket).Result(), http.StatusOK,
		`value="`+targetList+`"`)
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusOK)
	ticket.Set("review", a.scanner.review.ID)
	ticket.Set("authorized", "yes")
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusSeeOther)
	awaitScan(t, a.scanner)
	wantArgs := a.scanner.current().Spec.nmapArgs()
	if !slices.Equal(executed, wantArgs) || executed[len(executed)-1] != "127.0.0.1" {
		t.Fatalf("Nmap no recibió únicamente el objetivo revisado: %v", executed)
	}
	job, err := store.scanRun(ctx, a.scanner.current().ID)
	wantAddresses := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.21"), netip.IPv6Loopback()}
	if err != nil || job.Invocation == nil || !slices.Equal(job.Invocation.RequestedAddresses, wantAddresses) ||
		len(job.Invocation.ResolvedAddresses) != 0 {
		t.Fatalf("alcance guardado: %+v (%v)", job.Invocation, err)
	}
	assertResponse(t, call(http.MethodGet, "/escaneos/"+job.ID, nil).Result(), http.StatusOK,
		"Direcciones de la lista introducida", "<code>192.0.2.21</code>")
	assertResponse(t, call(http.MethodGet, "/informes/"+job.ReportID+"/inventario.json", nil).Result(), http.StatusOK,
		`"requested_addresses"`, `"192.0.2.21"`)
}

func TestTargetPrefixNormalizesAndBoundsAddressSets(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		input, prefix, first, last string
		count                      int
	}{
		{"192.0.2.19/30", "192.0.2.16/30", "192.0.2.16", "192.0.2.19", 4},
		{"2001:db8::f/124", "2001:db8::/124", "2001:db8::", "2001:db8::f", 16},
		{"::ffff:192.0.2.18/126", "192.0.2.16/30", "192.0.2.16", "192.0.2.19", 4},
		{"::1/128", "::1/128", "::1", "::1", 1},
	} {
		destination, err := targetPrefix(test.input)
		if err != nil || destination.Prefix.String() != test.prefix || len(destination.Addresses) != test.count ||
			destination.Addresses[0].String() != test.first || destination.Addresses[test.count-1].String() != test.last {
			t.Errorf("bloque %q: %+v (%v)", test.input, destination, err)
		}
	}
	for _, input := range []string{"192.0.2.19/27", "2001:db8::/0", "::ffff:192.0.2.18/123"} {
		if _, err := targetPrefix(input); err != errTargetBlockMax {
			t.Errorf("bloque demasiado grande %q: %v", input, err)
		}
	}
	for _, input := range []string{"192.0.2.19/39", "255.255.255.254/31", "::ffff:192.0.2.18/95", "::/128"} {
		if _, err := targetPrefix(input); err != errTargetPrefix {
			t.Errorf("bloque inválido %q: %v", input, err)
		}
	}
}

func TestTargetPrefixRunsOnlyTheSelectedAddress(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store, err := openHistory(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.db.Close()
	a := newApp(store, "127.0.0.1:8080")
	defer a.scanner.shutdown()
	a.scanner.resolve = func() (string, error) { return "nmap-fixture", nil }
	a.scanner.probeVersion = writeFixtureVersion
	a.scanner.run = func(_ context.Context, _ string, args []string) ([]byte, scanDiagnostic, error) {
		if args[len(args)-1] != "127.0.0.1" || strings.Contains(strings.Join(args, " "), "/30") {
			t.Errorf("alcance entregado a Nmap: %v", args)
		}
		return []byte(`<nmaprun scanner="nmap" version="7.991"><host><address addr="127.0.0.1" addrtype="ipv4"/></host><runstats><finished exit="success"/></runstats></nmaprun>`), scanDiagnostic{}, nil
	}
	if err := store.saveScanPolicy(ctx, scanPolicy("127.0.0.1\n127.0.0.2\n::1")); err != nil {
		t.Fatal(err)
	}
	call := localTestHandler(a)
	const reviewRoute = "/escaneos/revisar"
	form := url.Values{"csrf": {a.csrfKey}, "ports": {"443"}, "target": {"::1/128"}}
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusOK,
		"Direcciones del bloque 1", `name="target_ip" value="::1"`)
	if a.scanner.review.ID != "" {
		t.Fatal("un bloque de una dirección omitió la selección explícita")
	}
	form.Set("target", "127.0.0.3/30")
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusOK,
		"<code>127.0.0.0/30</code>", "Direcciones del bloque 4", "Disponibles 2")
	form.Set("target_ip", "127.0.0.3")
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusUnprocessableEntity, errScanPolicyTarget.Error())
	form.Set("target_ip", "127.0.0.1")
	assertResponse(t, call(http.MethodPost, reviewRoute, form).Result(), http.StatusOK,
		"<dt>Bloque CIDR</dt><dd><code>127.0.0.0/30</code>", "<dt>IP objetivo</dt><dd><code>127.0.0.1</code>")
	ticket := url.Values{"csrf": {a.csrfKey}, "review": {a.scanner.review.ID}, "authorized": {"yes"}}
	assertResponse(t, call(http.MethodPost, "/escaneos/iniciar", ticket).Result(), http.StatusSeeOther)
	awaitScan(t, a.scanner)
	job, err := store.scanRun(ctx, a.scanner.current().ID)
	if err != nil || job.Invocation == nil || job.Invocation.TargetCIDR != "127.0.0.0/30" ||
		len(job.Invocation.RequestedAddresses) != 4 || len(job.Invocation.ResolvedAddresses) != 0 {
		t.Fatalf("alcance guardado: %+v (%v)", job.Invocation, err)
	}
	assertResponse(t, call(http.MethodGet, "/escaneos/"+job.ID, nil).Result(), http.StatusOK,
		"Bloque CIDR revisado", "<code>127.0.0.0/30</code>", "Direcciones del bloque introducido")
	assertResponse(t, call(http.MethodGet, "/informes/"+job.ReportID+"/inventario.json", nil).Result(), http.StatusOK,
		`"target_cidr"`, `"127.0.0.0/30"`)
}
