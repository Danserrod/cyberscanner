package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	greetingTimeout = 350 * time.Millisecond
	greetingsBudget = 3 * time.Second
	maxGreetingSize = 256
	greetingMethod  = "greeting"
)

type serviceGreetings struct {
	Target   netip.Addr        `json:"target"`
	Services map[uint16]string `json:"services"`
}

type reportObservations struct {
	serviceGreetings
	CertificateScriptSHA256  string `json:"certificate_script_sha256,omitempty"`
	ImportedOperatingSystems bool   `json:"imported_operating_systems,omitempty"`
}

func collectServiceGreetings(ctx context.Context, spec scanSpec, inv inventory) serviceGreetings {
	ports := greetingPorts(spec, inv)
	if len(ports) == 0 {
		return serviceGreetings{}
	}

	ctx, cancel := context.WithTimeout(ctx, greetingsBudget)
	defer cancel()
	names := make([]string, len(ports))
	workers := min(4, len(ports))
	var group sync.WaitGroup
	for worker := range workers {
		group.Go(func() {
			for index := worker; index < len(ports) && ctx.Err() == nil; index += workers {
				names[index] = identifyByGreeting(ctx, netip.AddrPortFrom(spec.Target, ports[index]))
			}
		})
	}
	group.Wait()

	result := serviceGreetings{Target: spec.Target, Services: make(map[uint16]string)}
	for index, name := range names {
		if name != "" {
			result.Services[ports[index]] = name
		}
	}
	return result
}

func greetingPorts(spec scanSpec, inv inventory) []uint16 {
	requested, err := evidencePorts(spec.Ports)
	if err != nil || len(requested) > maxScanPorts || !spec.Target.IsValid() ||
		(!spec.Target.IsGlobalUnicast() && !spec.Target.IsLoopback()) || spec.Target.Zone() != "" {
		return nil
	}
	open := make(map[uint16]bool)
	for _, host := range inv.Hosts {
		if !hostHasAddress(host, spec.Target) {
			continue
		}
		for _, port := range host.Ports {
			if port.Protocol == "tcp" && port.State.Value == "open" {
				open[port.Number] = true
			}
		}
	}
	return slices.DeleteFunc(requested, func(port uint16) bool { return !open[port] })
}

func hostHasAddress(record host, target netip.Addr) bool {
	for _, address := range record.Addresses {
		if ip, err := netip.ParseAddr(address.Value); err == nil && ip.Unmap() == target {
			return true
		}
	}
	return false
}

func identifyByGreeting(ctx context.Context, endpoint netip.AddrPort) string {
	ctx, cancel := context.WithTimeout(ctx, greetingTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return ""
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	// Leer solo el primer renglón. Un puerto silencioso conserva la estimación de Nmap.
	line, err := bufio.NewReaderSize(conn, maxGreetingSize).ReadSlice('\n')
	if err != nil {
		return ""
	}
	return greetingService(strings.TrimRight(string(line), "\r\n"))
}

func greetingService(line string) string {
	if rest, found := strings.CutPrefix(line, "SSH-"); found {
		version, software, ok := strings.Cut(rest, "-")
		if ok && (version == "2.0" || version == "1.99") && software != "" && software[0] > ' ' && software[0] < 127 {
			return "ssh"
		}
	}
	if strings.HasPrefix(line, "220 ") || strings.HasPrefix(line, "220-") {
		fields := strings.Fields(line[4:])
		if len(fields) > 1 {
			for _, field := range fields[1:] {
				if strings.EqualFold(field, "ESMTP") || strings.EqualFold(field, "SMTP") {
					return "smtp"
				}
			}
		}
	}
	return ""
}

func (g serviceGreetings) apply(inv *inventory) {
	for index := range inv.Hosts {
		host := &inv.Hosts[index]
		if !hostHasAddress(*host, g.Target) {
			continue
		}
		for index := range host.Ports {
			port := &host.Ports[index]
			name := g.Services[port.Number]
			if port.Protocol == "tcp" && port.State.Value == "open" && port.Service.Method != "probed" &&
				(name == "ssh" || name == "smtp") {
				port.Service = observedService{Name: name, Method: greetingMethod}
			}
		}
	}
}

func readReportInventory(xml, metadata []byte) (inventory, error) {
	var observations reportObservations
	if len(metadata) > 1024 || (len(metadata) > 0 && json.Unmarshal(metadata, &observations) != nil) {
		return inventory{}, errors.New("Los datos de las observaciones guardadas no son válidos.")
	}
	inv, err := readInventoryWithCertificates(xml, observations.CertificateScriptSHA256 == reviewedMintCertificateScript)
	if err != nil {
		return inventory{}, errInvalidInventory
	}
	if len(observations.Services) != 0 {
		observations.apply(&inv)
	}
	inv.applyImportedOperatingSystems(observations.ImportedOperatingSystems)
	return inv, nil
}
