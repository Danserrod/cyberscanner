package main

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
)

type endpoint struct {
	IP       netip.Addr
	Protocol string
	Port     uint16
}

type portDifference struct {
	Endpoint           endpoint
	Label              string
	Base, Current      portObservation
	CertificateChanged bool
}

type operatingSystemDifference struct {
	Address  netip.Addr                `json:"address"`
	Base     []operatingSystemEstimate `json:"base"`
	Compared []operatingSystemEstimate `json:"compared"`
}

type inventoryComparison struct {
	OnlyBase, OnlyCurrent, Updated, Same      int
	ComparedCertificates, ChangedCertificates int
	Differences                               []portDifference
	AddressesOnlyBase                         []netip.Addr
	AddressesOnlyCurrent                      []netip.Addr
	OperatingSystemDifferences                []operatingSystemDifference
}

func (s observedService) Detail() string {
	product := strings.TrimSpace(s.Product + " " + s.Version)
	if product == "" || s.Name == "" {
		return s.Name + product
	}
	return s.Name + " · " + product
}

func (s observedService) MethodLabel() string {
	switch s.Method {
	case "probed":
		return "Por sondeo"
	case "table":
		return "Estimado por puerto"
	case greetingMethod:
		return "Por saludo inicial"
	default:
		return ""
	}
}

func comparisonIndex(inv inventory) (map[netip.Addr]bool, map[endpoint]portObservation, map[netip.Addr][]operatingSystemEstimate) {
	addresses := make(map[netip.Addr]bool, len(inv.Hosts))
	ports := make(map[endpoint]portObservation)
	systems := make(map[netip.Addr][]operatingSystemEstimate)
	for _, host := range inv.Hosts {
		var ip netip.Addr
		for _, addr := range host.Addresses {
			if addr.Type != "ipv4" && addr.Type != "ipv6" {
				continue
			}
			parsed, err := netip.ParseAddr(addr.Value)
			if err != nil || parsed.Zone() != "" {
				continue
			}
			parsed = parsed.Unmap()
			addresses[parsed] = true
			if !ip.IsValid() || parsed.Compare(ip) < 0 {
				ip = parsed
			}
		}
		if !ip.IsValid() {
			continue
		}
		if estimates := host.OperatingSystems; len(estimates) != 0 {
			if previous, exists := systems[ip]; !exists {
				systems[ip] = estimates
			} else if !equalOperatingSystemEstimates(previous, estimates) {
				// Una IP con estimaciones incompatibles dentro de un informe es ambigua.
				systems[ip] = nil
			}
		}
		for _, port := range host.Ports {
			switch port.Protocol {
			case "tcp", "udp", "sctp":
				ports[endpoint{IP: ip, Protocol: port.Protocol, Port: port.Number}] = port
			}
		}
	}
	return addresses, ports, systems
}

func compareInventories(base, current inventory) inventoryComparison {
	baseAddresses, basePorts, baseSystems := comparisonIndex(base)
	currentAddresses, currentPorts, currentSystems := comparisonIndex(current)
	result := inventoryComparison{
		AddressesOnlyBase:    addressesOnlyIn(baseAddresses, currentAddresses),
		AddressesOnlyCurrent: addressesOnlyIn(currentAddresses, baseAddresses),
	}
	for ip, before := range baseSystems {
		if after := currentSystems[ip]; len(before) != 0 && len(after) != 0 && !equalOperatingSystemEstimates(before, after) {
			result.OperatingSystemDifferences = append(result.OperatingSystemDifferences,
				operatingSystemDifference{Address: ip, Base: before, Compared: after})
		}
	}
	slices.SortFunc(result.OperatingSystemDifferences, func(left, right operatingSystemDifference) int {
		return left.Address.Compare(right.Address)
	})
	for key, before := range basePorts {
		if before.State.Value != "open" {
			continue
		}
		after := currentPorts[key]
		change := portDifference{Endpoint: key, Base: before, Current: after}
		if after.State.Value != "open" {
			result.OnlyBase++
			change.Label = "Abierto solo en el base"
			result.Differences = append(result.Differences, change)
			continue
		}
		if baseCert, currentCert := before.TLSCertificate, after.TLSCertificate; baseCert != nil &&
			currentCert != nil && baseCert.SHA256 != "" && currentCert.SHA256 != "" {
			result.ComparedCertificates++
			change.CertificateChanged = baseCert.SHA256 != currentCert.SHA256
		}
		serviceChanged := before.Service != after.Service
		if serviceChanged {
			result.Updated++
		}
		if change.CertificateChanged {
			result.ChangedCertificates++
		}
		switch {
		case serviceChanged && change.CertificateChanged:
			change.Label = "Datos del servicio y certificado TLS distintos"
		case serviceChanged:
			change.Label = "Datos del servicio distintos"
		case change.CertificateChanged:
			change.Label = "Certificado TLS distinto"
		default:
			result.Same++
			continue
		}
		result.Differences = append(result.Differences, change)
	}
	for key, after := range currentPorts {
		before := basePorts[key]
		if after.State.Value == "open" && before.State.Value != "open" {
			result.OnlyCurrent++
			result.Differences = append(result.Differences, portDifference{
				Endpoint: key, Label: "Abierto solo en el comparado", Base: before, Current: after,
			})
		}
	}
	slices.SortFunc(result.Differences, func(a, b portDifference) int {
		return cmp.Or(a.Endpoint.IP.Compare(b.Endpoint.IP), cmp.Compare(a.Endpoint.Protocol, b.Endpoint.Protocol), cmp.Compare(a.Endpoint.Port, b.Endpoint.Port))
	})
	return result
}

func equalOperatingSystemEstimates(first, second []operatingSystemEstimate) bool {
	if len(first) != len(second) {
		return false
	}
	if slices.Equal(first, second) {
		return true
	}
	entries := make(map[operatingSystemEstimate]bool, len(first))
	for _, entry := range first {
		entries[entry] = true
	}
	for _, entry := range second {
		if !entries[entry] {
			return false
		}
	}
	return true
}

func addressesOnlyIn(a, b map[netip.Addr]bool) []netip.Addr {
	var result []netip.Addr
	for ip := range a {
		if !b[ip] {
			result = append(result, ip)
		}
	}
	slices.SortFunc(result, netip.Addr.Compare)
	return result
}
