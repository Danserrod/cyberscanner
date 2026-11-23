package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const maxTargetAddresses = 16

var (
	errTargetName    = errors.New("Introduce una IPv4, una IPv6 o un nombre DNS completo, por ejemplo equipo.example.")
	errTargetLookup  = errors.New("No se pudo resolver el nombre. Comprueba que esté disponible en el DNS del equipo.")
	errTargetAnswers = errors.New("La resolución contiene demasiadas direcciones o incluye una dirección fuera del alcance admitido.")
	errTargetChoice  = errors.New("Elige una dirección de la lista obtenida ahora.")
	errTargetReview  = errors.New("La resolución DNS cambió o dejó de estar disponible. Vuelve a revisar el escaneo.")
)

type scanDestination struct {
	Name      string
	Addresses []netip.Addr
}

func normalizeTargetName(input string) (string, error) {
	input = strings.TrimSpace(input)
	if strings.ContainsFunc(input, func(c rune) bool { return c > 127 }) {
		return "", errTargetName
	}
	name := strings.TrimSuffix(strings.ToLower(input), ".")
	if name == "localhost" {
		return name, nil
	}
	if len(name) > 253 || !strings.Contains(name, ".") {
		return "", errTargetName
	}
	hasLetter := false
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errTargetName
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z':
				hasLetter = true
			case c >= '0' && c <= '9', c == '-':
			default:
				return "", errTargetName
			}
		}
	}
	if !hasLetter {
		return "", errTargetName
	}
	return name, nil
}

func (s *scanner) resolveDestination(ctx context.Context, name string) (scanDestination, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	query := name
	if name != "localhost" {
		query += "."
	}
	addresses, err := s.lookupIP(probeCtx, "ip", query)
	if err != nil || len(addresses) == 0 {
		return scanDestination{}, errTargetLookup
	}
	unique := make(map[netip.Addr]bool)
	for _, address := range addresses {
		if !scanIPAllowed(address) || (name == "localhost" && !address.Unmap().IsLoopback()) {
			return scanDestination{}, errTargetAnswers
		}
		unique[address.Unmap()] = true
		if len(unique) > maxTargetAddresses {
			return scanDestination{}, errTargetAnswers
		}
	}
	destination := scanDestination{Name: name, Addresses: make([]netip.Addr, 0, len(unique))}
	for address := range unique {
		destination.Addresses = append(destination.Addresses, address)
	}
	slices.SortFunc(destination.Addresses, netip.Addr.Compare)
	return destination, nil
}

func (s *scanner) scanTarget(ctx context.Context, target, choice string) (netip.Addr, scanDestination, error) {
	if addr, err := netip.ParseAddr(strings.TrimSpace(target)); err == nil {
		if !scanIPAllowed(addr) {
			return netip.Addr{}, scanDestination{}, errScanAddress
		}
		return addr.Unmap(), scanDestination{}, nil
	}

	name, err := normalizeTargetName(target)
	if err != nil {
		return netip.Addr{}, scanDestination{}, err
	}
	destination, err := s.resolveDestination(ctx, name)
	if err != nil {
		return netip.Addr{}, scanDestination{}, err
	}
	if choice == "" {
		if len(destination.Addresses) == 1 {
			return destination.Addresses[0], destination, nil
		}
		return netip.Addr{}, destination, nil
	}
	addr, err := netip.ParseAddr(choice)
	if err != nil || addr.Zone() != "" || !slices.Contains(destination.Addresses, addr.Unmap()) {
		return netip.Addr{}, destination, errTargetChoice
	}
	return addr.Unmap(), destination, nil
}
