package main

import (
	"context"
	"errors"
	"math/bits"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const maxTargetAddresses = 16

var (
	errTargetName     = errors.New("Introduce una IPv4, una IPv6 o un nombre DNS completo, por ejemplo equipo.example.")
	errTargetLookup   = errors.New("No se pudo resolver el nombre. Comprueba que esté disponible en el DNS del equipo.")
	errTargetAnswers  = errors.New("La resolución contiene demasiadas direcciones o incluye una dirección fuera del alcance admitido.")
	errTargetChoice   = errors.New("Elige una dirección de la lista obtenida ahora.")
	errTargetReview   = errors.New("La resolución DNS cambió o dejó de estar disponible. Vuelve a revisar el escaneo.")
	errTargetList     = errors.New("La lista admite direcciones IPv4 o IPv6 individuales separadas por comas.")
	errTargetListMax  = errors.New("Introduce como máximo 16 direcciones en la lista.")
	errTargetPrefix   = errors.New("Introduce un bloque CIDR IPv4 o IPv6 con direcciones admitidas.")
	errTargetBlockMax = errors.New("El bloque CIDR puede contener como máximo 16 direcciones.")
)

type scanDestination struct {
	Name, ListInput string
	Prefix          netip.Prefix
	Addresses       []netip.Addr
	Duplicates      int
}

func (destination scanDestination) HasAddressSet() bool {
	return destination.ListInput != "" || destination.Prefix.IsValid()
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
	target = strings.TrimSpace(target)
	if addr, err := netip.ParseAddr(target); err == nil {
		if !scanIPAllowed(addr) {
			return netip.Addr{}, scanDestination{}, errScanAddress
		}
		return addr.Unmap(), scanDestination{}, nil
	}

	destination, err := s.targetOptions(ctx, target)
	if err != nil {
		return netip.Addr{}, scanDestination{}, err
	}
	if choice == "" {
		if !destination.HasAddressSet() && len(destination.Addresses) == 1 {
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

func (s *scanner) targetOptions(ctx context.Context, target string) (scanDestination, error) {
	if strings.Contains(target, ",") {
		fields := strings.Split(target, ",")
		if len(fields) > maxTargetAddresses {
			return scanDestination{}, errTargetListMax
		}
		addresses, err := normalizeTargetAddresses(fields)
		if err != nil {
			return scanDestination{}, errTargetList
		}
		return scanDestination{ListInput: target, Addresses: addresses, Duplicates: len(fields) - len(addresses)}, nil
	}
	if strings.Contains(target, "/") {
		return targetPrefix(target)
	}
	name, err := normalizeTargetName(target)
	if err != nil {
		return scanDestination{}, err
	}
	return s.resolveDestination(ctx, name)
}

func targetPrefix(input string) (scanDestination, error) {
	prefix, err := netip.ParsePrefix(input)
	if err != nil {
		return scanDestination{}, errTargetPrefix
	}
	if prefix.Addr().Is4In6() {
		if prefix.Bits() < 96 {
			return scanDestination{}, errTargetPrefix
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	prefix = prefix.Masked()
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	if hostBits >= bits.Len(uint(maxTargetAddresses)) {
		return scanDestination{}, errTargetBlockMax
	}
	addresses := make([]netip.Addr, 0, 1<<hostBits)
	for address := prefix.Addr(); prefix.Contains(address); address = address.Next() {
		if !scanIPAllowed(address) {
			return scanDestination{}, errTargetPrefix
		}
		addresses = append(addresses, address)
	}
	return scanDestination{Prefix: prefix, Addresses: addresses}, nil
}

func normalizeTargetAddresses(fields []string) ([]netip.Addr, error) {
	addresses := make([]netip.Addr, 0, len(fields))
	for _, field := range fields {
		address, err := netip.ParseAddr(strings.TrimSpace(field))
		if err != nil || !scanIPAllowed(address) {
			return nil, errScanAddress
		}
		addresses = append(addresses, address.Unmap())
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses), nil
}
