package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

type inventory struct {
	Scanner   string `xml:"scanner,attr"`
	Version   string `xml:"version,attr"`
	StartUnix string `xml:"start,attr"`
	Hosts     []host `xml:"host"`
	Finished  struct {
		Exit string `xml:"exit,attr"`
	} `xml:"runstats>finished"`
}

type host struct {
	State            observedState             `xml:"status" json:"status,omitzero"`
	Addresses        []address                 `xml:"address" json:"addresses,omitempty"`
	Names            []hostname                `xml:"hostnames>hostname" json:"hostnames,omitempty"`
	Ports            []portObservation         `xml:"ports>port" json:"ports,omitempty"`
	OSMatches        []nmapOSMatch             `xml:"os>osmatch" json:"-"`
	OperatingSystems []operatingSystemEstimate `xml:"-" json:"os_estimates,omitempty"`
	Grouped          []struct {
		State string `xml:"state,attr" json:"state"`
		Count int    `xml:"count,attr" json:"count"`
	} `xml:"ports>extraports" json:"grouped_ports,omitempty"`
}

type hostname struct {
	Name string `xml:"name,attr" json:"name"`
}

type observedState struct {
	Value  string `xml:"state,attr" json:"state,omitempty"`
	Reason string `xml:"reason,attr" json:"reason,omitempty"`
}

type address struct {
	Value string `xml:"addr,attr" json:"address"`
	Type  string `xml:"addrtype,attr" json:"type"`
}

type portObservation struct {
	Number         uint16          `xml:"portid,attr" json:"number"`
	Protocol       string          `xml:"protocol,attr" json:"protocol"`
	State          observedState   `xml:"state" json:"status,omitzero"`
	Service        observedService `xml:"service" json:"service,omitzero"`
	ScriptResults  []nsePortResult `xml:"script" json:"-"`
	TLSCertificate *tlsCertificate `xml:"-" json:"tls_certificate,omitempty"`
}

type observedService struct {
	Name    string `xml:"name,attr" json:"name,omitempty"`
	Product string `xml:"product,attr" json:"product,omitempty"`
	Version string `xml:"version,attr" json:"version,omitempty"`
	Method  string `xml:"method,attr" json:"method,omitempty"`
}

func readInventory(data []byte) (inventory, error) {
	return readInventoryWithCertificates(data, false)
}

func readInventoryWithCertificates(data []byte, fingerprintFromPEM bool) (inventory, error) {
	decoder := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})))
	var result inventory
	rootSeen := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return inventory{}, fmt.Errorf("XML inválido: %w", err)
		}
		switch value := token.(type) {
		case xml.StartElement:
			if rootSeen || value.Name != (xml.Name{Local: "nmaprun"}) {
				return inventory{}, errors.New("se esperaba un único elemento nmaprun")
			}
			if err := decoder.DecodeElement(&result, &value); err != nil {
				return inventory{}, fmt.Errorf("XML de Nmap inválido o incompleto: %w", err)
			}
			rootSeen = true
		case xml.CharData:
			if strings.TrimSpace(string(value)) != "" {
				return inventory{}, errors.New("texto fuera del elemento nmaprun")
			}
		}
	}
	if !rootSeen || result.Scanner != "nmap" {
		return inventory{}, errors.New("el documento no es una salida XML de Nmap")
	}
	for hostIndex := range result.Hosts {
		for portIndex := range result.Hosts[hostIndex].Ports {
			port := &result.Hosts[hostIndex].Ports[portIndex]
			if port.Protocol == "tcp" && port.State.Value == "open" {
				port.TLSCertificate = readTLSCertificate(port.ScriptResults, fingerprintFromPEM)
			}
			port.ScriptResults = nil
			service := &port.Service
			if service.Method == greetingMethod {
				service.Method = ""
			}
		}
	}
	return result, nil
}

func (i inventory) startedAt() string {
	started := i.startTime()
	if started.IsZero() {
		return "Sin fecha de origen"
	}
	return started.Format(dateLayout)
}

func (i inventory) startTime() time.Time {
	seconds, err := strconv.ParseInt(i.StartUnix, 10, 64)
	if err != nil || seconds <= 0 || seconds > 253402300799 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

func (i inventory) sourceStatus() string {
	switch i.Finished.Exit {
	case "success":
		return "Completado según el archivo"
	case "error":
		return "Con errores según el archivo"
	default:
		return "Sin estado de finalización reconocido"
	}
}
