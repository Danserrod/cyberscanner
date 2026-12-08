package main

import (
	"bytes"
	"net/netip"
	"strconv"
)

func comparisonCSV(base, current comparisonReport, result inventoryComparison, target netip.Addr) ([]byte, error) {
	var output bytes.Buffer
	header := []string{"informe_base", "informe_comparado", "ip_limite", "direccion", "tipo_fila", "cambio",
		"protocolo", "puerto", "estado_base", "servicio_base", "producto_base", "version_base", "tls_base",
		"estado_comparado", "servicio_comparado", "producto_comparado", "version_comparado", "tls_comparado", "tls_cambio"}
	writer := newSpreadsheetCSV(&output, header)
	scope := ""
	if target.IsValid() {
		scope = target.String()
	}
	prefix := []string{base.Entry.ID, current.Entry.ID, scope}
	for _, difference := range result.Differences {
		old, next := difference.Base, difference.Current
		changed := ""
		if difference.CertificateChanged {
			changed = "si"
		}
		writeSpreadsheetRecord(writer, append(prefix, difference.Endpoint.IP.String(), "puerto", difference.Label,
			difference.Endpoint.Protocol, strconv.Itoa(int(difference.Endpoint.Port)),
			old.State.Value, old.Service.Name, old.Service.Product, old.Service.Version, csvTLSFingerprint(old),
			next.State.Value, next.Service.Name, next.Service.Product, next.Service.Version, csvTLSFingerprint(next), changed))
	}
	for _, group := range []struct {
		addresses []netip.Addr
		label     string
	}{
		{result.AddressesOnlyBase, "Solo en informe base"},
		{result.AddressesOnlyCurrent, "Solo en informe comparado"},
	} {
		for _, address := range group.addresses {
			row := make([]string, len(header))
			copy(row, prefix)
			row[3], row[4], row[5] = address.String(), "direccion", group.label
			writeSpreadsheetRecord(writer, row)
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}
