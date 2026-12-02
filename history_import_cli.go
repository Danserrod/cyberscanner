package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

type xmlPaths []string

func (files *xmlPaths) String() string { return strings.Join(*files, ", ") }

func (files *xmlPaths) Set(value string) error {
	if len(*files) >= maxImportBatch {
		return fmt.Errorf("se admiten hasta %d archivos XML por lote", maxImportBatch)
	}
	if value == "" {
		return errors.New("indica la ruta de un XML de Nmap")
	}
	*files = append(*files, value)
	return nil
}

func importXMLPaths(ctx context.Context, directory string, paths xmlPaths) ([]historyEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var inputs []xmlImport
	for _, filename := range paths {
		info, err := os.Stat(filename)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s · selecciona un archivo XML", sourceName(filename))
		}
		if info.Size() > maxXMLSize {
			return nil, fmt.Errorf("%s · %w", sourceName(filename), errImportTooLarge)
		}
		inputs = append(inputs, xmlImport{
			name: sourceName(filename),
			read: func() ([]byte, error) {
				file, err := os.Open(filename)
				if err != nil {
					return nil, err
				}
				defer file.Close()
				return readImportXML(file)
			},
		})
	}
	history, err := openHistory(ctx, directory)
	if err != nil {
		return nil, err
	}
	defer history.db.Close()
	return history.saveImportBatch(ctx, inputs)
}

type importReceiptEntry struct {
	ID     string `json:"id"`
	Source string `json:"source"`
}
