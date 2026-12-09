package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
)

type retentionHoldCLIOptions struct {
	ReportID, RunID string
	Reason          *string
}

func (options *retentionHoldCLIOptions) register(flags *flag.FlagSet) {
	flags.Func("protect-report", "guardar la protección de caducidad de un informe", func(id string) error {
		if !retentionIDPattern.MatchString(id) {
			return errUnknownRetentionHold
		}
		options.ReportID = id
		return nil
	})
	flags.Func("protect-run", "guardar la protección de caducidad de una ejecución", func(id string) error {
		if !retentionIDPattern.MatchString(id) {
			return errUnknownRetentionHold
		}
		options.RunID = id
		return nil
	})
	flags.Func("retention-reason", "motivo al guardar una protección con -protect-report o -protect-run", func(value string) error {
		reason, err := parseRetentionHoldReason(value)
		if err != nil {
			return err
		}
		options.Reason = &reason
		return nil
	})
}

func (options retentionHoldCLIOptions) requested() bool {
	return options.ReportID != "" || options.RunID != "" || options.Reason != nil
}

func (options retentionHoldCLIOptions) write(ctx context.Context, destination io.Writer, directory string) error {
	if (options.ReportID == "") == (options.RunID == "") {
		return errors.New("Indica un informe con -protect-report o una ejecución con -protect-run.")
	}
	id, kind := options.ReportID, "informe"
	if options.RunID != "" {
		id, kind = options.RunID, "ejecucion"
	}
	store, err := openHistoryForMaintenance(ctx, directory)
	if err != nil {
		return err
	}
	defer store.db.Close()
	hold, err := store.saveRetentionHold(ctx, id, kind, options.Reason)
	if err != nil {
		return err
	}
	return json.NewEncoder(destination).Encode(struct {
		SchemaVersion int `json:"schema_version"`
		savedRetentionHold
	}{SchemaVersion: 1, savedRetentionHold: hold})
}
