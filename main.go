package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

var version = "desarrollo"

func main() {
	if runNmapWatchMode() {
		return
	}
	port := flag.Int("port", 8080, "puerto local; 0 elige uno libre")
	dataDir := flag.String("data-dir", "", "carpeta del historial (por defecto, datos locales del usuario)")
	auditHistory := flag.Bool("audit-history", false, "verificar las huellas de las evidencias del historial en JSON")
	auditHostIndex := flag.Bool("audit-host-index", false, "comprobar la coherencia de los términos del seguimiento de equipos")
	auditHostIndexXML := flag.Bool("audit-host-index-from-xml", false, "cotejar los metadatos y el índice de equipos con los XML verificados")
	rebuildIndex := flag.Bool("rebuild-host-index", false, "reconstruir el índice del seguimiento a partir de los metadatos guardados")
	rebuildIndexFromXML := flag.Bool("rebuild-host-index-from-xml", false, "reconstruir también los metadatos del seguimiento a partir de los XML verificados")
	historyStorage := flag.Bool("history-storage", false, "consultar el tamaño de los archivos SQLite y las evidencias guardadas en JSON")
	compact := flag.Bool("compact-history", false, "compactar el historial existente y mostrar el tamaño antes y después en JSON")
	auditCSV := flag.Bool("audit-csv", false, "exportar el resultado de -audit-history en CSV")
	auditOut := flag.String("audit-out", "", "archivo nuevo para guardar el resultado de una auditoría del historial")
	auditLimit := flag.Int("audit-limit", 0, "máximo de discrepancias detalladas en la auditoría; 0 muestra todas")
	backupDir := flag.String("backup-dir", "", "crear una copia SQLite y su SHA-256 en una carpeta nueva")
	backupZip := flag.String("backup-zip", "", "guardar una copia completa del historial en un archivo ZIP nuevo")
	saveLocalBackup := flag.Bool("save-local-backup", false, "guardar y verificar una copia completa en Copias recuperadas")
	saveRecovery := flag.String("save-recovery", "", "verificar y guardar una copia externa en Copias recuperadas sin abrirla")
	restore := flag.String("restore", "", "recuperar una copia SQLite, una carpeta de respaldo o un ZIP en un destino nuevo con -data-dir")
	restoreOnly := flag.Bool("restore-only", false, "guardar y validar la copia con -restore sin abrir una sesión")
	listRecoveries := flag.Bool("list-recoveries", false, "listar las copias recuperadas del historial en JSON")
	recoveryListCSV := flag.Bool("recovery-list-csv", false, "exportar el resultado de -list-recoveries en CSV")
	verifyRecovery := flag.String("verify-recovery", "", "verificar una copia recuperada por identificador y emitir el acta JSON")
	exportRecovery := flag.String("export-recovery", "", "exportar una copia recuperada por identificador en ZIP")
	recoveryOut := flag.String("recovery-out", "", "archivo nuevo ZIP para -export-recovery o JSON para -verify-recovery")
	listRetentionHolds := flag.Bool("list-retention-holds", false, "listar las protecciones de caducidad guardadas en JSON")
	retentionHoldCSV := flag.Bool("retention-hold-csv", false, "exportar el resultado de -list-retention-holds en CSV")
	retentionHoldQuery := flag.String("retention-hold-query", "", "buscar por identificador, nombre o motivo con -list-retention-holds")
	recoveryQuery := flag.String("recovery-query", "", "filtrar -list-recoveries por nombre, SHA-256 de origen o identificador")
	verifyBackup := flag.String("verify-backup", "", "verificar una copia SQLite, una carpeta de respaldo o un ZIP de CyberScanner y mostrar el SHA-256 de la base")
	verifyTempDir := flag.String("verify-temp-dir", "", "carpeta temporal para leer el ZIP con -verify-backup")
	backupEvidence := flag.Bool("backup-evidence", false, "comprobar las huellas de las evidencias al verificar o recuperar una copia")
	backupCheckIndex := flag.Bool("backup-check-index", false, "comprobar también el índice de equipos al verificar o recuperar una copia")
	backupCheckIndexXML := flag.Bool("backup-check-index-from-xml", false, "cotejar también el índice y los metadatos de una copia con sus XML originales verificados")
	backupLimit := flag.Int("backup-limit", 0, "máximo de discrepancias por comprobación de una copia; 0 muestra todas")
	backupJSON := flag.Bool("backup-json", false, "mostrar el resultado de -verify-backup como JSON")
	backupReceipt := flag.String("backup-receipt", "", "guardar el acta JSON de -verify-backup en un archivo nuevo")
	backupHash := flag.String("backup-sha256", "", "huella SHA-256 esperada al verificar o recuperar una copia")
	var hostHistory hostHistoryCLIOptions
	hostHistory.register(flag.CommandLine)
	var profiles profileCLIOptions
	profiles.register(flag.CommandLine)
	var retention retentionCLIOptions
	retention.register(flag.CommandLine)
	var protect retentionHoldCLIOptions
	protect.register(flag.CommandLine)
	retentionSettings := flag.Bool("retention-settings", false, "consultar el plazo sugerido de caducidad en JSON")
	setRetentionDays := flag.String("set-retention-days", "", "guardar los días de caducidad sugeridos para el historial existente")
	var evidenceOptions evidenceCLIOptions
	flag.StringVar(&evidenceOptions.ExportID, "export-evidence", "", "identificador del informe que se exportará como ZIP")
	flag.StringVar(&evidenceOptions.RunID, "export-run-evidence", "", "identificador de la ejecución guardada que se exportará como ZIP")
	flag.StringVar(&evidenceOptions.OutputPath, "evidence-out", "", "archivo nuevo de destino para la exportación ZIP")
	flag.StringVar(&evidenceOptions.VerifyPath, "verify-evidence", "", "verificar un ZIP de evidencias y mostrar el resultado en JSON")
	flag.BoolVar(&evidenceOptions.IncludeDiagnostic, "include-diagnostic", false, "añadir el diagnóstico de Nmap al exportar evidencias")
	var runs scanRunCLIOptions
	flag.BoolVar(&runs.List, "list-runs", false, "listar una página de ejecuciones guardadas en JSON")
	flag.BoolVar(&runs.CSV, "run-list-csv", false, "exportar las ejecuciones filtradas con -list-runs en CSV")
	flag.StringVar(&runs.Target, "run-target", "", "filtrar -list-runs por IP o nombre DNS exactos")
	flag.StringVar(&runs.State, "run-state", "", "filtrar -list-runs por estado")
	flag.StringVar(&runs.Profile, "run-profile", "", "filtrar -list-runs por nombre completo de perfil")
	flag.StringVar(&runs.From, "run-from", "", "filtrar -list-runs desde esta fecha de inicio UTC (AAAA-MM-DD)")
	flag.StringVar(&runs.To, "run-to", "", "filtrar -list-runs hasta esta fecha de inicio UTC (AAAA-MM-DD)")
	flag.StringVar(&runs.Page, "run-page", "", "número de página de -list-runs")
	flag.StringVar(&runs.OutputPath, "run-out", "", "archivo nuevo para guardar el listado JSON o CSV de ejecuciones")
	var queries historyCLIOptions
	flag.BoolVar(&queries.List, "list-reports", false, "listar los informes guardados en JSON")
	flag.BoolVar(&queries.ListCSV, "report-list-csv", false, "exportar el resultado de -list-reports en CSV")
	flag.StringVar(&queries.Query, "report-query", "", "filtrar -list-reports por nombre, IP o perfil")
	flag.StringVar(&queries.From, "report-from", "", "filtrar -list-reports desde esta fecha de registro UTC (AAAA-MM-DD)")
	flag.StringVar(&queries.To, "report-to", "", "filtrar -list-reports hasta esta fecha de registro UTC (AAAA-MM-DD)")
	flag.StringVar(&queries.Ports, "report-ports", "", "filtrar -list-reports por puertos: abiertos o sin-abiertos")
	flag.BoolVar(&queries.BySize, "report-sort-size", false, "ordenar -list-reports por tamaño de evidencias")
	flag.StringVar(&queries.Page, "report-page", "", "mostrar una sola página de -list-reports")
	flag.StringVar(&queries.ReportJSON, "report-json", "", "identificador del informe que se exportará como inventario JSON")
	flag.StringVar(&queries.ReportCSV, "report-csv", "", "identificador del informe que se exportará como inventario CSV")
	flag.StringVar(&queries.ReportPDF, "report-pdf", "", "identificador del informe que se exportará como PDF")
	flag.StringVar(&queries.ReportXML, "report-xml", "", "identificador del informe cuyo XML original se exportará")
	flag.StringVar(&queries.ReportHTML, "report-html", "", "identificador del informe cuyo HTML original se exportará")
	flag.StringVar(&queries.OutputPath, "report-out", "", "archivo nuevo para exportar informes o comparaciones")
	flag.StringVar(&queries.Base, "compare-base", "", "identificador del informe base para comparar")
	flag.StringVar(&queries.Current, "compare-with", "", "identificador del segundo informe para comparar")
	flag.BoolVar(&queries.ComparePDF, "compare-pdf", false, "generar la comparación en PDF")
	flag.BoolVar(&queries.CompareCSV, "compare-csv", false, "generar la comparación en CSV")
	flag.StringVar(&queries.Address, "compare-ip", "", "limitar la comparación a una dirección IP")
	var imports xmlPaths
	flag.Var(&imports, "import-xml", "importar un XML local de Nmap; repite la opción para un lote")
	importJSON := flag.Bool("import-json", false, "mostrar los informes guardados por -import-xml como JSON")
	showVersion := flag.Bool("version", false, "mostrar la versión y salir")
	flag.Parse()
	backupLimitProvided, retentionSettingProvided := false, false
	flag.Visit(func(option *flag.Flag) {
		switch option.Name {
		case "backup-limit":
			backupLimitProvided = true
		case "set-retention-days":
			retentionSettingProvided = true
		}
	})
	if flag.NArg() != 0 {
		log.Fatal("Las opciones se indican con un guion. Consulta -help.")
	}
	if *showVersion {
		fmt.Println("CyberScanner", version)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	expectedHash, err := parseBackupHash(*backupHash)
	if err != nil {
		log.Fatal(err)
	}
	if expectedHash != "" && *verifyBackup == "" && *restore == "" && *saveRecovery == "" {
		log.Fatal("Usa -backup-sha256 junto con -verify-backup, -restore o -save-recovery.")
	}
	if *backupJSON && *verifyBackup == "" {
		log.Fatal("Usa -backup-json junto con -verify-backup.")
	}
	if *backupCheckIndex && *backupCheckIndexXML {
		log.Fatal("Elige -backup-check-index o -backup-check-index-from-xml.")
	}
	indexMode := backupIndexNone
	if *backupCheckIndex {
		indexMode = backupIndexMetadata
	} else if *backupCheckIndexXML {
		indexMode = backupIndexFromXML
	}
	if indexMode != backupIndexNone && *verifyBackup == "" && *verifyRecovery == "" && *restore == "" && *saveRecovery == "" {
		log.Fatal("Usa la comprobación del índice junto con -verify-backup, -verify-recovery, -restore o -save-recovery.")
	}
	if *backupLimit < 0 || (backupLimitProvided && *verifyBackup == "" && *verifyRecovery == "") {
		log.Fatal("Usa un límite no negativo con -verify-backup o -verify-recovery.")
	}
	if *backupReceipt != "" && *verifyBackup == "" {
		log.Fatal("Usa -backup-receipt junto con -verify-backup.")
	}
	if *verifyTempDir != "" && *verifyBackup == "" {
		log.Fatal("Usa -verify-temp-dir junto con -verify-backup.")
	}
	if *backupEvidence && *verifyBackup == "" && *restore == "" && *saveRecovery == "" {
		log.Fatal("Usa -backup-evidence junto con -verify-backup, -restore o -save-recovery.")
	}
	if *restoreOnly && (*restore == "" || *dataDir == "") {
		log.Fatal("Usa -restore-only junto con -restore y una carpeta nueva en -data-dir.")
	}
	if *recoveryQuery != "" && !*listRecoveries {
		log.Fatal("Usa -recovery-query junto con -list-recoveries.")
	}
	if *recoveryListCSV && !*listRecoveries {
		log.Fatal("Usa -recovery-list-csv junto con -list-recoveries.")
	}
	if *retentionHoldQuery != "" && !*listRetentionHolds {
		log.Fatal("Usa -retention-hold-query junto con -list-retention-holds.")
	}
	if *retentionHoldCSV && !*listRetentionHolds {
		log.Fatal("Usa -retention-hold-csv junto con -list-retention-holds.")
	}
	if *exportRecovery != "" && *recoveryOut == "" {
		log.Fatal("Indica un archivo ZIP nuevo en -recovery-out para exportar la copia.")
	}
	if *recoveryOut != "" && *exportRecovery == "" && *verifyRecovery == "" {
		log.Fatal("Usa -recovery-out junto con -export-recovery o -verify-recovery.")
	}
	auditRequested := *auditHistory || *auditHostIndex || *auditHostIndexXML
	if *auditLimit < 0 || (*auditLimit > 0 && !auditRequested) {
		log.Fatal("Usa un límite no negativo con una auditoría del historial.")
	}
	if *auditCSV && !*auditHistory {
		log.Fatal("Usa -audit-csv junto con -audit-history.")
	}
	if *auditOut != "" && !auditRequested {
		log.Fatal("Usa -audit-out junto con una auditoría del historial.")
	}
	if *importJSON && len(imports) == 0 {
		log.Fatal("Usa -import-json junto con -import-xml.")
	}
	hostHistoryRequested := hostHistory.requested()
	profilesRequested := profiles.requested()
	retentionRequested := retention.requested()
	protectRequested := protect.requested()
	runsRequested := runs.requested()
	evidenceRequested := evidenceOptions.requested()
	queriesRequested := queries.requested()
	operations := 0
	for _, requested := range []bool{
		hostHistoryRequested, profilesRequested, retentionRequested, runsRequested, evidenceRequested, queriesRequested, len(imports) != 0,
		*auditHistory, *backupDir != "", *backupZip != "", *saveLocalBackup, *verifyBackup != "", *restore != "",
		*listRecoveries, *verifyRecovery != "", *exportRecovery != "", *listRetentionHolds,
		*historyStorage, *compact, *saveRecovery != "", *auditHostIndex, *auditHostIndexXML, *rebuildIndex || *rebuildIndexFromXML,
		*retentionSettings, retentionSettingProvided, protectRequested,
	} {
		if requested {
			operations++
		}
	}
	if operations > 1 {
		log.Fatal("Usa las operaciones de terminal en comandos separados. Consulta -help.")
	}
	needsDataDir := hostHistoryRequested || profilesRequested || retentionRequested || runsRequested || evidenceOptions.exports() ||
		queriesRequested || len(imports) != 0 || *auditHistory || *backupDir != "" || *backupZip != "" || *saveLocalBackup ||
		*listRecoveries || *verifyRecovery != "" || *exportRecovery != "" || *listRetentionHolds || *historyStorage ||
		*saveRecovery != "" || *compact || *auditHostIndex || *auditHostIndexXML || *rebuildIndex || *rebuildIndexFromXML || *retentionSettings || retentionSettingProvided ||
		protectRequested
	if needsDataDir && *dataDir == "" {
		*dataDir, err = defaultDataDir()
		if err != nil {
			log.Fatal(err)
		}
	}
	if hostHistoryRequested {
		if err := hostHistory.write(ctx, os.Stdout, *dataDir); err != nil {
			log.Fatal(err)
		}
		return
	}
	if protectRequested {
		if err := protect.write(ctx, os.Stdout, *dataDir); err != nil {
			if historyStorageFull(err) {
				log.Fatal(historyWriteSpaceMessage)
			}
			log.Fatal(err)
		}
		return
	}
	if *retentionSettings || retentionSettingProvided {
		var settings retentionSettingsDocument
		if retentionSettingProvided {
			settings, err = updateRetentionSettings(ctx, *dataDir, *setRetentionDays)
		} else {
			settings, err = readRetentionSettings(ctx, *dataDir)
		}
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(settings); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *compact {
		result, err := compactHistory(ctx, *dataDir)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Compactación cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal("No hay espacio suficiente para compactar el historial.")
			}
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *historyStorage {
		store, err := openHistoryReadOnly(ctx, *dataDir)
		if err != nil {
			log.Fatal(err)
		}
		defer store.db.Close()
		storage, err := store.storage(ctx)
		if err != nil {
			log.Fatal(err)
		}
		if err := writeCLIJSON(ctx, os.Stdout, "", storage); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *listRecoveries {
		recovery := browserRecovery{root: filepath.Join(*dataDir, "recuperaciones")}
		document, err := recovery.exportRecoveryIndex(ctx, *recoveryQuery, *recoveryListCSV)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := os.Stdout.Write(document); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *verifyRecovery != "" {
		recovery := browserRecovery{root: filepath.Join(*dataDir, "recuperaciones")}
		limit := webEvidenceIssueLimit
		if backupLimitProvided {
			limit = *backupLimit
		}
		details, err := recovery.verify(ctx, *verifyRecovery, backupVerificationOptions{indexMode: indexMode, issueLimit: limit})
		if err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Verificación cancelada.")
			}
			log.Fatal(err)
		}
		receipt := newBackupVerificationReceipt(details, *verifyRecovery)
		if err := writeCLIJSON(ctx, os.Stdout, *recoveryOut, receipt); err != nil {
			log.Fatal(err)
		}
		if details.HasIssues() {
			os.Exit(1)
		}
		return
	}
	if *exportRecovery != "" {
		recovery := browserRecovery{root: filepath.Join(*dataDir, "recuperaciones")}
		if err := recovery.exportZIP(ctx, *exportRecovery, *recoveryOut); err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Exportación cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal("No hay espacio suficiente para preparar o guardar el ZIP.")
			}
			log.Fatal(err)
		}
		fmt.Printf("Copia exportada en %s.\n", *recoveryOut)
		return
	}
	if *listRetentionHolds {
		store, err := openHistoryReadOnly(ctx, *dataDir)
		if err != nil {
			log.Fatal(err)
		}
		defer store.db.Close()
		document, err := store.exportRetentionHolds(ctx, *retentionHoldQuery, *retentionHoldCSV)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := os.Stdout.Write(document); err != nil {
			log.Fatal(err)
		}
		return
	}
	if profilesRequested {
		if err := profiles.write(ctx, os.Stdout, *dataDir); err != nil {
			log.Fatal(err)
		}
		return
	}
	if retentionRequested {
		if err := retention.write(ctx, os.Stdout, *dataDir); err != nil {
			log.Fatal(err)
		}
		return
	}
	if runsRequested {
		if err := runs.write(ctx, os.Stdout, *dataDir); err != nil {
			log.Fatal(err)
		}
		return
	}
	if evidenceRequested {
		valid, err := evidenceOptions.write(ctx, os.Stdout, *dataDir)
		if err != nil {
			log.Fatal(err)
		}
		if !valid {
			os.Exit(1)
		}
		return
	}
	if queriesRequested {
		if err := queries.write(ctx, os.Stdout, *dataDir); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(imports) != 0 {
		reports, err := importXMLPaths(ctx, *dataDir, imports)
		if err != nil {
			if historyStorageFull(err) {
				log.Fatal(historyWriteSpaceMessage)
			}
			log.Fatal(err)
		}
		if *importJSON {
			document := struct {
				SchemaVersion int                  `json:"schema_version"`
				Reports       []importReceiptEntry `json:"reports"`
			}{SchemaVersion: 1, Reports: make([]importReceiptEntry, 0, len(reports))}
			for _, report := range reports {
				document.Reports = append(document.Reports, importReceiptEntry{ID: report.ID, Source: report.Source})
			}
			if err := json.NewEncoder(os.Stdout).Encode(document); err != nil {
				log.Fatal(err)
			}
		} else {
			for _, report := range reports {
				fmt.Printf("%s  %s\n", report.ID, report.Source)
			}
		}
		return
	}
	if *auditHistory {
		report, err := auditHistoryEvidence(ctx, *dataDir, *auditLimit)
		if err != nil {
			log.Fatal(err)
		}
		if *auditCSV {
			data, err := report.csv()
			if err != nil {
				log.Fatal(err)
			}
			if err := writeCLIExport(ctx, os.Stdout, *auditOut, data); err != nil {
				log.Fatal(err)
			}
		} else if err := writeCLIJSON(ctx, os.Stdout, *auditOut, report); err != nil {
			log.Fatal(err)
		}
		if report.Evidence.HasIssues() {
			os.Exit(1)
		}
		return
	}
	if *auditHostIndex || *auditHostIndexXML {
		report, err := auditHistoryHostIndex(ctx, *dataDir, *auditLimit, *auditHostIndexXML)
		if err != nil {
			log.Fatal(err)
		}
		if err := writeCLIJSON(ctx, os.Stdout, *auditOut, report); err != nil {
			log.Fatal(err)
		}
		if report.HasIssues() {
			os.Exit(1)
		}
		return
	}
	if *rebuildIndex || *rebuildIndexFromXML {
		report, err := rebuildHostIndex(ctx, *dataDir, *rebuildIndexFromXML)
		if err != nil {
			log.Fatal(err)
		}
		if err := writeCLIJSON(ctx, os.Stdout, "", report); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *backupDir != "" {
		details, err := createHistoryBackup(ctx, *dataDir, *backupDir)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Copia cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal("No hay espacio suficiente en el destino para guardar la copia.")
			}
			log.Fatal(err)
		}
		fmt.Printf("Copia guardada en %s.\nSHA-256 %s\n", *backupDir, details.SHA256)
		return
	}
	if *backupZip != "" {
		if err := createHistoryBackupZip(ctx, *dataDir, *backupZip); err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Copia cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal("No hay espacio suficiente en el destino para preparar y guardar la copia ZIP.")
			}
			log.Fatal(err)
		}
		fmt.Printf("Copia guardada en %s.\n", *backupZip)
		return
	}
	if *saveRecovery != "" {
		entry, err := saveRecoveryFromBackup(ctx, *dataDir, *saveRecovery, restoreOptions{
			expectedHash: expectedHash, checkEvidence: *backupEvidence, indexMode: indexMode,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Recuperación cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal(recoveryStorageFullMessage)
			}
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(entry); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *saveLocalBackup {
		entry, err := saveLocalHistoryBackup(ctx, *dataDir)
		if err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Copia cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal(recoveryStorageFullMessage)
			}
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(entry); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *verifyBackup != "" {
		details, err := verifyHistoryBackupWithOptions(ctx, *verifyBackup, backupVerificationOptions{
			expectedHash: expectedHash, checkEvidence: *backupEvidence, temporaryDir: *verifyTempDir,
			indexMode: indexMode, issueLimit: *backupLimit,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Verificación cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal("No hay espacio suficiente en el volumen temporal para verificar la copia ZIP. Usa -verify-temp-dir para elegir otra carpeta.")
			}
			log.Fatal(err)
		}
		if *backupReceipt != "" {
			if err := writeCLIJSON(ctx, os.Stdout, *backupReceipt, newBackupVerificationReceipt(details, "")); err != nil {
				log.Fatal(err)
			}
		}
		if *backupJSON {
			document := struct {
				SchemaVersion int `json:"schema_version"`
				backupVerification
			}{SchemaVersion: 1, backupVerification: details}
			if err := json.NewEncoder(os.Stdout).Encode(document); err != nil {
				log.Fatal(err)
			}
		} else if *backupReceipt == "" {
			fmt.Printf("Copia compatible e íntegra según SQLite.\nSHA-256 %s\nEsquema %d · %d informes · %d ejecuciones · %d perfiles · %s\n",
				details.SHA256, details.HistorySchema, details.Reports, details.Runs, details.Profiles, details.Size())
			if evidence := details.Evidence; evidence != nil {
				fmt.Printf("Evidencias · %d verificadas · %d sin huella registrada · %d modificadas · %d ausentes\n",
					evidence.Verified, evidence.Unrecorded, evidence.Changed, evidence.Missing)
			}
			if check := details.HostIndex; check != nil {
				fmt.Printf("Índice de equipos · %d informes comprobados · %d con diferencias · %d términos ausentes · %d adicionales\n",
					check.ReportsChecked, check.ReportsWithIssues, check.MissingTerms, check.ExtraTerms)
				if proof := check.XML; proof != nil {
					fmt.Printf("XML de referencia · %d verificados · %d sin huella · %d ausentes · %d modificados · %d ilegibles · %d por encima del límite · %d metadatos distintos\n",
						proof.Verified, proof.Unrecorded, proof.Missing, proof.Changed, proof.Invalid, proof.OverLimit, proof.MetadataChanged)
				}
			} else if details.IndexUnavailable {
				fmt.Println("El esquema de la copia es anterior al índice de equipos.")
			}
		}
		if details.HasIssues() {
			os.Exit(1)
		}
		return
	}
	if *restore != "" {
		options := restoreOptions{expectedHash: expectedHash, checkEvidence: *backupEvidence, indexMode: indexMode}
		if err := restoreHistory(ctx, *restore, *dataDir, options); err != nil {
			if errors.Is(err, context.Canceled) {
				log.Fatal("Recuperación cancelada.")
			}
			if historyStorageFull(err) {
				log.Fatal(recoveryStorageFullMessage)
			}
			log.Fatal(err)
		}
		if *restoreOnly {
			fmt.Println("Copia recuperada y guardada sin abrir.")
			return
		}
	}
	if err := run(ctx, *port, *dataDir); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func run(ctx context.Context, port int, dataDir string) error {
	if dataDir == "" {
		var err error
		dataDir, err = defaultDataDir()
		if err != nil {
			return err
		}
	}
	history, err := openHistory(ctx, dataDir)
	if err != nil {
		return err
	}
	defer history.db.Close()

	listener, err := listenLocal(port)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := history.recoverScansOnStartup(ctx); err != nil {
		return fmt.Errorf("recuperar ejecuciones anteriores: %w", err)
	}
	app := newApp(history, listener.Addr().String())
	defer app.scanner.shutdown()
	app.recovery = &browserRecovery{root: filepath.Join(filepath.Dir(history.path), "recuperaciones")}
	defer app.recovery.shutdown()
	server := localHTTPServer(app.handler())
	defer server.Close()
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	fmt.Printf("CyberScanner %s\nAbre este enlace de sesión en tu navegador:\n%s\n\nHistorial: %s\nPulsa Ctrl+C para cerrar.\n", version, app.launchURL(), history.path)

	select {
	case err := <-finished:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
	return nil
}

func listenLocal(port int) (net.Listener, error) {
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("abrir el puerto local (puedes elegir otro con -port): %w", err)
	}
	return listener, nil
}

func localHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func defaultDataDir() (string, error) {
	if runtime.GOOS == "windows" {
		if path := os.Getenv("LOCALAPPDATA"); filepath.IsAbs(path) {
			return filepath.Join(path, "CyberScanner"), nil
		}
	} else if path := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(path) {
		return filepath.Join(path, "cyberscanner"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("localizar la carpeta de datos: %w", err)
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", "Local", "CyberScanner"), nil
	}
	return filepath.Join(home, ".local", "share", "cyberscanner"), nil
}
