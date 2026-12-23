package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "dev"

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `netpilot-radius-bridge %s — Companion SQL & Migration Helper for NetPilot + FreeRADIUS

Client-first architecture: NetPilot is a RADIUS Client / NAS and never silently modifies
the user's RADIUS Server. Outside the explicitly approved 'wizard' workflow, every command
is read-only toward the RADIUS Server. Zero external Go dependencies.

Usage:
  netpilot-radius-bridge <command> [options]

Commands:
  doctor             Read-only check of a LOCAL FreeRADIUS directory (never remote), backend modules & radiusd -C
                     Flags: -dir /etc/freeradius3, -backend files|sqlite|mysql|postgresql
  wizard             SOLE sanctioned provisioning workflow (plan-only by default; requires interactive approval or -apply)
                     Flags: -dir /etc/freeradius3, -backend files|sqlite|mysql|postgresql, -store <path>,
                            -secret <str>, -allow-empty-users, -install, -with-optional,
                            -sql-init, -import-users-sql, -replace-managed-attrs, -db <path|name>, -host, -port, -user,
                            -schema-file <path>, -restart-radiusd, -apply
  export             Export NetPilot local users (users.json) to sql, csv, or authorize on stdout ONLY (no file writes)
                     Flags: -format sql|csv|authorize, -dialect sqlite|mysql|postgresql,
                            -store <path>, -include-disabled, -replace-managed-attrs
  import             Import users from CSV into NetPilot's LOCAL store (users.json only)
                     Flags: -format csv, -file <path|->, -store <path>, -upsert, -dry-run
  pull               Read-only SELECT from FreeRADIUS SQL radcheck/radreply into NetPilot's LOCAL users.json
                     Flags: -dialect sqlite|mysql|postgresql, -db <path|name>, -host, -port, -user,
                            -store <path>, -upsert, -dry-run
  reconcile          Read-only report of suspected stale open radacct sessions (never modifies radacct; -print-sql for manual SQL)
                     Flags: -dialect sqlite|mysql|postgresql, -db <path|name>, -host, -port, -user,
                            -max-age 24h, -cause NAS-Reboot, -print-sql
  version            Print version and build platform
  help               Show this help message

Disabled direct-mutation commands (use 'wizard' with explicit review & approval instead):
  sync-files, sql-init, sync

Examples:
  netpilot-radius-bridge doctor -backend sqlite
  netpilot-radius-bridge wizard -dir /etc/freeradius3 -backend files
  netpilot-radius-bridge wizard -dir /etc/freeradius3 -backend files -apply
  netpilot-radius-bridge export -format sql -dialect postgresql > /tmp/netpilot-users.sql
  netpilot-radius-bridge import -file /tmp/users.csv -upsert -dry-run
  netpilot-radius-bridge reconcile -dialect sqlite -db /etc/freeradius3/radius.db -print-sql
`, version)
}

func dispatch(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch cmd {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "netpilot-radius-bridge %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return 0
	case "doctor", "check":
		return runDoctorCmd(rest, stdout, stderr)
	case "wizard":
		return runWizardCmd(rest, stdin, stdout, stderr)
	case "sync-files", "sync-config":
		return runSyncFilesCmd(rest, stdout, stderr)
	case "sql-init", "init-sql", "schema":
		return runSQLInitCmd(rest, stdout, stderr)
	case "export":
		return runExportCmd(rest, stdout, stderr)
	case "import":
		return runImportCmd(rest, stdin, stdout, stderr)
	case "sync":
		return runSyncCmd(rest, stdout, stderr)
	case "pull":
		return runPullCmd(rest, stdout, stderr)
	case "reconcile":
		return runReconcileCmd(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "Unknown command: %s\nRun 'netpilot-radius-bridge help' for usage.\n", args[0])
		return 2
	}
}

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
