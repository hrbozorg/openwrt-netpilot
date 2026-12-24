package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"netpilot/internal/db"
	"netpilot/internal/radius"
	"netpilot/internal/uci"
)

var (
	doctorExecFn     = func(name string, args ...string) ([]byte, error) { return exec.Command(name, args...).CombinedOutput() }
	doctorLookPathFn = exec.LookPath
)

func resolveStorePath(override string) string {
	if p := strings.TrimSpace(override); p != "" {
		return p
	}
	return uci.Load("netpilot").DBPath
}

// loadUsersFailClosed refuses to silently substitute an empty user list when the store
// directory or users.json is missing, unreadable, or corrupt. An empty user list is only
// returned when users.json genuinely contains [] or when allowEmpty is explicitly set
// for a missing store/file (corrupt/unreadable files ALWAYS fail).
func loadUsersFailClosed(storePath string, allowEmpty bool) ([]db.User, error) {
	resolved := resolveStorePath(storePath)
	dir := db.ResolveStoreDir(resolved)
	fi, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			if allowEmpty {
				return nil, nil
			}
			return nil, fmt.Errorf("store directory not found: %s (pass -allow-empty-users to intentionally sync zero users)", dir)
		}
		return nil, fmt.Errorf("stat store directory %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("store path is not a directory: %s", dir)
	}
	usersPath := filepath.Join(dir, "users.json")
	if _, err := os.Stat(usersPath); err != nil {
		if os.IsNotExist(err) {
			if allowEmpty {
				return nil, nil
			}
			return nil, fmt.Errorf("users.json not found in %s (pass -allow-empty-users to intentionally sync zero users)", dir)
		}
		return nil, fmt.Errorf("stat %s: %w", usersPath, err)
	}
	store, err := db.Open(resolved)
	if err != nil {
		return nil, fmt.Errorf("open store %s: %w", dir, err)
	}
	defer store.Close()
	users, err := store.ListUsers()
	if err != nil {
		return nil, fmt.Errorf("list users from %s: %w", dir, err)
	}
	return users, nil
}

func findSQLCLI(dialect string) (string, []string) {
	switch dialect {
	case "sqlite":
		if p, err := exec.LookPath("sqlite3"); err == nil {
			return p, nil
		}
		return "", []string{"sqlite3-cli"}
	case "mysql":
		for _, bin := range []string{"mariadb", "mysql"} {
			if p, err := exec.LookPath(bin); err == nil {
				return p, nil
			}
		}
		return "", []string{"mariadb-client"}
	case "postgresql":
		if p, err := exec.LookPath("psql"); err == nil {
			return p, nil
		}
		return "", []string{"postgresql-cli"}
	default:
		return "", nil
	}
}

func buildSQLArgs(dialect, cliBin, dbName, host string, port int, user string) (args []string, envHint string, err error) {
	switch dialect {
	case "sqlite":
		if strings.TrimSpace(dbName) == "" {
			return nil, "", fmt.Errorf("-db path is required for sqlite (e.g. -db /etc/freeradius3/radius.db)")
		}
		// -bail stops immediately on the first SQL error so a failed transaction never reaches COMMIT.
		// -batch ensures non-interactive execution.
		return []string{"-bail", "-batch", dbName}, "", nil
	case "mysql":
		if strings.TrimSpace(dbName) == "" {
			return nil, "", fmt.Errorf("-db database name is required for mysql")
		}
		// --batch ensures non-interactive output; never pass -f/--force so execution stops at the first error.
		args = append(args, "--batch")
		if host != "" {
			args = append(args, "-h", host)
		}
		if port > 0 {
			args = append(args, "-P", strconv.Itoa(port))
		}
		if user != "" {
			args = append(args, "-u", user)
		}
		args = append(args, dbName)
		return args, "MYSQL_PWD", nil
	case "postgresql":
		if strings.TrimSpace(dbName) == "" {
			return nil, "", fmt.Errorf("-db database name is required for postgresql")
		}
		// -X ignores user psqlrc, -w avoids password prompts, ON_ERROR_STOP=1 aborts on first error.
		args = append(args, "-X", "-w", "-v", "ON_ERROR_STOP=1")
		if host != "" {
			args = append(args, "-h", host)
		}
		if port > 0 {
			args = append(args, "-p", strconv.Itoa(port))
		}
		if user != "" {
			args = append(args, "-U", user)
		}
		args = append(args, "-d", dbName)
		return args, "PGPASSWORD", nil
	default:
		return nil, "", fmt.Errorf("unsupported dialect %q", dialect)
	}
}

func formatCmdDisplay(bin string, args []string, envHint string) string {
	parts := append([]string{bin}, args...)
	line := strings.Join(parts, " ")
	if envHint != "" {
		return envHint + "=*** " + line
	}
	return line
}

func runDoctorCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	radDir := fs.String("dir", "/etc/freeradius3", "FreeRADIUS configuration directory")
	backend := fs.String("backend", "files", "Target FreeRADIUS backend: files, sqlite, mysql, postgresql")
	fixDict := fs.Bool("fix-dict", false, "REMOVED: doctor is read-only; use wizard for approved dictionary changes")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *fixDict {
		fmt.Fprintln(stderr, "doctor is strictly read-only; -fix-dict is not permitted.")
		fmt.Fprintln(stderr, "Preview dictionary changes with: netpilot-radius-bridge wizard -dir <path> -backend <backend>")
		fmt.Fprintln(stderr, "Apply only after reviewing and approving the plan (interactively or with -apply).")
		return 2
	}

	normBackend, err := NormalizeBackend(*backend)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintf(stdout, "netpilot-radius-bridge %s — Local Read-Only Check (dir=%s backend=%s)\n", version, *radDir, normBackend)
	fmt.Fprintf(stdout, "Note: Inspecting %s checks a LOCAL FreeRADIUS directory only, not a remote RADIUS server.\n", *radDir)
	fmt.Fprintf(stdout, "Package manager: %s\n\n", radius.PkgManager())

	deps, err := ResolveBridgeDependencies(normBackend, *radDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintln(stdout, "Packages & Tools:")
	for _, c := range deps {
		st := "MISSING"
		if c.Installed {
			st = "OK"
		}
		req := "opt"
		if c.Required {
			req = "req"
		}
		line := fmt.Sprintf("  [%-7s] (%s) %s — %s", st, req, c.Name, c.Note)
		if c.Detail != "" {
			line += " (" + c.Detail + ")"
		}
		fmt.Fprintln(stdout, line)
	}

	dictBytes, dictExists, _, dictErr := readFileIfExists(filepath.Join(*radDir, "dictionary"))
	fmt.Fprintln(stdout, "\nDictionary (read-only):")
	if dictErr != nil {
		fmt.Fprintf(stdout, "  [WARN   ] unable to read %s/dictionary: %v\n", *radDir, dictErr)
	} else {
		dictStr := string(dictBytes)
		for _, attr := range []struct {
			key  string
			desc string
		}{
			{"ChilliSpot-Max-Total-Gigawords", "64-bit >4 GiB quota support"},
			{"Delegated-IPv6-Prefix", "RFC 4818 (required by OpenWrt 25.12 stock SQL queries.conf)"},
		} {
			if dictExists && strings.Contains(dictStr, attr.key) {
				fmt.Fprintf(stdout, "  [OK     ] %s — %s\n", attr.key, attr.desc)
			} else {
				fmt.Fprintf(stdout, "  [MISSING] %s — %s (add manually or preview via: netpilot-radius-bridge wizard -dir %s)\n", attr.key, attr.desc, *radDir)
			}
		}
	}

	if radBin, err := doctorLookPathFn("radiusd"); err == nil {
		fmt.Fprintln(stdout, "\nFreeRADIUS Config:")
		out, err := doctorExecFn(radBin, "-d", *radDir, "-C")
		if err != nil {
			if strings.TrimSpace(string(out)) == "" {
				dbg, _ := doctorExecFn(radBin, "-d", *radDir, "-XC")
				lines := strings.Split(strings.TrimSpace(string(dbg)), "\n")
				if len(lines) > 10 {
					lines = lines[len(lines)-10:]
				}
				out = []byte(strings.Join(lines, "\n"))
			}
			fmt.Fprintf(stdout, "  [ERROR  ] radiusd -d %s -C failed:\n%s\n", *radDir, strings.TrimSpace(string(out)))
			return 1
		}
		fmt.Fprintf(stdout, "  [OK     ] radiusd -d %s -C passed\n", *radDir)
	}

	checkAcctUnique(*radDir, stdout)
	return 0
}

func checkAcctUnique(radDir string, w io.Writer) {
	siteBytes, err := os.ReadFile(filepath.Join(radDir, "sites-enabled", "default"))
	if err != nil {
		return
	}
	hasSQL := false
	if _, stErr := os.Stat(filepath.Join(radDir, "mods-enabled", "sql")); stErr == nil {
		hasSQL = true
	}
	found := false
	for _, line := range strings.Split(string(siteBytes), "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		if i := strings.IndexByte(tr, '#'); i >= 0 {
			tr = strings.TrimSpace(tr[:i])
		}
		if strings.Contains(tr, "acct_unique") || strings.Contains(tr, "Acct-Unique-Session-Id") {
			found = true
			break
		}
	}
	fmt.Fprintln(w, "\nSQL Accounting:")
	if found {
		fmt.Fprintln(w, "  [OK     ] acct_unique enabled in sites-enabled/default (prevents radacct.acctuniqueid collisions)")
	} else if hasSQL {
		fmt.Fprintln(w, "  [WARN   ] acct_unique not enabled in sites-enabled/default — radacct.acctuniqueid will be '' and concurrent sessions can collide on the UNIQUE index.")
		fmt.Fprintln(w, "             Add 'acct_unique' in preacct{} or accounting{} (with policy.d/accounting) for multi-session SQL accounting.")
	} else {
		fmt.Fprintln(w, "  [INFO   ] mods-enabled/sql not active; enable 'acct_unique' when configuring SQL accounting for multiple concurrent sessions.")
	}
}

func runSQLInitCmd(args []string, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "Direct 'sql-init' is disabled to protect RADIUS Server ownership.")
	fmt.Fprintln(stderr, "NetPilot does not modify FreeRADIUS SQL schemas outside the explicitly approved Wizard.")
	fmt.Fprintln(stderr, "Preview first: netpilot-radius-bridge wizard -backend <sqlite|mysql|postgresql> -sql-init -db <path|name>")
	fmt.Fprintln(stderr, "Apply only after reviewing and approving the plan (interactively or with -apply).")
	return 1
}

func runExportCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "sql", "Export format: sql, csv, authorize (writes to stdout only)")
	dialectRaw := fs.String("dialect", "sqlite", "SQL dialect (for -format sql): sqlite, mysql, postgresql")
	storePath := fs.String("store", "", "NetPilot JSON store directory (or legacy .db path)")
	includeDisabled := fs.Bool("include-disabled", false, "Include disabled users (Auth-Type := Reject in SQL/authorize)")
	replace := fs.Bool("replace-managed-attrs", false, "Emit DELETE ONLY for NetPilot-managed attributes (never deletes custom admin attributes)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	store, err := db.Open(resolveStorePath(*storePath))
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer store.Close()
	users, err := store.ListUsers()
	if err != nil {
		fmt.Fprintf(stderr, "list users: %v\n", err)
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "sql":
		dialect, err := NormalizeDialect(*dialectRaw)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		sqlText, _ := GenerateUserSQL(users, dialect, *includeDisabled, *replace)
		if _, err := io.WriteString(stdout, sqlText); err != nil {
			fmt.Fprintf(stderr, "write sql: %v\n", err)
			return 1
		}
		return 0
	case "authorize", "files":
		txt, _ := GenerateAuthorizeFile(users, *includeDisabled)
		if _, err := io.WriteString(stdout, txt); err != nil {
			fmt.Fprintf(stderr, "write authorize: %v\n", err)
			return 1
		}
		return 0
	case "csv":
		if _, err := ExportUsersCSV(stdout, users, *includeDisabled); err != nil {
			fmt.Fprintf(stderr, "write csv: %v\n", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "unsupported format %q (choose: sql, csv, authorize)\n", *format)
		return 2
	}
}

func runImportCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "csv", "Import format: csv")
	inFile := fs.String("file", "-", "Input file path ('-' for stdin)")
	storePath := fs.String("store", "", "NetPilot JSON store directory (or legacy .db path)")
	upsert := fs.Bool("upsert", false, "Update existing users instead of skipping them")
	dryRun := fs.Bool("dry-run", false, "Validate input and report summary without modifying store")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if strings.ToLower(strings.TrimSpace(*format)) != "csv" {
		fmt.Fprintf(stderr, "unsupported import format %q (currently supported: csv)\n", *format)
		return 2
	}

	var reader io.Reader = stdin
	if *inFile != "-" && strings.TrimSpace(*inFile) != "" {
		f, err := os.Open(*inFile)
		if err != nil {
			fmt.Fprintf(stderr, "open %s: %v\n", *inFile, err)
			return 1
		}
		defer f.Close()
		reader = f
	}
	users, err := ParseUsersCSV(reader)
	if err != nil {
		fmt.Fprintf(stderr, "parse csv: %v\n", err)
		return 1
	}
	if *dryRun {
		fmt.Fprintf(stdout, "[dry-run] Validated %d user(s) from %s (upsert=%v).\n", len(users), *inFile, *upsert)
		return 0
	}

	store, err := db.Open(resolveStorePath(*storePath))
	if err != nil {
		fmt.Fprintf(stderr, "open store: %v\n", err)
		return 1
	}
	defer store.Close()

	created, updated, skipped := 0, 0, 0
	for _, u := range users {
		existing, gErr := store.GetUserByUsername(u.Username)
		if gErr == nil && existing != nil {
			if !*upsert {
				skipped++
				continue
			}
			u.ID = existing.ID
			u.TrafficUsedMB = existing.TrafficUsedMB
			u.ExpireType = existing.ExpireType
			u.ExpireValue = existing.ExpireValue
			u.ExpireCalendar = existing.ExpireCalendar
			u.ExpireDate = existing.ExpireDate
			u.SharedUsers = existing.SharedUsers
			if err := store.UpdateUser(&u); err != nil {
				fmt.Fprintf(stderr, "update %s: %v\n", u.Username, err)
				return 1
			}
			updated++
			continue
		}
		if err := store.CreateUser(&u); err != nil {
			fmt.Fprintf(stderr, "create %s: %v\n", u.Username, err)
			return 1
		}
		created++
	}
	fmt.Fprintf(stdout, "Import complete: created=%d updated=%d skipped=%d\n", created, updated, skipped)
	return 0
}

func runSyncCmd(args []string, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "Direct 'sync' (and background SQL synchronization) is disabled to protect RADIUS Server ownership.")
	fmt.Fprintln(stderr, "The RADIUS Server remains authoritative for its own user database and policies.")
	fmt.Fprintln(stderr, "To review SQL statements without modifying the server: netpilot-radius-bridge export -format sql -dialect <sqlite|mysql|postgresql>")
	fmt.Fprintln(stderr, "For a one-time, previewed, explicitly approved import: netpilot-radius-bridge wizard -backend <dialect> -import-users-sql -db <path|name>")
	return 1
}

func runSyncFilesCmd(args []string, stdout, stderr io.Writer) int {
	fmt.Fprintln(stderr, "Direct 'sync-files' is disabled to protect RADIUS Server ownership.")
	fmt.Fprintln(stderr, "Server configuration changes are allowed ONLY through the explicitly approved Wizard:")
	fmt.Fprintln(stderr, "  Preview: netpilot-radius-bridge wizard -dir <path> -backend <files|sqlite|mysql|postgresql>")
	fmt.Fprintln(stderr, "  Apply:   approve interactively, or re-run with -apply after reviewing the plan.")
	return 1
}

func isInteractiveTTY(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func runWizardCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("wizard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	radDir := fs.String("dir", "/etc/freeradius3", "FreeRADIUS configuration directory")
	backend := fs.String("backend", "files", "Target FreeRADIUS backend: files, sqlite, mysql, postgresql")
	storePath := fs.String("store", "", "NetPilot JSON store directory (or legacy .db path)")
	secret := fs.String("secret", "", "Shared secret override (defaults to UCI netpilot.main.radius_secret)")
	allowEmpty := fs.Bool("allow-empty-users", false, "Explicitly permit planning/applying zero users when store/users.json does not exist")
	install := fs.Bool("install", false, "Include missing FreeRADIUS packages required for -backend via apk/opkg")
	withOptional := fs.Bool("with-optional", false, "Also include optional FreeRADIUS modules (chap, mschap, expiration)")
	sqlInit := fs.Bool("sql-init", false, "Include one-time FreeRADIUS SQL schema initialization in plan")
	importUsersSQL := fs.Bool("import-users-sql", false, "Include one-time non-destructive import of local users into SQL radcheck/radreply")
	replaceManagedAttrs := fs.Bool("replace-managed-attrs", false, "Explicitly replace ONLY NetPilot-managed attrs for colliding SQL users (custom admin attrs preserved)")
	includeDisabled := fs.Bool("include-disabled", true, "Include disabled users as Auth-Type := Reject when using -import-users-sql")
	dbName := fs.String("db", "", "SQLite file path OR MySQL/PostgreSQL database name (for -sql-init / -import-users-sql)")
	host := fs.String("host", "", "Database host (mysql/postgresql)")
	port := fs.Int("port", 0, "Database port (optional)")
	user := fs.String("user", "", "Database user (mysql/postgresql)")
	schemaFile := fs.String("schema-file", "", "Explicit schema.sql path (for -sql-init)")
	restartRadius := fs.Bool("restart-radiusd", false, "Restart /etc/init.d/radiusd after validation")
	apply := fs.Bool("apply", false, "Explicitly approve and execute the displayed plan (required in non-interactive mode)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	normBackend, err := NormalizeBackend(*backend)
	if err != nil {
		fmt.Fprintf(stderr, "wizard aborted: %v\n", err)
		return 2
	}
	users, err := loadUsersFailClosed(*storePath, *allowEmpty)
	if err != nil {
		fmt.Fprintf(stderr, "wizard aborted (no packages installed, config untouched): %v\n", err)
		return 1
	}

	opts := WizardOptions{
		RadDir:              *radDir,
		Backend:             normBackend,
		InstallMissing:      *install,
		InstallOptional:     *withOptional,
		RestartRadiusd:      *restartRadius,
		Apply:               false,
		Users:               users,
		SQLInit:             *sqlInit,
		ImportUsersSQL:      *importUsersSQL,
		ReplaceManagedAttrs: *replaceManagedAttrs,
		IncludeDisabled:     *includeDisabled,
		DBName:              *dbName,
		Host:                *host,
		Port:                *port,
		User:                *user,
		SchemaFile:          *schemaFile,
	}

	// Phase 1: Always generate and display read-only plan BEFORE mutating anything.
	plan, err := BuildWizardPlan(opts)
	if err != nil {
		fmt.Fprintf(stderr, "wizard planning failed (no changes made): %v\n", err)
		return 1
	}
	FormatWizardPlan(stdout, plan)

	approved := *apply
	if !approved {
		if isInteractiveTTY(stdin) {
			fmt.Fprint(stdout, "\nApply this plan? [y/N]: ")
			line, _ := bufio.NewReader(stdin).ReadString('\n')
			ans := strings.ToLower(strings.TrimSpace(line))
			if ans == "y" || ans == "yes" {
				approved = true
			} else {
				fmt.Fprintln(stdout, "Declined. No files, packages, databases, or services were modified.")
				return 0
			}
		} else {
			fmt.Fprintln(stdout, "\nPlan-only mode (no approval given). No changes were made.")
			fmt.Fprintln(stdout, "Re-run interactively to confirm, or pass -apply to explicitly approve this plan.")
			return 0
		}
	}

	cfg := uci.Load("netpilot")
	sec := *secret
	if sec == "" {
		sec = cfg.RadiusSecret
	}
	validSec, err := ValidateProvisioningSecret(sec)
	if err != nil {
		fmt.Fprintf(stderr, "wizard aborted (no packages installed, config untouched): %v\n", err)
		return 1
	}
	opts.Secret = validSec
	opts.Apply = approved

	rep := RunWizard(opts)
	for _, msg := range rep.Messages {
		fmt.Fprintln(stdout, msg)
	}
	for _, rb := range rep.RollbackErrors {
		fmt.Fprintf(stderr, "rollback note: %s\n", rb)
	}
	if !rep.Success {
		return 1
	}
	return 0
}
