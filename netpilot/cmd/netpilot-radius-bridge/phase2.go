package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/radius"
)

// ParseRADRowsToUsers converts tab-separated (username, attribute, op, value) rows
// from FreeRADIUS radcheck and radreply tables into NetPilot db.User records.
func ParseRADRowsToUsers(radcheckTSV, radreplyTSV string) []db.User {
	type userAcc struct {
		u          db.User
		octets     uint64
		gigawords  uint64
		hasDisable bool
	}
	byName := map[string]*userAcc{}
	get := func(name string) *userAcc {
		if a, ok := byName[name]; ok {
			return a
		}
		a := &userAcc{u: db.User{Username: name, Enabled: true}}
		byName[name] = a
		return a
	}

	parseLines := func(raw string, isReply bool) {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimRight(line, "\r")
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, "\t", 4)
			if len(parts) < 4 {
				continue
			}
			user := strings.TrimSpace(parts[0])
			attr := strings.TrimSpace(parts[1])
			val := strings.TrimSpace(parts[3])
			if !validUsername(user) {
				continue
			}
			acc := get(user)
			if !isReply {
				switch attr {
				case "Cleartext-Password":
					acc.u.Password = val
				case "Auth-Type":
					if strings.EqualFold(val, "Reject") {
						acc.hasDisable = true
					}
				case "Expiration":
					if t, err := time.Parse("02 Jan 2006 15:04:05", val); err == nil {
						acc.u.ExpiresAt = t.UTC().Format(time.RFC3339)
					} else if t, err := time.Parse(time.RFC3339, val); err == nil {
						acc.u.ExpiresAt = t.UTC().Format(time.RFC3339)
					}
				}
				continue
			}
			switch attr {
			case "WISPr-Bandwidth-Max-Down":
				if bps, err := strconv.ParseInt(val, 10, 64); err == nil && bps > 0 {
					acc.u.DownloadKbps = int((bps + 999) / 1000)
				}
			case "WISPr-Bandwidth-Max-Up":
				if bps, err := strconv.ParseInt(val, 10, 64); err == nil && bps > 0 {
					acc.u.UploadKbps = int((bps + 999) / 1000)
				}
			case "MikroTik-Rate-Limit", "Mikrotik-Rate-Limit":
				up, down := radius.ParseMikrotikRateLimit(val)
				if up > 0 {
					acc.u.UploadKbps = up
				}
				if down > 0 {
					acc.u.DownloadKbps = down
				}
			case "ChilliSpot-Max-Total-Octets":
				if v, err := strconv.ParseUint(val, 10, 64); err == nil {
					acc.octets = v
				}
			case "ChilliSpot-Max-Total-Gigawords":
				if v, err := strconv.ParseUint(val, 10, 64); err == nil {
					acc.gigawords = v
				}
			case "Filter-Id":
				acc.u.OutgoingIface = val
			}
		}
	}

	parseLines(radcheckTSV, false)
	parseLines(radreplyTSV, true)

	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)

	out := make([]db.User, 0, len(names))
	for _, n := range names {
		acc := byName[n]
		if acc.hasDisable {
			acc.u.Enabled = false
		}
		if total := (acc.gigawords << 32) | acc.octets; total > 0 {
			acc.u.TrafficLimitMB = int64(total / (1024 * 1024))
		}
		out = append(out, acc.u)
	}
	return out
}

func buildTSVQueryArgs(dialect, dbName, host string, port int, user, sql string) ([]string, string, error) {
	switch dialect {
	case "sqlite":
		if strings.TrimSpace(dbName) == "" {
			return nil, "", fmt.Errorf("-db path is required for sqlite")
		}
		return []string{"-bail", "-batch", "-noheader", "-separator", "\t", dbName, sql}, "", nil
	case "mysql":
		args, hint, err := buildSQLArgs(dialect, "", dbName, host, port, user)
		if err != nil {
			return nil, "", err
		}
		out := append([]string{"-N"}, args...)
		out = append(out, "-e", sql)
		return out, hint, nil
	case "postgresql":
		args, hint, err := buildSQLArgs(dialect, "", dbName, host, port, user)
		if err != nil {
			return nil, "", err
		}
		out := append([]string{"-A", "-t", "-F", "\t"}, args...)
		out = append(out, "-c", sql)
		return out, hint, nil
	default:
		return nil, "", fmt.Errorf("unsupported dialect %q", dialect)
	}
}

func runPullCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dialectRaw := fs.String("dialect", "sqlite", "SQL dialect: sqlite, mysql, postgresql")
	dbName := fs.String("db", "", "SQLite file path OR MySQL/PostgreSQL database name")
	host := fs.String("host", "", "Database host (mysql/postgresql)")
	port := fs.Int("port", 0, "Database port (optional)")
	user := fs.String("user", "", "Database user (mysql/postgresql)")
	storePath := fs.String("store", "", "NetPilot JSON store directory (or legacy .db path)")
	upsert := fs.Bool("upsert", false, "Update existing local users instead of skipping them")
	dryRun := fs.Bool("dry-run", false, "Print pulled user count without modifying store")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	dialect, err := NormalizeDialect(*dialectRaw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cliBin, pkgs := findSQLCLI(dialect)
	if cliBin == "" {
		pkgMgr := radius.PkgManager()
		verb := "install"
		if pkgMgr == "apk" {
			verb = "add"
		}
		fmt.Fprintf(stderr, "DB CLI for %s not installed (install via: %s %s %s)\n", dialect, pkgMgr, verb, strings.Join(pkgs, " "))
		return 1
	}

	runQuery := func(q string) (string, error) {
		qArgs, envHint, err := buildTSVQueryArgs(dialect, *dbName, *host, *port, *user, q)
		if err != nil {
			return "", err
		}
		cmd := exec.Command(cliBin, qArgs...)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("%s: %v (%s)", formatCmdDisplay(cliBin, qArgs, envHint), err, strings.TrimSpace(errBuf.String()))
		}
		return outBuf.String(), nil
	}

	rcTSV, err := runQuery("SELECT username, attribute, op, value FROM radcheck ORDER BY username, id;")
	if err != nil {
		fmt.Fprintf(stderr, "query radcheck failed: %v\n", err)
		return 1
	}
	rrTSV, err := runQuery("SELECT username, attribute, op, value FROM radreply ORDER BY username, id;")
	if err != nil {
		fmt.Fprintf(stderr, "query radreply failed: %v\n", err)
		return 1
	}
	users := ParseRADRowsToUsers(rcTSV, rrTSV)
	if *dryRun {
		fmt.Fprintf(stdout, "[dry-run] Would pull %d user(s) from %s (%s).\n", len(users), *dbName, dialect)
		for _, u := range users {
			fmt.Fprintf(stdout, "  %s enabled=%v down=%d up=%d quota_mb=%d out=%q\n",
				u.Username, u.Enabled, u.DownloadKbps, u.UploadKbps, u.TrafficLimitMB, u.OutgoingIface)
		}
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
	fmt.Fprintf(stdout, "Pull complete: created=%d updated=%d skipped=%d\n", created, updated, skipped)
	return 0
}

// BuildReconcileSQL generates safe SQL to close stale open radacct sessions older than maxAge.
func BuildReconcileSQL(dialect string, maxAge time.Duration, cause string) string {
	secs := int64(maxAge.Seconds())
	if secs < 60 {
		secs = 60
	}
	if strings.TrimSpace(cause) == "" {
		cause = "NAS-Reboot"
	}
	qc := SQLQuote(dialect, cause)
	switch dialect {
	case "mysql":
		return fmt.Sprintf(
			"UPDATE radacct SET acctstoptime = UTC_TIMESTAMP(), acctterminatecause = %s WHERE acctstoptime IS NULL AND acctstarttime < UTC_TIMESTAMP() - INTERVAL %d SECOND;\n",
			qc, secs,
		)
	case "postgresql":
		return fmt.Sprintf(
			"UPDATE radacct SET acctstoptime = NOW(), acctterminatecause = %s WHERE acctstoptime IS NULL AND acctstarttime < NOW() - INTERVAL '%d seconds';\n",
			qc, secs,
		)
	default:
		return fmt.Sprintf(
			"UPDATE radacct SET acctstoptime = CAST(strftime('%%s','now') AS INTEGER), acctsessiontime = MAX(0, CAST(strftime('%%s','now') AS INTEGER) - acctstarttime), acctterminatecause = %s WHERE acctstoptime IS NULL AND acctstarttime < CAST(strftime('%%s','now') AS INTEGER) - %d;\n",
			qc, secs,
		)
	}
}

// BuildStaleSessionQuery generates a read-only SELECT query to inspect suspected stale open radacct sessions.
func BuildStaleSessionQuery(dialect string, maxAge time.Duration) string {
	secs := int64(maxAge.Seconds())
	if secs < 60 {
		secs = 60
	}
	switch dialect {
	case "mysql":
		return fmt.Sprintf(
			"SELECT radacctid, username, acctsessionid, nasipaddress, acctstarttime FROM radacct WHERE acctstoptime IS NULL AND acctstarttime < UTC_TIMESTAMP() - INTERVAL %d SECOND ORDER BY acctstarttime;\n",
			secs,
		)
	case "postgresql":
		return fmt.Sprintf(
			"SELECT radacctid, username, acctsessionid, nasipaddress, acctstarttime FROM radacct WHERE acctstoptime IS NULL AND acctstarttime < NOW() - INTERVAL '%d seconds' ORDER BY acctstarttime;\n",
			secs,
		)
	default:
		return fmt.Sprintf(
			"SELECT radacctid, username, acctsessionid, nasipaddress, acctstarttime FROM radacct WHERE acctstoptime IS NULL AND acctstarttime < CAST(strftime('%%s','now') AS INTEGER) - %d ORDER BY acctstarttime;\n",
			secs,
		)
	}
}

func runReconcileCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dialectRaw := fs.String("dialect", "sqlite", "SQL dialect: sqlite, mysql, postgresql")
	dbName := fs.String("db", "", "SQLite file path OR MySQL/PostgreSQL database name")
	host := fs.String("host", "", "Database host (mysql/postgresql)")
	port := fs.Int("port", 0, "Database port (optional)")
	user := fs.String("user", "", "Database user (mysql/postgresql)")
	maxAge := fs.Duration("max-age", 24*time.Hour, "Report open radacct sessions older than this duration")
	cause := fs.String("cause", "NAS-Reboot", "Suggested Acct-Terminate-Cause for manual admin SQL (-dry-run / -print-sql)")
	dryRun := fs.Bool("dry-run", false, "Print suggested manual SQL for the RADIUS admin without querying or modifying DB")
	printSQL := fs.Bool("print-sql", false, "Print suggested manual UPDATE SQL for review without executing it")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	dialect, err := NormalizeDialect(*dialectRaw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *dryRun || *printSQL {
		fmt.Fprintln(stdout, "-- READ-ONLY NOTE: NetPilot never modifies radacct directly. Review and run manually as RADIUS server admin:")
		fmt.Fprint(stdout, BuildReconcileSQL(dialect, *maxAge, *cause))
		return 0
	}
	cliBin, pkgs := findSQLCLI(dialect)
	if cliBin == "" {
		pkgMgr := radius.PkgManager()
		verb := "install"
		if pkgMgr == "apk" {
			verb = "add"
		}
		fmt.Fprintf(stderr, "DB CLI for %s not installed (install via: %s %s %s)\n", dialect, pkgMgr, verb, strings.Join(pkgs, " "))
		fmt.Fprintln(stderr, "Tip: Pass -print-sql to print suggested manual SQL for your RADIUS administrator.")
		return 1
	}
	q := BuildStaleSessionQuery(dialect, *maxAge)
	qArgs, envHint, err := buildTSVQueryArgs(dialect, *dbName, *host, *port, *user, q)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cmd := exec.Command(cliBin, qArgs...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(stderr, "read-only radacct inspection failed (%s): %v\n%s\n", formatCmdDisplay(cliBin, qArgs, envHint), err, strings.TrimSpace(errBuf.String()))
		return 1
	}
	rows := strings.TrimSpace(outBuf.String())
	fmt.Fprintf(stdout, "Read-only radacct inspection (open sessions older than %s in %s/%s):\n", *maxAge, dialect, *dbName)
	if rows == "" {
		fmt.Fprintln(stdout, "  No suspected stale open sessions found.")
		return 0
	}
	lines := strings.Split(rows, "\n")
	fmt.Fprintf(stdout, "  Found %d suspected stale open session(s) (NOT modified):\n", len(lines))
	for _, l := range lines {
		fmt.Fprintf(stdout, "    %s\n", l)
	}
	fmt.Fprintln(stdout, "\nNetPilot does not modify server-side radacct records. Pass -print-sql for suggested SQL to review and run manually as RADIUS server admin.")
	return 0
}
