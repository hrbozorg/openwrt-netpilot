package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/radius"
)

const (
	// MinProvisioningSecretLen enforces a minimum shared-secret length when provisioning FreeRADIUS.
	MinProvisioningSecretLen = 16
	insecureDefaultSecret    = "netpilot-secret"
)

// BridgeDep describes a single FreeRADIUS server / backend dependency inspected by netpilot-radius-bridge.
// NetPilot Core packages (tc-tiny, acme*, nftables, luci-base) are intentionally excluded.
type BridgeDep struct {
	Name      string `json:"name"`
	Category  string `json:"category"` // server, module, sql-driver, cli-tool, optional
	Backend   string `json:"backend"`  // all, files, sqlite, mysql, postgresql
	Required  bool   `json:"required"`
	Installed bool   `json:"installed"`
	Detail    string `json:"detail,omitempty"`
	Note      string `json:"note"`
}

// PlannedAction describes a single proposed change in the read-only Wizard plan.
type PlannedAction struct {
	Kind       string `json:"kind"`   // package, file, dictionary, sql-schema, sql-users, service
	Target     string `json:"target"` // package name, file path, DB target, or service name
	Operation  string `json:"op"`     // install, create, update, append, init, import, restart
	Reason     string `json:"reason"`
	Reversible bool   `json:"reversible"`
}

// WizardPlan is the read-only preview generated before any FreeRADIUS modification occurs.
type WizardPlan struct {
	Backend      string          `json:"backend"`
	RadDir       string          `json:"rad_dir"`
	UserCount    int             `json:"user_count"`
	Dependencies []BridgeDep     `json:"dependencies"`
	Actions      []PlannedAction `json:"actions"`
	Conflicts    []string        `json:"conflicts,omitempty"`
	Warnings     []string        `json:"warnings,omitempty"`
}

// JournalEntry tracks one applied step during Wizard execution for rollback and auditability.
type JournalEntry struct {
	Step       string `json:"step"`
	Target     string `json:"target"`
	Status     string `json:"status"` // ok, failed, partial, unknown, skipped, rolled_back, rollback_failed, irreversible
	Detail     string `json:"detail,omitempty"`
	Reversible bool   `json:"reversible"`
}

// WizardOptions configures the explicitly invoked FreeRADIUS provisioning Wizard.
// Apply MUST be true for any filesystem, package, SQL, or service mutation to occur.
type WizardOptions struct {
	RadDir          string
	Backend         string // files, sqlite, mysql, postgresql
	InstallMissing  bool
	InstallOptional bool
	RestartRadiusd  bool
	Apply           bool
	Secret          string
	Users           []db.User

	// Optional explicit SQL provisioning actions (only executed inside approved Wizard).
	SQLInit             bool
	ImportUsersSQL      bool
	ReplaceManagedAttrs bool // Opt-in: replace ONLY NetPilot-managed attrs on colliding SQL users (default: false = skip colliding users)
	IncludeDisabled     bool
	DBName              string
	Host                string
	Port                int
	User                string
	SchemaFile          string

	// Test seams (nil defaults to real OS exec).
	ExecFn      func(name string, args ...string) ([]byte, error)
	ExecStdinFn func(name string, args []string, stdin string) ([]byte, error)
	LookPathFn  func(file string) (string, error)
}

// SQLUserConflict describes an existing RADIUS SQL user colliding with a NetPilot local user.
type SQLUserConflict struct {
	Username       string   `json:"username"`
	RadCheckAttrs  []string `json:"radcheck_attrs,omitempty"`
	RadReplyAttrs  []string `json:"radreply_attrs,omitempty"`
	HasCustomAttrs bool     `json:"has_custom_attrs"`
}

// WizardReport reports read-only plan output or transactional apply/rollback outcomes.
type WizardReport struct {
	Backend           string         `json:"backend"`
	Applied           bool           `json:"applied"`
	Success           bool           `json:"success"`
	ConfigFixed       bool           `json:"config_fixed"`
	ValidationOK      bool           `json:"validation_ok"`
	ValidationSkipped bool           `json:"validation_skipped"`
	ValidationStatus  string         `json:"validation_status,omitempty"` // passed, failed, skipped
	PackageStatus     string         `json:"package_status,omitempty"`    // not_needed, ok, partial, failed_no_observed_changes, unknown
	SQLInitStatus     string         `json:"sql_init_status,omitempty"`   // ok, partial
	SQLUsersStatus    string         `json:"sql_users_status,omitempty"`  // ok, confirmed_rollback, confirmed_no_writes, partial, unknown
	SQLStatus         string         `json:"sql_status,omitempty"`        // conservative aggregate; never implies schema rollback when SQLInit ran
	ServiceReady      bool           `json:"service_ready"`
	FilesRolledBack   bool           `json:"files_rolled_back"`
	FullRollback      bool           `json:"full_rollback"`
	RolledBack        bool           `json:"rolled_back"` // true ONLY when FullRollback is true
	IrreversibleOps   []string       `json:"irreversible_ops,omitempty"`
	UncertainOps      []string       `json:"uncertain_ops,omitempty"`
	BackupDir         string         `json:"backup_dir,omitempty"`
	Dependencies      []BridgeDep    `json:"dependencies"`
	Plan              *WizardPlan    `json:"plan,omitempty"`
	Journal           []JournalEntry `json:"journal,omitempty"`
	RollbackErrors    []string       `json:"rollback_errors,omitempty"`
	Messages          []string       `json:"messages"`
}

type fileBackup struct {
	origPath     string
	backupPath   string
	existed      bool
	preserveOnly bool
	isSymlink    bool
	linkTarget   string
	resolvedPath string
	perm         os.FileMode
	meta         fileMeta
}

type fileObjectState struct {
	exists       bool
	isSymlink    bool
	linkTarget   string
	resolvedPath string
	data         []byte
	meta         fileMeta
}

type sqlImportResult struct {
	Imported int
	Skipped  int
	Outcome  string // ok, confirmed_rollback, confirmed_no_writes, partial, unknown
	Engine   string
	Err      error
}

const (
	beginMarker = "# BEGIN NETPILOT (managed - do not edit this block)"
	endMarker   = "# END NETPILOT"
	siteHeader  = "# Managed by netpilot - delete this header to keep custom FreeRADIUS site"
)

func (o WizardOptions) execCmd(name string, args ...string) ([]byte, error) {
	if o.ExecFn != nil {
		return o.ExecFn(name, args...)
	}
	return exec.Command(name, args...).CombinedOutput()
}

func (o WizardOptions) execStdin(name string, args []string, stdin string) ([]byte, error) {
	if o.ExecStdinFn != nil {
		return o.ExecStdinFn(name, args, stdin)
	}
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

func (o WizardOptions) lookPath(file string) (string, error) {
	if o.LookPathFn != nil {
		return o.LookPathFn(file)
	}
	return exec.LookPath(file)
}

// ValidateProvisioningSecret rejects empty, known-default, short, or FreeRADIUS-unsafe shared secrets.
// Secrets are NEVER silently modified and error messages NEVER echo the secret value.
func ValidateProvisioningSecret(secret string) (string, error) {
	if secret == "" {
		return "", fmt.Errorf("shared secret is required (empty secret rejected); run 'netpilot secret -apply' or pass -secret")
	}
	if strings.ContainsAny(secret, "\r\n\t \"\\#") {
		return "", fmt.Errorf("shared secret contains characters unsafe for FreeRADIUS clients.conf (whitespace, quotes, backslash, or '#')")
	}
	if strings.EqualFold(secret, insecureDefaultSecret) {
		return "", fmt.Errorf("refusing insecure default shared secret; run 'netpilot secret -apply' to generate a random secret")
	}
	if len(secret) < MinProvisioningSecretLen {
		return "", fmt.Errorf("shared secret too short (minimum %d characters)", MinProvisioningSecretLen)
	}
	return secret, nil
}

// NormalizeBackend canonicalizes a FreeRADIUS backend name for dependency resolution.
func NormalizeBackend(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "files", "file":
		return "files", nil
	case "sqlite", "sqlite3":
		return "sqlite", nil
	case "mysql", "mariadb":
		return "mysql", nil
	case "postgresql", "postgres", "pgsql":
		return "postgresql", nil
	default:
		return "", fmt.Errorf("unsupported backend %q (choose: files, sqlite, mysql, postgresql)", raw)
	}
}

func checkDepPresent(bin string, alts []string, lookPath func(string) (string, error)) (bool, string) {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	if bin != "" {
		if p, err := lookPath(bin); err == nil {
			return true, p
		}
	}
	for _, alt := range alts {
		if _, err := os.Stat(alt); err == nil {
			return true, alt
		}
	}
	return false, ""
}

// ResolveBridgeDependencies returns ONLY FreeRADIUS server and selected-backend dependencies.
// It never includes NetPilot Core runtime packages (tc-tiny, acme*, nftables, luci-base).
func ResolveBridgeDependencies(backendRaw, radDir string) ([]BridgeDep, error) {
	return resolveBridgeDependenciesWith(backendRaw, radDir, exec.LookPath)
}

func resolveBridgeDependenciesWith(backendRaw, radDir string, lookPath func(string) (string, error)) ([]BridgeDep, error) {
	backend, err := NormalizeBackend(backendRaw)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(radDir) == "" {
		radDir = "/etc/freeradius3"
	}
	type depSpec struct {
		name     string
		category string
		backend  string
		required bool
		bin      string
		alts     []string
		note     string
	}
	specs := []depSpec{
		{"freeradius3", "server", "all", true, "radiusd", nil, "FreeRADIUS daemon"},
		{"freeradius3-mod-pap", "module", "all", true, "", []string{"/usr/lib/freeradius3/rlm_pap.so", filepath.Join(radDir, "mods-enabled", "pap")}, "PAP authentication module"},
		{"freeradius3-mod-files", "module", "files", backend == "files", "", []string{"/usr/lib/freeradius3/rlm_files.so", filepath.Join(radDir, "mods-enabled", "files")}, "Local authorize file module"},
	}
	switch backend {
	case "sqlite":
		specs = append(specs,
			depSpec{"freeradius3-mod-sql", "sql-driver", "sqlite", true, "", []string{"/usr/lib/freeradius3/rlm_sql.so"}, "Core SQL module"},
			depSpec{"freeradius3-mod-sql-sqlite", "sql-driver", "sqlite", true, "", []string{"/usr/lib/freeradius3/rlm_sql_sqlite.so"}, "SQLite SQL driver"},
			depSpec{"freeradius3-mod-expr", "module", "sqlite", true, "", []string{filepath.Join(radDir, "mods-enabled", "expr"), "/usr/lib/freeradius3/rlm_expr.so"}, "Required by stock queries.conf (%{tolower:...})"},
			depSpec{"sqlite3-cli", "cli-tool", "sqlite", true, "sqlite3", nil, "CLI tool for SQLite schema/sync"},
		)
	case "mysql":
		specs = append(specs,
			depSpec{"freeradius3-mod-sql", "sql-driver", "mysql", true, "", []string{"/usr/lib/freeradius3/rlm_sql.so"}, "Core SQL module"},
			depSpec{"freeradius3-mod-sql-mysql", "sql-driver", "mysql", true, "", []string{"/usr/lib/freeradius3/rlm_sql_mysql.so"}, "MySQL/MariaDB SQL driver"},
			depSpec{"freeradius3-mod-expr", "module", "mysql", true, "", []string{filepath.Join(radDir, "mods-enabled", "expr"), "/usr/lib/freeradius3/rlm_expr.so"}, "Required by stock queries.conf (%{tolower:...})"},
			depSpec{"mariadb-client", "cli-tool", "mysql", true, "mariadb", []string{"/usr/bin/mysql"}, "CLI tool for MySQL/MariaDB schema/sync"},
		)
	case "postgresql":
		specs = append(specs,
			depSpec{"freeradius3-mod-sql", "sql-driver", "postgresql", true, "", []string{"/usr/lib/freeradius3/rlm_sql.so"}, "Core SQL module"},
			depSpec{"freeradius3-mod-sql-postgresql", "sql-driver", "postgresql", true, "", []string{"/usr/lib/freeradius3/rlm_sql_postgresql.so"}, "PostgreSQL SQL driver"},
			depSpec{"freeradius3-mod-expr", "module", "postgresql", true, "", []string{filepath.Join(radDir, "mods-enabled", "expr"), "/usr/lib/freeradius3/rlm_expr.so"}, "Required by stock queries.conf (%{tolower:...})"},
			depSpec{"postgresql-cli", "cli-tool", "postgresql", true, "psql", nil, "CLI tool for PostgreSQL schema/sync"},
		)
	}
	specs = append(specs,
		depSpec{"freeradius3-mod-expiration", "optional", "all", false, "", []string{"/usr/lib/freeradius3/rlm_expiration.so", filepath.Join(radDir, "mods-enabled", "expiration")}, "Optional Expiration check attribute"},
		depSpec{"freeradius3-mod-chap", "optional", "all", false, "", []string{"/usr/lib/freeradius3/rlm_chap.so", filepath.Join(radDir, "mods-enabled", "chap")}, "Optional CHAP authentication module"},
		depSpec{"freeradius3-mod-mschap", "optional", "all", false, "", []string{"/usr/lib/freeradius3/rlm_mschap.so", filepath.Join(radDir, "mods-enabled", "mschap")}, "Optional MS-CHAP authentication module"},
	)

	out := make([]BridgeDep, 0, len(specs))
	for _, sp := range specs {
		ok, detail := checkDepPresent(sp.bin, sp.alts, lookPath)
		out = append(out, BridgeDep{
			Name:      sp.name,
			Category:  sp.category,
			Backend:   sp.backend,
			Required:  sp.required,
			Installed: ok,
			Detail:    detail,
			Note:      sp.note,
		})
	}
	return out, nil
}

func sanitizeRadiusValue(s string) string {
	s = strings.NewReplacer("\r", "", "\n", "").Replace(s)
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func readTargetWithMeta(path string) (fileObjectState, error) {
	var obj fileObjectState
	lfi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return obj, nil
		}
		return obj, err
	}
	obj.exists = true
	if lfi.Mode()&os.ModeSymlink != 0 {
		obj.isSymlink = true
		linkTarget, rErr := os.Readlink(path)
		if rErr != nil {
			return obj, fmt.Errorf("readlink %s: %w", path, rErr)
		}
		obj.linkTarget = linkTarget
		resolved, eErr := filepath.EvalSymlinks(path)
		if eErr != nil {
			return obj, fmt.Errorf("resolve symlink %s -> %s: %w (refusing to overwrite dangling or ambiguous symlink)", path, linkTarget, eErr)
		}
		obj.resolvedPath = resolved
		tfi, sErr := os.Stat(resolved)
		if sErr != nil {
			return obj, fmt.Errorf("stat symlink target %s (from %s): %w", resolved, path, sErr)
		}
		if tfi.IsDir() {
			return obj, fmt.Errorf("symlink %s resolves to directory %s, expected regular file", path, resolved)
		}
		data, dErr := os.ReadFile(resolved)
		if dErr != nil {
			return obj, dErr
		}
		meta, mErr := captureFileMeta(resolved, tfi)
		if mErr != nil {
			return obj, mErr
		}
		obj.data = data
		obj.meta = meta
		return obj, nil
	}
	if lfi.IsDir() {
		return obj, fmt.Errorf("%s is a directory, expected regular file", path)
	}
	if !lfi.Mode().IsRegular() {
		return obj, fmt.Errorf("%s is not a regular file (mode=%s)", path, lfi.Mode())
	}
	obj.resolvedPath = path
	data, dErr := os.ReadFile(path)
	if dErr != nil {
		return obj, dErr
	}
	meta, mErr := captureFileMeta(path, lfi)
	if mErr != nil {
		return obj, mErr
	}
	obj.data = data
	obj.meta = meta
	return obj, nil
}

func readFileIfExists(path string) ([]byte, bool, os.FileMode, error) {
	obj, err := readTargetWithMeta(path)
	if err != nil {
		return nil, obj.exists, fullPermMode(obj.meta.Mode), err
	}
	return obj.data, obj.exists, fullPermMode(obj.meta.Mode), nil
}

func atomicWriteFileMeta(path string, data []byte, meta fileMeta) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := applyFileMeta(tmpName, meta); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	return atomicWriteFileMeta(path, data, fileMeta{Mode: fullPermMode(perm)})
}

func atomicWriteSymlink(path, linkTarget string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, fmt.Sprintf(".%s.symlink.%d", filepath.Base(path), time.Now().UTC().UnixNano()))
	if err := os.Symlink(linkTarget, tmpPath); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func writeObjectContent(obj fileObjectState, defaultPath string, data []byte, defaultPerm os.FileMode) error {
	if obj.exists {
		meta := obj.meta
		// Always write to the resolved target so symlinks are NEVER replaced with regular files.
		target := obj.resolvedPath
		if target == "" {
			target = defaultPath
		}
		return atomicWriteFileMeta(target, data, meta)
	}
	return atomicWriteFileMeta(defaultPath, data, fileMeta{Mode: fullPermMode(defaultPerm)})
}

func upsertManagedBlock(existing, block string, prepend bool) string {
	fenced := beginMarker + "\n" + strings.TrimRight(block, "\n") + "\n" + endMarker + "\n"
	if start := strings.Index(existing, beginMarker); start >= 0 {
		if end := strings.Index(existing[start:], endMarker); end >= 0 {
			after := start + end + len(endMarker)
			if after < len(existing) && existing[after] == '\n' {
				after++
			}
			return existing[:start] + fenced + existing[after:]
		}
	}
	trimmed := strings.TrimSpace(existing)
	if trimmed == "" {
		return fenced
	}
	if prepend {
		return fenced + "\n" + existing
	}
	return strings.TrimRight(existing, "\n") + "\n\n" + fenced
}

func stripManagedBlock(existing string) string {
	start := strings.Index(existing, beginMarker)
	if start < 0 {
		return existing
	}
	end := strings.Index(existing[start:], endMarker)
	if end < 0 {
		return existing
	}
	after := start + end + len(endMarker)
	if after < len(existing) && existing[after] == '\n' {
		after++
	}
	return existing[:start] + existing[after:]
}

func hasActiveLocalhostClient(cfg string) bool {
	for _, line := range strings.Split(cfg, "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "#") {
			continue
		}
		if i := strings.IndexByte(tr, '#'); i >= 0 {
			tr = strings.TrimSpace(tr[:i])
		}
		compact := strings.ReplaceAll(strings.ReplaceAll(tr, " ", ""), "\t", "")
		if compact == "ipaddr=127.0.0.1" {
			return true
		}
	}
	return false
}

// EnsureSQLDictionary idempotently appends RFC 4818 Delegated-IPv6-Prefix to <baseDir>/dictionary.
// Treats ONLY os.ErrNotExist as missing; permission/I/O/symlink errors abort without overwriting.
// Preserves target ownership, full mode bits, xattrs/ACLs, and symlinks.
func EnsureSQLDictionary(baseDir string) error {
	dictPath := filepath.Join(baseDir, "dictionary")
	dictObj, err := readTargetWithMeta(dictPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", dictPath, err)
	}
	if strings.Contains(string(dictObj.data), "Delegated-IPv6-Prefix") {
		return nil
	}
	entry := "\n# RFC 4818 (omitted by OpenWrt freeradius3-common; required by stock SQL queries.conf)\nATTRIBUTE\tDelegated-IPv6-Prefix\t123\tipv6prefix\n"
	return writeObjectContent(dictObj, dictPath, append(dictObj.data, []byte(entry)...), 0644)
}

// EnsureChilliSpotDictionary idempotently appends ChilliSpot VSAs (incl. Gigawords) to <baseDir>/dictionary.
// Treats ONLY os.ErrNotExist as missing; permission/I/O/symlink errors abort without overwriting.
// Preserves target ownership, full mode bits, xattrs/ACLs, and symlinks.
func EnsureChilliSpotDictionary(baseDir string) error {
	dictPath := filepath.Join(baseDir, "dictionary")
	dictObj, err := readTargetWithMeta(dictPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", dictPath, err)
	}
	dictStr := string(dictObj.data)
	if !strings.Contains(dictStr, "ChilliSpot-Max-Total-Octets") {
		chillispotDict := "\nVENDOR\tChilliSpot\t14559\nBEGIN-VENDOR\tChilliSpot\nATTRIBUTE\tChilliSpot-Max-Input-Octets\t1\tinteger\nATTRIBUTE\tChilliSpot-Max-Output-Octets\t2\tinteger\nATTRIBUTE\tChilliSpot-Max-Total-Octets\t3\tinteger\nATTRIBUTE\tChilliSpot-Max-Total-Gigawords\t10\tinteger\nEND-VENDOR\tChilliSpot\n"
		return writeObjectContent(dictObj, dictPath, append(dictObj.data, []byte(chillispotDict)...), 0644)
	}
	if !strings.Contains(dictStr, "ChilliSpot-Max-Total-Gigawords") {
		updated := strings.Replace(dictStr, "END-VENDOR\tChilliSpot", "ATTRIBUTE\tChilliSpot-Max-Total-Gigawords\t10\tinteger\nEND-VENDOR\tChilliSpot", 1)
		if updated == dictStr {
			updated = dictStr + "\nBEGIN-VENDOR\tChilliSpot\nATTRIBUTE\tChilliSpot-Max-Total-Gigawords\t10\tinteger\nEND-VENDOR\tChilliSpot\n"
		}
		return writeObjectContent(dictObj, dictPath, []byte(updated), 0644)
	}
	return nil
}

// SyncFreeRADIUSConfig updates ONLY NetPilot-owned fenced blocks inside clients.conf and
// mods-config/files/authorize (plus missing dictionary attributes and unowned default site).
// This function MUST only be invoked inside the approved Wizard apply workflow.
// Read errors (non-ENOENT) always abort without overwriting existing files, symlinks are
// never replaced with regular files, target ownership/mode/xattrs are preserved, and
// user-owned artifacts (such as default.apk-new / default-opkg) are never deleted.
func SyncFreeRADIUSConfig(baseDir, secret string, users []db.User) error {
	validSecret, err := ValidateProvisioningSecret(secret)
	if err != nil {
		return err
	}

	// Pre-read ALL target files and metadata before writing anything so any error aborts cleanly.
	clientsPath := filepath.Join(baseDir, "clients.conf")
	clientsObj, err := readTargetWithMeta(clientsPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", clientsPath, err)
	}

	authPath := filepath.Join(baseDir, "mods-config", "files", "authorize")
	authObj, err := readTargetWithMeta(authPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", authPath, err)
	}

	dictPath := filepath.Join(baseDir, "dictionary")
	if _, err := readTargetWithMeta(dictPath); err != nil {
		return fmt.Errorf("read %s: %w", dictPath, err)
	}

	defaultSitePath := filepath.Join(baseDir, "sites-enabled", "default")
	siteObj, err := readTargetWithMeta(defaultSitePath)
	if err != nil {
		return fmt.Errorf("read %s: %w", defaultSitePath, err)
	}

	// 1. Update fenced NetPilot block in clients.conf (never touch custom clients outside the fence).
	clientsStr := string(clientsObj.data)
	outside := stripManagedBlock(clientsStr)
	if !hasActiveLocalhostClient(outside) {
		clientsBlock := fmt.Sprintf(`client netpilot_localhost {
	ipaddr = 127.0.0.1
	secret = %s
	require_message_authenticator = yes
}`, validSecret)
		if err := writeObjectContent(clientsObj, clientsPath, []byte(upsertManagedBlock(clientsStr, clientsBlock, false)), 0640); err != nil {
			return fmt.Errorf("write %s: %w", clientsPath, err)
		}
	}

	// 2. Append missing ChilliSpot VSAs (including Gigawords) and SQL IPv6 attr (only when SQL enabled).
	if err := EnsureChilliSpotDictionary(baseDir); err != nil {
		return fmt.Errorf("update ChilliSpot dictionary: %w", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "mods-enabled", "sql")); err == nil {
		if err := EnsureSQLDictionary(baseDir); err != nil {
			return fmt.Errorf("update SQL dictionary: %w", err)
		}
	}

	// 3. Only manage sites-enabled/default if missing or its target already carries siteHeader.
	// Never replace a symlink with a regular file and never delete default.apk-new / default-opkg.
	ownsSite := !siteObj.exists || strings.Contains(string(siteObj.data), siteHeader)
	if ownsSite {
		modEnabled := func(mod string) bool {
			_, stErr := os.Stat(filepath.Join(baseDir, "mods-enabled", mod))
			return stErr == nil
		}
		var authzLines, authLines, acctLines []string
		if modEnabled("chap") {
			authzLines = append(authzLines, "\t\tchap")
			authLines = append(authLines, "\t\tAuth-Type CHAP {\n\t\t\tchap\n\t\t}")
		}
		if modEnabled("mschap") {
			authzLines = append(authzLines, "\t\tmschap")
			authLines = append(authLines, "\t\tAuth-Type MS-CHAP {\n\t\t\tmschap\n\t\t}")
		}
		if modEnabled("files") {
			authzLines = append(authzLines, "\t\tfiles")
		}
		if modEnabled("expiration") {
			authzLines = append(authzLines, "\t\texpiration")
		}
		if modEnabled("pap") {
			authzLines = append(authzLines, "\t\tpap")
			authLines = append([]string{"\t\tAuth-Type PAP {\n\t\t\tpap\n\t\t}"}, authLines...)
		}
		if modEnabled("detail") {
			acctLines = append(acctLines, "\t\tdetail")
		}
		defaultSite := fmt.Sprintf(`%s
server default {
	listen {
		type = auth
		ipaddr = *
		port = 0
	}
	listen {
		type = acct
		ipaddr = *
		port = 0
	}
	authorize {
%s
	}
	authenticate {
%s
	}
	accounting {
%s
	}
	post-auth {
	}
}
`, siteHeader, strings.Join(authzLines, "\n"), strings.Join(authLines, "\n"), strings.Join(acctLines, "\n"))
		if err := writeObjectContent(siteObj, defaultSitePath, []byte(defaultSite), 0640); err != nil {
			return fmt.Errorf("write %s: %w", defaultSitePath, err)
		}
	}

	// 4. Update fenced NetPilot block in mods-config/files/authorize (preserving manual/SQL fallback entries).
	var sb strings.Builder
	for _, u := range users {
		if !u.Enabled || u.Username == "" || strings.ContainsAny(u.Username, " \t\r\n#") {
			continue
		}
		checkAttrs := []string{fmt.Sprintf("Cleartext-Password := \"%s\"", sanitizeRadiusValue(u.Password))}
		if u.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, u.ExpiresAt); err == nil {
				checkAttrs = append(checkAttrs, fmt.Sprintf("Expiration := \"%s\"", exp.UTC().Format("02 Jan 2006 15:04:05")))
			}
		}
		sb.WriteString(fmt.Sprintf("%s %s\n", u.Username, strings.Join(checkAttrs, ", ")))
		if u.DownloadKbps > 0 {
			sb.WriteString(fmt.Sprintf("\tWISPr-Bandwidth-Max-Down := %d,\n", int64(u.DownloadKbps)*1000))
		}
		if u.UploadKbps > 0 {
			sb.WriteString(fmt.Sprintf("\tWISPr-Bandwidth-Max-Up := %d,\n", int64(u.UploadKbps)*1000))
		}
		if u.TrafficLimitMB > 0 {
			totalBytes := uint64(u.TrafficLimitMB) * 1024 * 1024
			sb.WriteString(fmt.Sprintf("\tChilliSpot-Max-Total-Octets := %d,\n", uint32(totalBytes)))
			if giga := uint32(totalBytes >> 32); giga > 0 {
				sb.WriteString(fmt.Sprintf("\tChilliSpot-Max-Total-Gigawords := %d,\n", giga))
			}
		}
		sb.WriteString("\tFall-Through = No\n\n")
	}
	if err := writeObjectContent(authObj, authPath, []byte(upsertManagedBlock(string(authObj.data), sb.String(), true)), 0640); err != nil {
		return fmt.Errorf("write %s: %w", authPath, err)
	}
	return nil
}

// BuildWizardPlan inspects the target FreeRADIUS directory read-only and returns the exact
// set of proposed changes without modifying any file, package, database, or service.
func BuildWizardPlan(opts WizardOptions) (*WizardPlan, error) {
	radDir := strings.TrimSpace(opts.RadDir)
	if radDir == "" {
		radDir = "/etc/freeradius3"
	}
	backend, err := NormalizeBackend(opts.Backend)
	if err != nil {
		return nil, err
	}
	deps, err := resolveBridgeDependenciesWith(backend, radDir, opts.LookPathFn)
	if err != nil {
		return nil, err
	}
	plan := &WizardPlan{
		Backend:      backend,
		RadDir:       radDir,
		UserCount:    len(opts.Users),
		Dependencies: deps,
	}

	if opts.InstallMissing {
		for _, d := range deps {
			if d.Installed {
				continue
			}
			if d.Required || opts.InstallOptional {
				plan.Actions = append(plan.Actions, PlannedAction{
					Kind:       "package",
					Target:     d.Name,
					Operation:  "install",
					Reason:     d.Note,
					Reversible: false,
				})
			}
		}
	}

	// clients.conf inspection (read-only)
	clientsPath := filepath.Join(radDir, "clients.conf")
	oldClients, clientsExists, _, err := readFileIfExists(clientsPath)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", clientsPath, err)
	}
	outside := stripManagedBlock(string(oldClients))
	if hasActiveLocalhostClient(outside) {
		plan.Conflicts = append(plan.Conflicts, fmt.Sprintf("%s already defines an active non-NetPilot client with ipaddr=127.0.0.1; Wizard will leave clients.conf untouched (verify shared secret matches manually).", clientsPath))
	} else {
		op := "create"
		if clientsExists {
			op = "update"
		}
		plan.Actions = append(plan.Actions, PlannedAction{
			Kind:       "file",
			Target:     clientsPath,
			Operation:  op,
			Reason:     "Add/update fenced # BEGIN/END NETPILOT client block for 127.0.0.1 with require_message_authenticator=yes.",
			Reversible: true,
		})
	}

	// dictionary inspection (read-only)
	dictPath := filepath.Join(radDir, "dictionary")
	dictBytes, dictExists, _, err := readFileIfExists(dictPath)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", dictPath, err)
	}
	dictStr := string(dictBytes)
	needsChilli := !strings.Contains(dictStr, "ChilliSpot-Max-Total-Octets") || !strings.Contains(dictStr, "ChilliSpot-Max-Total-Gigawords")
	_, sqlEnabledErr := os.Stat(filepath.Join(radDir, "mods-enabled", "sql"))
	needsSQLDict := sqlEnabledErr == nil && !strings.Contains(dictStr, "Delegated-IPv6-Prefix")
	if needsChilli || needsSQLDict {
		op := "create"
		if dictExists {
			op = "append"
		}
		var why []string
		if needsChilli {
			why = append(why, "ChilliSpot 64-bit Gigawords quota VSAs")
		}
		if needsSQLDict {
			why = append(why, "RFC 4818 Delegated-IPv6-Prefix (stock OpenWrt 25.12 SQL queries.conf)")
		}
		plan.Actions = append(plan.Actions, PlannedAction{
			Kind:       "dictionary",
			Target:     dictPath,
			Operation:  op,
			Reason:     "Append missing dictionary attributes: " + strings.Join(why, ", "),
			Reversible: true,
		})
	}

	// sites-enabled/default inspection (read-only)
	sitePath := filepath.Join(radDir, "sites-enabled", "default")
	siteObj, err := readTargetWithMeta(sitePath)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", sitePath, err)
	}
	if !siteObj.exists || strings.Contains(string(siteObj.data), siteHeader) {
		op := "create"
		if siteObj.exists {
			op = "update"
		}
		reason := "Create/update NetPilot-owned default virtual server (no user-owned files deleted)."
		if siteObj.isSymlink {
			reason = fmt.Sprintf("Update resolved target %s (symlink %s preserved intact).", siteObj.resolvedPath, sitePath)
		}
		plan.Actions = append(plan.Actions, PlannedAction{
			Kind:       "file",
			Target:     sitePath,
			Operation:  op,
			Reason:     reason,
			Reversible: true,
		})
	} else {
		if siteObj.isSymlink {
			plan.Conflicts = append(plan.Conflicts, fmt.Sprintf("%s is a symlink to customized %s (no NetPilot header); Wizard will preserve both symlink and target untouched.", sitePath, siteObj.resolvedPath))
		} else {
			plan.Conflicts = append(plan.Conflicts, fmt.Sprintf("%s is customized (no NetPilot header); Wizard will preserve it untouched.", sitePath))
		}
	}

	// mods-config/files/authorize inspection (read-only)
	authPath := filepath.Join(radDir, "mods-config", "files", "authorize")
	_, authExists, _, err := readFileIfExists(authPath)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", authPath, err)
	}
	op := "create"
	if authExists {
		op = "update"
	}
	plan.Actions = append(plan.Actions, PlannedAction{
		Kind:       "file",
		Target:     authPath,
		Operation:  op,
		Reason:     fmt.Sprintf("Update fenced # BEGIN/END NETPILOT block with %d user(s); custom entries outside the block remain untouched.", len(opts.Users)),
		Reversible: true,
	})

	// Optional explicit SQL provisioning actions inside Wizard
	if opts.SQLInit {
		schemaPath := strings.TrimSpace(opts.SchemaFile)
		if schemaPath == "" {
			schemaPath = filepath.Join(radDir, "mods-config", "sql", "main", backend, "schema.sql")
		}
		plan.Actions = append(plan.Actions, PlannedAction{
			Kind:       "sql-schema",
			Target:     fmt.Sprintf("%s:%s", backend, opts.DBName),
			Operation:  "init",
			Reason:     "Initialize FreeRADIUS SQL schema from " + schemaPath,
			Reversible: false,
		})
	}
	if opts.ImportUsersSQL {
		op := "import-skip-existing"
		reason := fmt.Sprintf("Non-destructive one-time import of up to %d NetPilot local user(s) into radcheck/radreply (existing colliding usernames are SKIPPED by default; unrelated users and custom attributes untouched).", len(opts.Users))
		if opts.ReplaceManagedAttrs {
			op = "import-replace-managed"
			reason = fmt.Sprintf("One-time import replacing ONLY NetPilot-managed attributes (%s / %s) for %d NetPilot user(s); custom admin attributes and unrelated users remain untouched.",
				strings.Join(netpilotManagedCheckAttrs, ","), strings.Join(netpilotManagedReplyAttrs, ","), len(opts.Users))
		}
		plan.Actions = append(plan.Actions, PlannedAction{
			Kind:       "sql-users",
			Target:     fmt.Sprintf("%s:%s (radcheck/radreply)", backend, opts.DBName),
			Operation:  op,
			Reason:     reason,
			Reversible: false,
		})
		if opts.Backend == "mysql" && opts.DBName != "" {
			if cliBin, _ := findSQLCLI("mysql"); cliBin != "" {
				if eng, eErr := inspectMySQLTableEngines(opts, cliBin); eErr != nil {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf("MySQL/MariaDB atomicity check warning: %v", eErr))
				} else {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf("Verified radcheck/radreply storage engine: %s (transactional).", eng))
				}
			}
		}
		if conflicts, cErr := inspectSQLUserConflicts(opts); cErr == nil && len(conflicts) > 0 {
			for _, c := range conflicts {
				action := "will be SKIPPED"
				if opts.ReplaceManagedAttrs {
					action = "ONLY NetPilot-managed attributes will be replaced (custom attrs preserved)"
				}
				plan.Conflicts = append(plan.Conflicts, fmt.Sprintf(
					"SQL user collision '%s' (radcheck=%v radreply=%v custom=%v): %s.",
					c.Username, c.RadCheckAttrs, c.RadReplyAttrs, c.HasCustomAttrs, action,
				))
			}
		} else if cErr != nil {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("Could not pre-check existing SQL user conflicts (%v); non-destructive conflict handling still runs during apply.", cErr))
		}
	}
	if opts.RestartRadiusd {
		plan.Actions = append(plan.Actions, PlannedAction{
			Kind:       "service",
			Target:     "/etc/init.d/radiusd",
			Operation:  "restart",
			Reason:     "Reload FreeRADIUS configuration after validation.",
			Reversible: false,
		})
	}

	plan.Warnings = append(plan.Warnings, "Local directory inspection only: this plan does not inspect or modify remote RADIUS servers.")
	return plan, nil
}

// FormatWizardPlan writes a human-readable summary of the proposed Wizard changes.
func FormatWizardPlan(w io.Writer, plan *WizardPlan) {
	fmt.Fprintf(w, "FreeRADIUS Wizard Plan (backend=%s dir=%s users=%d)\n", plan.Backend, plan.RadDir, plan.UserCount)
	if len(plan.Actions) == 0 {
		fmt.Fprintln(w, "  No changes proposed.")
	} else {
		fmt.Fprintln(w, "\nPlanned Changes:")
		for i, a := range plan.Actions {
			rev := "reversible"
			if !a.Reversible {
				rev = "NOT auto-reversible"
			}
			fmt.Fprintf(w, "  %d. [%s/%s] %s (%s)\n     Reason: %s\n", i+1, a.Kind, a.Operation, a.Target, rev, a.Reason)
		}
	}
	if len(plan.Conflicts) > 0 {
		fmt.Fprintln(w, "\nPreserved / Conflicts:")
		for _, c := range plan.Conflicts {
			fmt.Fprintf(w, "  - %s\n", c)
		}
	}
	if len(plan.Warnings) > 0 {
		fmt.Fprintln(w, "\nNotes:")
		for _, n := range plan.Warnings {
			fmt.Fprintf(w, "  - %s\n", n)
		}
	}
}

func snapshotDirEntries(root string) (map[string]string, error) {
	entries := map[string]string{}
	info, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return entries, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	err = filepath.Walk(root, func(p string, fi os.FileInfo, wErr error) error {
		if wErr != nil {
			return wErr
		}
		rel, rErr := filepath.Rel(root, p)
		if rErr != nil {
			return rErr
		}
		if rel == "." || strings.HasPrefix(rel, ".netpilot-wizard-backup-") {
			if fi.IsDir() && rel != "." && strings.HasPrefix(rel, ".netpilot-wizard-backup-") {
				return filepath.SkipDir
			}
			return nil
		}
		desc := fmt.Sprintf("mode=%o size=%d", fi.Mode(), fi.Size())
		if fi.Mode()&os.ModeSymlink != 0 {
			if tgt, lErr := os.Readlink(p); lErr == nil {
				desc += " link=" + tgt
			}
		} else if fi.Mode().IsRegular() {
			data, rErr := os.ReadFile(p)
			if rErr != nil {
				return rErr
			}
			sum := sha256.Sum256(data)
			desc += " sha256=" + hex.EncodeToString(sum[:])
		}
		entries[rel] = desc
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func dirSnapshotsDiffer(a, b map[string]string) bool {
	if len(a) != len(b) {
		return true
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return true
		}
	}
	return false
}

func installedDepSet(deps []BridgeDep) map[string]bool {
	out := map[string]bool{}
	for _, d := range deps {
		if d.Installed {
			out[d.Name] = true
		}
	}
	return out
}

func captureFileBackups(radDir string, backupDir string, targets []string) ([]fileBackup, error) {
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return nil, fmt.Errorf("create backup dir %s: %w", backupDir, err)
	}
	backups := make([]fileBackup, 0, len(targets))
	type manifestXattr struct {
		Name        string `json:"name"`
		ValueBase64 string `json:"value_base64"`
	}
	type manifestEntry struct {
		OrigPath     string          `json:"orig_path"`
		BackupPath   string          `json:"backup_path,omitempty"`
		Existed      bool            `json:"existed"`
		IsSymlink    bool            `json:"is_symlink,omitempty"`
		LinkTarget   string          `json:"link_target,omitempty"`
		ResolvedPath string          `json:"resolved_path,omitempty"`
		Mode         os.FileMode     `json:"mode"`
		HasOwner     bool            `json:"has_owner,omitempty"`
		UID          int             `json:"uid,omitempty"`
		GID          int             `json:"gid,omitempty"`
		HasXattrs    bool            `json:"has_xattrs,omitempty"`
		Xattrs       []manifestXattr `json:"xattrs,omitempty"`
	}
	manifest := make([]manifestEntry, 0, len(targets))

	for _, target := range targets {
		obj, err := readTargetWithMeta(target)
		if err != nil {
			return nil, fmt.Errorf("backup read %s: %w", target, err)
		}
		fb := fileBackup{
			origPath:     target,
			existed:      obj.exists,
			isSymlink:    obj.isSymlink,
			linkTarget:   obj.linkTarget,
			resolvedPath: obj.resolvedPath,
			perm:         fullPermMode(obj.meta.Mode),
			meta:         obj.meta,
		}
		if obj.exists {
			rel, rErr := filepath.Rel(radDir, target)
			if rErr != nil {
				rel = filepath.Base(target)
			}
			bp := filepath.Join(backupDir, strings.ReplaceAll(rel, string(filepath.Separator), "__"))
			if err := atomicWriteFile(bp, obj.data, 0600); err != nil {
				return nil, fmt.Errorf("write backup %s: %w", bp, err)
			}
			fb.backupPath = bp
		}
		backups = append(backups, fb)
		var xattrs []manifestXattr
		if len(fb.meta.Xattrs) > 0 {
			xattrs = make([]manifestXattr, 0, len(fb.meta.Xattrs))
			for _, xa := range fb.meta.Xattrs {
				xattrs = append(xattrs, manifestXattr{
					Name:        xa.Name,
					ValueBase64: base64.StdEncoding.EncodeToString(xa.Value),
				})
			}
		}
		manifest = append(manifest, manifestEntry{
			OrigPath:     fb.origPath,
			BackupPath:   fb.backupPath,
			Existed:      fb.existed,
			IsSymlink:    fb.isSymlink,
			LinkTarget:   fb.linkTarget,
			ResolvedPath: fb.resolvedPath,
			Mode:         fb.meta.Mode,
			HasOwner:     fb.meta.HasOwner,
			UID:          fb.meta.UID,
			GID:          fb.meta.GID,
			HasXattrs:    fb.meta.HasXattrs,
			Xattrs:       xattrs,
		})
	}
	if raw, mErr := json.MarshalIndent(manifest, "", "  "); mErr == nil {
		if wErr := atomicWriteFile(filepath.Join(backupDir, "metadata.json"), append(raw, '\n'), 0600); wErr != nil {
			return nil, fmt.Errorf("write backup metadata manifest: %w", wErr)
		}
	}
	return backups, nil
}

func restoreFileBackups(backups []fileBackup) []string {
	var errs []string
	for i := len(backups) - 1; i >= 0; i-- {
		fb := backups[i]
		if fb.preserveOnly {
			// Package install may have created this file, and post-install snapshot failed; never delete it.
			continue
		}
		if !fb.existed {
			if err := os.Remove(fb.origPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Sprintf("remove new file %s: %v", fb.origPath, err))
			}
			continue
		}
		data, err := os.ReadFile(fb.backupPath)
		if err != nil {
			errs = append(errs, fmt.Sprintf("read backup %s: %v", fb.backupPath, err))
			continue
		}
		if fb.isSymlink {
			// Restore symlink itself if missing or changed, and restore resolved target file with full metadata.
			lfi, lErr := os.Lstat(fb.origPath)
			needLink := lErr != nil || lfi.Mode()&os.ModeSymlink == 0
			if !needLink {
				if curTarget, rErr := os.Readlink(fb.origPath); rErr != nil || curTarget != fb.linkTarget {
					needLink = true
				}
			}
			if needLink {
				if err := atomicWriteSymlink(fb.origPath, fb.linkTarget); err != nil {
					errs = append(errs, fmt.Sprintf("restore symlink %s -> %s: %v", fb.origPath, fb.linkTarget, err))
					continue
				}
			}
			target := fb.resolvedPath
			if target == "" {
				target = fb.origPath
			}
			if err := atomicWriteFileMeta(target, data, fb.meta); err != nil {
				errs = append(errs, fmt.Sprintf("restore symlink target %s: %v", target, err))
			}
			continue
		}
		// Never silently follow/clobber if a regular file was replaced with a symlink unexpectedly.
		if lfi, lErr := os.Lstat(fb.origPath); lErr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			errs = append(errs, fmt.Sprintf("refusing to restore regular file over unexpected symlink %s", fb.origPath))
			continue
		}
		if err := atomicWriteFileMeta(fb.origPath, data, fb.meta); err != nil {
			errs = append(errs, fmt.Sprintf("restore %s: %v", fb.origPath, err))
		}
	}
	return errs
}

// RunWizard builds a read-only plan first. Unless opts.Apply is true, NO file, package,
// database, or service is touched. When Apply is true, it backs up every target file
// (preserving ownership, full mode bits, xattrs/ACLs, and symlinks), records a change journal,
// validates with `radiusd -d <radDir> -C`, and rolls back file changes on error without
// misreporting irreversible or uncertain package/SQL operations as rolled back.
func RunWizard(opts WizardOptions) WizardReport {
	radDir := strings.TrimSpace(opts.RadDir)
	if radDir == "" {
		radDir = "/etc/freeradius3"
	}
	opts.RadDir = radDir

	backend, err := NormalizeBackend(opts.Backend)
	if err != nil {
		return WizardReport{
			Backend:  opts.Backend,
			Messages: []string{fmt.Sprintf("Wizard aborted: %v", err)},
		}
	}
	opts.Backend = backend
	report := WizardReport{Backend: backend}

	// Build read-only plan first (safe to run without secret mutation or writes).
	plan, err := BuildWizardPlan(opts)
	if err != nil {
		report.Messages = append(report.Messages, fmt.Sprintf("Wizard planning failed: %v", err))
		return report
	}
	report.Plan = plan
	report.Dependencies = plan.Dependencies

	if !opts.Apply {
		report.Messages = append(report.Messages, "Plan-only mode: no changes applied. Re-run with -apply (or approve interactively) to execute.")
		return report
	}

	// Validate secret BEFORE installing packages, modifying files, or restarting radiusd.
	validSecret, err := ValidateProvisioningSecret(opts.Secret)
	if err != nil {
		report.Messages = append(report.Messages, fmt.Sprintf("Wizard aborted: %v", err))
		return report
	}

	report.Applied = true
	backupTargets := []string{
		filepath.Join(radDir, "clients.conf"),
		filepath.Join(radDir, "dictionary"),
		filepath.Join(radDir, "sites-enabled", "default"),
		filepath.Join(radDir, "mods-config", "files", "authorize"),
	}
	backupDir := filepath.Join(radDir, fmt.Sprintf(".netpilot-wizard-backup-%d", time.Now().UTC().UnixNano()))

	// Snapshot 1: pre-package-install user state (preserves existing user files, metadata, and symlinks).
	preInstallBackups, err := captureFileBackups(radDir, filepath.Join(backupDir, "pre-install"), backupTargets)
	if err != nil {
		report.Messages = append(report.Messages, fmt.Sprintf("Wizard aborted before applying (backup failed): %v", err))
		return report
	}
	report.BackupDir = backupDir

	rollbackBackups := preInstallBackups

	rollback := func(reason string) WizardReport {
		report.Success = false
		report.ConfigFixed = false
		rbErrs := restoreFileBackups(rollbackBackups)
		report.FilesRolledBack = len(rbErrs) == 0
		report.RollbackErrors = append(report.RollbackErrors, rbErrs...)

		var irrev []string
		var uncertain []string
		for _, j := range report.Journal {
			if !j.Reversible && (j.Status == "ok" || j.Status == "partial" || j.Status == "unknown") {
				msg := fmt.Sprintf("%s %s (%s)", j.Step, j.Target, j.Status)
				irrev = append(irrev, msg)
				if j.Status == "partial" || j.Status == "unknown" {
					uncertain = append(uncertain, msg)
				}
				report.RollbackErrors = append(report.RollbackErrors, msg+" could not be auto-rolled back")
			} else if j.Step == "backup-post-install" && j.Status == "failed" {
				msg := fmt.Sprintf("%s %s (%s)", j.Step, j.Target, j.Status)
				uncertain = append(uncertain, msg)
				report.RollbackErrors = append(report.RollbackErrors, msg+" prevented verifying package-created defaults")
			}
		}
		report.IrreversibleOps = irrev
		report.UncertainOps = uncertain
		report.FullRollback = report.FilesRolledBack && len(irrev) == 0 && len(uncertain) == 0
		report.RolledBack = report.FullRollback

		if report.FullRollback {
			report.Messages = append(report.Messages, "Wizard failed and fully rolled back file changes: "+reason)
		} else if report.FilesRolledBack && len(irrev) > 0 {
			report.Messages = append(report.Messages, fmt.Sprintf("Wizard failed (%s). Modified configuration files were restored (package-created defaults preserved), but irreversible or uncertain operations remain: %s. Manual review may be required. Backups retained at %s.", reason, strings.Join(irrev, "; "), backupDir))
		} else {
			report.Messages = append(report.Messages, fmt.Sprintf("Wizard failed (%s). Rollback was INCOMPLETE; manual recovery may be required. Backups retained at %s.", reason, backupDir))
		}
		return report
	}

	// 1. Optional package installation (only required deps for backend, plus optional if requested).
	pkgAttempted := false
	if opts.InstallMissing {
		var missing []string
		for _, d := range report.Dependencies {
			if !d.Installed && (d.Required || opts.InstallOptional) {
				missing = append(missing, d.Name)
			}
		}
		if len(missing) == 0 {
			report.PackageStatus = "not_needed"
		} else {
			pkgMgr := radius.PkgManager()
			preDeps := installedDepSet(report.Dependencies)
			preDirSnap, preDirErr := snapshotDirEntries(radDir)

			// Package-manager index/cache updates mutate state outside the file rollback boundary.
			// Treat both succeeded and failed updates conservatively as non-reversible.
			if uOut, uErr := opts.execCmd(pkgMgr, "update"); uErr != nil {
				report.Journal = append(report.Journal, JournalEntry{
					Step: "package-update", Target: pkgMgr + " update", Status: "unknown",
					Detail:     fmt.Sprintf("index update failed; partial cache/index changes cannot be excluded: %s", strings.TrimSpace(string(uOut))),
					Reversible: false,
				})
				report.Messages = append(report.Messages, fmt.Sprintf("Warning: '%s update' failed (%v): %s (partial index/cache changes cannot be excluded)", pkgMgr, uErr, strings.TrimSpace(string(uOut))))
			} else {
				report.Journal = append(report.Journal, JournalEntry{
					Step: "package-update", Target: pkgMgr + " update", Status: "ok",
					Detail:     "package index/cache updated (not auto-restored on rollback)",
					Reversible: false,
				})
			}

			verb := "install"
			if pkgMgr == "apk" {
				verb = "add"
			}
			args := append([]string{verb}, missing...)
			pkgAttempted = true
			pkgIdx := len(report.Journal)
			// Record package install as attempted/unknown BEFORE invoking the package manager.
			report.Journal = append(report.Journal, JournalEntry{
				Step: "package", Target: strings.Join(missing, ","), Status: "unknown",
				Detail: "package installation attempted", Reversible: false,
			})

			out, pErr := opts.execCmd(pkgMgr, args...)

			// ALWAYS inspect post-install state (both on success AND on failure!).
			postInstallBackups, postSnapErr := captureFileBackups(radDir, filepath.Join(backupDir, "post-install"), backupTargets)
			postDeps, postDepErr := resolveBridgeDependenciesWith(backend, radDir, opts.LookPathFn)
			postDirSnap, postDirErr := snapshotDirEntries(radDir)

			createdDefaults := 0
			merged := make([]fileBackup, len(preInstallBackups))
			for i := range preInstallBackups {
				if preInstallBackups[i].existed {
					// Always preserve original user file from pre-install snapshot.
					merged[i] = preInstallBackups[i]
				} else if postSnapErr == nil && postInstallBackups[i].existed {
					// Package created this default file — preserve it on rollback instead of deleting.
					merged[i] = postInstallBackups[i]
					createdDefaults++
				} else if postSnapErr != nil {
					// Post-install snapshot failed: do NOT delete this file during rollback in case the package created it.
					fb := preInstallBackups[i]
					fb.preserveOnly = true
					merged[i] = fb
				} else {
					// Neither user nor package created this file; safe to remove if NetPilot creates it.
					merged[i] = preInstallBackups[i]
				}
			}
			rollbackBackups = merged

			if postSnapErr != nil {
				report.Journal = append(report.Journal, JournalEntry{
					Step: "backup-post-install", Target: radDir, Status: "failed",
					Detail: postSnapErr.Error(), Reversible: false,
				})
			}

			var newlyInstalled []string
			if postDepErr == nil {
				report.Dependencies = postDeps
				postSet := installedDepSet(postDeps)
				for _, pkg := range missing {
					if !preDeps[pkg] && postSet[pkg] {
						newlyInstalled = append(newlyInstalled, pkg)
					}
				}
			}
			dirChanged := preDirErr == nil && postDirErr == nil && dirSnapshotsDiffer(preDirSnap, postDirSnap)

			if pErr != nil {
				detail := strings.TrimSpace(string(out))
				switch {
				case postSnapErr != nil || postDepErr != nil || preDirErr != nil || postDirErr != nil:
					report.PackageStatus = "unknown"
					report.Journal[pkgIdx].Status = "unknown"
					report.Journal[pkgIdx].Detail = fmt.Sprintf("package command failed and resulting state could not be determined: %s", detail)
				case len(newlyInstalled) > 0 || createdDefaults > 0 || dirChanged:
					report.PackageStatus = "partial"
					report.Journal[pkgIdx].Status = "partial"
					report.Journal[pkgIdx].Detail = fmt.Sprintf("partial installation side effects detected (newly_installed=%v created_defaults=%d dir_changed=%v): %s", newlyInstalled, createdDefaults, dirChanged, detail)
				default:
					// Do NOT claim zero system side effects: package maintainer scripts and package-manager
					// state may affect paths outside radDir and outside monitored dependency probes.
					report.PackageStatus = "failed_no_observed_changes"
					report.Journal[pkgIdx].Status = "unknown"
					report.Journal[pkgIdx].Detail = fmt.Sprintf("no observed changes in monitored dependencies or %s (content/metadata/symlink), but package-manager/system side effects outside monitored targets cannot be ruled out: %s", radDir, detail)
				}
				return rollback(fmt.Sprintf("%s %s %v failed (%s): %v", pkgMgr, verb, missing, report.PackageStatus, pErr))
			}

			report.PackageStatus = "ok"
			report.Journal[pkgIdx].Status = "ok"
			report.Journal[pkgIdx].Detail = fmt.Sprintf("installed=%v", missing)
			report.Messages = append(report.Messages, fmt.Sprintf("Installed missing %s backend packages via %s: %v", backend, pkgMgr, missing))
			if postSnapErr != nil {
				return rollback(fmt.Sprintf("post-install backup failed: %v", postSnapErr))
			}
		}
	}
	_ = pkgAttempted

	// 2. Sync fenced NetPilot blocks & missing dictionary entries (preserving user customizations, metadata & symlinks).
	if err := SyncFreeRADIUSConfig(radDir, validSecret, opts.Users); err != nil {
		report.Journal = append(report.Journal, JournalEntry{
			Step: "config", Target: radDir, Status: "failed", Detail: err.Error(), Reversible: true,
		})
		return rollback(fmt.Sprintf("FreeRADIUS config sync error: %v", err))
	}
	report.Journal = append(report.Journal, JournalEntry{
		Step: "config", Target: radDir, Status: "ok", Reversible: true,
	})
	report.Messages = append(report.Messages, fmt.Sprintf("Updated fenced NetPilot blocks in %s (backend=%s)", radDir, backend))

	updateAggregateSQLStatus := func() {
		switch {
		case report.SQLInitStatus == "" && report.SQLUsersStatus == "":
			report.SQLStatus = ""
		case report.SQLInitStatus == "":
			report.SQLStatus = report.SQLUsersStatus
		case report.SQLUsersStatus == "":
			report.SQLStatus = report.SQLInitStatus
		case report.SQLInitStatus == "ok" && report.SQLUsersStatus == "ok":
			report.SQLStatus = "ok"
		default:
			// Never let SQL user import status (e.g. confirmed_rollback) imply that
			// SQL schema initialization was rolled back or unchanged.
			report.SQLStatus = "partial"
		}
	}

	// 3. Optional SQL schema initialization (explicitly selected inside Wizard only).
	if opts.SQLInit {
		if err := applyWizardSQLInit(opts); err != nil {
			report.SQLInitStatus = "partial"
			updateAggregateSQLStatus()
			report.Journal = append(report.Journal, JournalEntry{
				Step: "sql-schema", Target: opts.DBName, Status: "partial",
				Detail:     "non-transactional schema import failed; partial database changes may remain: " + err.Error(),
				Reversible: false,
			})
			return rollback(fmt.Sprintf("SQL schema init failed (partial database changes may remain): %v", err))
		}
		report.SQLInitStatus = "ok"
		updateAggregateSQLStatus()
		report.Journal = append(report.Journal, JournalEntry{
			Step: "sql-schema", Target: opts.DBName, Status: "ok", Reversible: false,
		})
		report.Messages = append(report.Messages, fmt.Sprintf("Initialized SQL schema in %s (%s)", opts.DBName, backend))
	}

	// 4. Optional one-time SQL user import (explicitly selected inside Wizard only).
	if opts.ImportUsersSQL {
		res := applyWizardSQLUsers(opts)
		report.SQLUsersStatus = res.Outcome
		updateAggregateSQLStatus()
		if res.Err != nil {
			status := "unknown"
			detail := res.Err.Error()
			switch res.Outcome {
			case "confirmed_no_writes":
				status = "failed"
				detail = "confirmed no writes to radcheck/radreply before SQL user import: " + detail
			case "confirmed_rollback":
				status = "failed"
				detail = "confirmed transactional rollback of radcheck/radreply (user tables unchanged): " + detail
			case "partial":
				status = "partial"
				detail = "partial SQL user writes detected in radcheck/radreply; manual database review required: " + detail
			default:
				status = "unknown"
				detail = "SQL user import outcome could not be verified; database changes may remain: " + detail
			}
			if report.SQLInitStatus == "ok" {
				detail = "SQL schema initialization remains applied (NOT rolled back); " + detail
			}
			report.Journal = append(report.Journal, JournalEntry{
				Step: "sql-users", Target: opts.DBName, Status: status, Detail: detail, Reversible: false,
			})
			msg := fmt.Sprintf("SQL user import failed (sql_users_status=%s): %v", res.Outcome, res.Err)
			if report.SQLInitStatus == "ok" {
				msg = fmt.Sprintf("SQL schema init remains applied; %s", msg)
			}
			return rollback(msg)
		}
		report.Journal = append(report.Journal, JournalEntry{
			Step: "sql-users", Target: opts.DBName, Status: "ok",
			Detail:     fmt.Sprintf("imported=%d skipped=%d replace_managed=%v engine=%s", res.Imported, res.Skipped, opts.ReplaceManagedAttrs, res.Engine),
			Reversible: false,
		})
		report.Messages = append(report.Messages, fmt.Sprintf("SQL user import complete in %s (%s): imported=%d skipped=%d replace_managed=%v", opts.DBName, backend, res.Imported, res.Skipped, opts.ReplaceManagedAttrs))
	}

	// 5. Validate the ACTUAL target directory (`radiusd -d <radDir> -C`) before reporting success.
	if radBin, err := opts.lookPath("radiusd"); err == nil {
		out, vErr := opts.execCmd(radBin, "-d", radDir, "-C")
		if vErr != nil {
			report.ValidationOK = false
			report.ValidationStatus = "failed"
			report.Journal = append(report.Journal, JournalEntry{
				Step: "validate", Target: fmt.Sprintf("%s -d %s -C", radBin, radDir), Status: "failed",
				Detail: strings.TrimSpace(string(out)), Reversible: true,
			})
			return rollback(fmt.Sprintf("radiusd -d %s -C validation failed: %v (%s)", radDir, vErr, strings.TrimSpace(string(out))))
		}
		report.ValidationOK = true
		report.ValidationSkipped = false
		report.ValidationStatus = "passed"
		report.Journal = append(report.Journal, JournalEntry{
			Step: "validate", Target: fmt.Sprintf("%s -d %s -C", radBin, radDir), Status: "ok", Reversible: true,
		})
		report.Messages = append(report.Messages, fmt.Sprintf("radiusd -d %s -C validation passed", radDir))
	} else {
		report.ValidationOK = false
		report.ValidationSkipped = true
		report.ValidationStatus = "skipped"
		report.Journal = append(report.Journal, JournalEntry{
			Step: "validate", Target: "radiusd -d " + radDir + " -C", Status: "skipped",
			Detail:     "radiusd binary not found locally; validation was NOT executed",
			Reversible: true,
		})
		report.Messages = append(report.Messages, fmt.Sprintf("Validation SKIPPED (radiusd binary not found locally). Config applied to %s without local validation.", radDir))
	}

	// 6. Optional service restart.
	if opts.RestartRadiusd {
		out, rErr := opts.execCmd("/etc/init.d/radiusd", "restart")
		if rErr != nil {
			report.Journal = append(report.Journal, JournalEntry{
				Step: "service", Target: "/etc/init.d/radiusd", Status: "failed",
				Detail: strings.TrimSpace(string(out)), Reversible: false,
			})
			return rollback(fmt.Sprintf("radiusd restart failed: %v (%s)", rErr, strings.TrimSpace(string(out))))
		}
		report.ServiceReady = true
		report.Journal = append(report.Journal, JournalEntry{
			Step: "service", Target: "/etc/init.d/radiusd", Status: "ok", Reversible: false,
		})
		report.Messages = append(report.Messages, "radiusd restarted")
	}

	report.ConfigFixed = true
	report.Success = true
	if report.ValidationSkipped {
		report.Messages = append(report.Messages, fmt.Sprintf("Wizard applied changes WITHOUT local validation (backups kept at %s).", backupDir))
	} else {
		report.Messages = append(report.Messages, fmt.Sprintf("Wizard completed and validated successfully (backups kept at %s).", backupDir))
	}
	return report
}

func applyWizardSQLInit(opts WizardOptions) error {
	dialect, err := NormalizeDialect(opts.Backend)
	if err != nil {
		return err
	}
	schemaPath := strings.TrimSpace(opts.SchemaFile)
	if schemaPath == "" {
		schemaPath = filepath.Join(opts.RadDir, "mods-config", "sql", "main", dialect, "schema.sql")
	}
	cliArgs, envHint, err := buildSQLArgs(dialect, "", opts.DBName, opts.Host, opts.Port, opts.User)
	if err != nil {
		return err
	}
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		return fmt.Errorf("read schema %s: %w", schemaPath, err)
	}
	cliBin, pkgs := findSQLCLI(dialect)
	if cliBin == "" {
		return fmt.Errorf("DB CLI for %s not installed (required: %s)", dialect, strings.Join(pkgs, " "))
	}
	if dialect == "sqlite" {
		if err := os.MkdirAll(filepath.Dir(opts.DBName), 0755); err != nil {
			return err
		}
		if _, stErr := os.Stat(opts.DBName); stErr == nil {
			chkOut, cErr := opts.execCmd(cliBin, "-bail", "-batch", opts.DBName, "SELECT name FROM sqlite_master WHERE type='table' AND name='radcheck';")
			if cErr == nil && strings.TrimSpace(string(chkOut)) == "radcheck" {
				return nil // already initialized
			}
		}
	}
	out, err := opts.execStdin(cliBin, cliArgs, string(schemaBytes))
	if err != nil {
		return fmt.Errorf("%s failed: %v (%s)", formatCmdDisplay(cliBin, cliArgs, envHint), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// inspectMySQLTableEngines verifies that radcheck and radreply both use a transactional
// storage engine (InnoDB). Non-transactional engines (e.g. MyISAM, MEMORY, CSV, Aria) or
// indeterminate engine lookups fail closed before any write occurs.
func inspectMySQLTableEngines(opts WizardOptions, cliBin string) (string, error) {
	q := "SELECT TABLE_NAME, UPPER(COALESCE(ENGINE, '')) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('radcheck', 'radreply') ORDER BY TABLE_NAME;"
	qArgs, envHint, err := buildTSVQueryArgs("mysql", opts.DBName, opts.Host, opts.Port, opts.User, q)
	if err != nil {
		return "", err
	}
	out, rErr := opts.execCmd(cliBin, qArgs...)
	if rErr != nil {
		return "", fmt.Errorf("inspect MySQL/MariaDB table engines (%s): %v (%s)", formatCmdDisplay(cliBin, qArgs, envHint), rErr, strings.TrimSpace(string(out)))
	}
	engines := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		engines[strings.ToLower(strings.TrimSpace(parts[0]))] = strings.ToUpper(strings.TrimSpace(parts[1]))
	}
	for _, tbl := range []string{"radcheck", "radreply"} {
		eng, ok := engines[tbl]
		if !ok || eng == "" {
			return "", fmt.Errorf("table %s storage engine could not be determined; refusing import to protect atomicity", tbl)
		}
		if eng != "INNODB" {
			return eng, fmt.Errorf("table %s uses non-transactional storage engine %s (InnoDB required for atomic rollback); refusing import", tbl, eng)
		}
	}
	return "INNODB", nil
}

// snapshotSQLTablesHash computes a SHA-256 hash over radcheck and radreply rows without
// storing or logging any credential or user data. Used solely to verify whether a failed
// SQL import left the database unchanged, partially modified, or indeterminate.
func snapshotSQLTablesHash(opts WizardOptions, dialect, cliBin string) (string, error) {
	h := sha256.New()
	for _, tbl := range []string{"radcheck", "radreply"} {
		q := fmt.Sprintf("SELECT username, attribute, op, value FROM %s ORDER BY username, attribute, op, value;", tbl)
		qArgs, envHint, err := buildTSVQueryArgs(dialect, opts.DBName, opts.Host, opts.Port, opts.User, q)
		if err != nil {
			return "", err
		}
		out, rErr := opts.execCmd(cliBin, qArgs...)
		if rErr != nil {
			return "", fmt.Errorf("snapshot %s (%s): %v", tbl, formatCmdDisplay(cliBin, qArgs, envHint), rErr)
		}
		h.Write([]byte(tbl + "\x00"))
		lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
		sort.Strings(lines)
		for _, ln := range lines {
			if ln != "" {
				h.Write([]byte(ln + "\n"))
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isManagedAttr(attr string, list []string) bool {
	for _, a := range list {
		if strings.EqualFold(attr, a) {
			return true
		}
	}
	return false
}

func parseUserAttrsTSV(tsv string) map[string][]string {
	out := map[string][]string{}
	seen := map[string]map[string]bool{}
	for _, line := range strings.Split(tsv, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) < 2 {
			continue
		}
		user := strings.TrimSpace(parts[0])
		attr := strings.TrimSpace(parts[1])
		if user == "" || attr == "" {
			continue
		}
		if seen[user] == nil {
			seen[user] = map[string]bool{}
		}
		if !seen[user][attr] {
			seen[user][attr] = true
			out[user] = append(out[user], attr)
		}
	}
	return out
}

func inspectSQLUserConflicts(opts WizardOptions) ([]SQLUserConflict, error) {
	dialect, err := NormalizeDialect(opts.Backend)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.DBName) == "" {
		return nil, nil
	}
	cliBin, pkgs := findSQLCLI(dialect)
	if cliBin == "" {
		return nil, fmt.Errorf("DB CLI for %s not installed (required: %s)", dialect, strings.Join(pkgs, " "))
	}
	if dialect == "sqlite" {
		if _, stErr := os.Stat(opts.DBName); errors.Is(stErr, os.ErrNotExist) {
			return nil, nil
		}
	}
	queryAttrs := func(table string) (map[string][]string, error) {
		qArgs, envHint, qErr := buildTSVQueryArgs(dialect, opts.DBName, opts.Host, opts.Port, opts.User, fmt.Sprintf("SELECT username, attribute FROM %s ORDER BY username, id;", table))
		if qErr != nil {
			return nil, qErr
		}
		out, rErr := opts.execCmd(cliBin, qArgs...)
		if rErr != nil {
			return nil, fmt.Errorf("%s failed: %v (%s)", formatCmdDisplay(cliBin, qArgs, envHint), rErr, strings.TrimSpace(string(out)))
		}
		return parseUserAttrsTSV(string(out)), nil
	}
	rcMap, err := queryAttrs("radcheck")
	if err != nil {
		return nil, err
	}
	rrMap, err := queryAttrs("radreply")
	if err != nil {
		return nil, err
	}

	var conflicts []SQLUserConflict
	for _, u := range opts.Users {
		if !validUsername(u.Username) || (!u.Enabled && !opts.IncludeDisabled) {
			continue
		}
		rcAttrs := rcMap[u.Username]
		rrAttrs := rrMap[u.Username]
		if len(rcAttrs) == 0 && len(rrAttrs) == 0 {
			continue
		}
		hasCustom := false
		for _, a := range rcAttrs {
			if !isManagedAttr(a, netpilotManagedCheckAttrs) {
				hasCustom = true
			}
		}
		for _, a := range rrAttrs {
			if !isManagedAttr(a, netpilotManagedReplyAttrs) {
				hasCustom = true
			}
		}
		conflicts = append(conflicts, SQLUserConflict{
			Username:       u.Username,
			RadCheckAttrs:  rcAttrs,
			RadReplyAttrs:  rrAttrs,
			HasCustomAttrs: hasCustom,
		})
	}
	return conflicts, nil
}

func applyWizardSQLUsers(opts WizardOptions) sqlImportResult {
	dialect, err := NormalizeDialect(opts.Backend)
	if err != nil {
		return sqlImportResult{Outcome: "confirmed_no_writes", Err: err}
	}
	cliArgs, envHint, err := buildSQLArgs(dialect, "", opts.DBName, opts.Host, opts.Port, opts.User)
	if err != nil {
		return sqlImportResult{Outcome: "confirmed_no_writes", Err: err}
	}
	cliBin, pkgs := findSQLCLI(dialect)
	if cliBin == "" {
		return sqlImportResult{Outcome: "confirmed_no_writes", Err: fmt.Errorf("DB CLI for %s not installed (required: %s)", dialect, strings.Join(pkgs, " "))}
	}

	engine := dialect
	if dialect == "mysql" {
		eng, engErr := inspectMySQLTableEngines(opts, cliBin)
		if engErr != nil {
			return sqlImportResult{Outcome: "confirmed_no_writes", Engine: eng, Err: engErr}
		}
		engine = eng
	}

	conflicts, cErr := inspectSQLUserConflicts(opts)
	if cErr != nil {
		return sqlImportResult{Outcome: "confirmed_no_writes", Engine: engine, Err: fmt.Errorf("inspect existing SQL users: %w", cErr)}
	}
	existingSet := map[string]bool{}
	for _, c := range conflicts {
		existingSet[c.Username] = true
	}

	var toWrite []db.User
	skipped := 0
	for _, u := range opts.Users {
		if !validUsername(u.Username) || (!u.Enabled && !opts.IncludeDisabled) {
			continue
		}
		if existingSet[u.Username] && !opts.ReplaceManagedAttrs {
			skipped++
			continue
		}
		toWrite = append(toWrite, u)
	}
	if len(toWrite) == 0 {
		return sqlImportResult{Outcome: "ok", Imported: 0, Skipped: skipped, Engine: engine}
	}

	// Capture a read-only SHA-256 digest of radcheck/radreply before writing so any
	// failed import can verify whether rollback succeeded, partial writes remain, or outcome is unknown.
	sqliteMissingBefore := false
	if dialect == "sqlite" {
		if _, stErr := os.Stat(opts.DBName); errors.Is(stErr, os.ErrNotExist) {
			sqliteMissingBefore = true
		}
	}
	preHash, preHashErr := snapshotSQLTablesHash(opts, dialect, cliBin)

	sqlText, count := GenerateUserSQL(toWrite, dialect, opts.IncludeDisabled, opts.ReplaceManagedAttrs)
	out, execErr := opts.execStdin(cliBin, cliArgs, sqlText)
	if execErr != nil {
		baseErr := fmt.Errorf("%s failed: %v (%s)", formatCmdDisplay(cliBin, cliArgs, envHint), execErr, strings.TrimSpace(string(out)))
		if sqliteMissingBefore {
			if _, stErr := os.Stat(opts.DBName); errors.Is(stErr, os.ErrNotExist) {
				return sqlImportResult{Skipped: skipped, Outcome: "confirmed_no_writes", Engine: engine, Err: baseErr}
			}
		}
		if preHashErr != nil {
			return sqlImportResult{Skipped: skipped, Outcome: "unknown", Engine: engine, Err: fmt.Errorf("%w (pre-import verification unavailable: %v)", baseErr, preHashErr)}
		}
		postHash, postHashErr := snapshotSQLTablesHash(opts, dialect, cliBin)
		if postHashErr != nil {
			return sqlImportResult{Skipped: skipped, Outcome: "unknown", Engine: engine, Err: fmt.Errorf("%w (post-failure verification failed: %v)", baseErr, postHashErr)}
		}
		if postHash == preHash {
			return sqlImportResult{Skipped: skipped, Outcome: "confirmed_rollback", Engine: engine, Err: baseErr}
		}
		return sqlImportResult{Skipped: skipped, Outcome: "partial", Engine: engine, Err: fmt.Errorf("%w (database contents changed despite error; partial writes remain)", baseErr)}
	}
	return sqlImportResult{Imported: count, Skipped: skipped, Outcome: "ok", Engine: engine}
}
