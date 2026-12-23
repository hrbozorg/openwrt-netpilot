package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"netpilot/internal/db"
	"netpilot/internal/portal"
	"netpilot/internal/radius"
	"netpilot/internal/uci"
)

// version is overridden at release build time via -ldflags "-X main.version=...".
var version = "dev"

type cliEnv struct {
	radiusDir   string
	skipNet     bool
	skipService bool
}

func defaultCLIEnv() cliEnv {
	return cliEnv{radiusDir: "/etc/freeradius3"}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `NetPilot %s — Quota, Captive Portal, FreeRADIUS & VPN PBR daemon for OpenWrt

Usage:
  netpilot <command> [subcommand] [options]
  netpilot [daemon flags]

Commands:
  run                Start the NetPilot HTTP/HTTPS portal & enforcer daemon (default)
  status             Show live service, nft/PBR/FreeRADIUS, DB, dependency & conflict status
                     (aliases: check, doctor)
  secret [length]    Generate a cryptographically random FreeRADIUS shared secret
                     Flags: -len <16..128> (default 32), -hex, -apply
  user               Manage local portal/RADIUS users (list, add, passwd, reset, enable, disable, del)
  session            Manage active sessions incl. remote RADIUS (list, kick)
  voucher            Generate, list, or export vouchers as CSV (gen, list, export)
  radius             RADIUS NAS client tools (mode, check, test, coa, disconnect, outbox)
                     (FreeRADIUS server admin lives in optional 'netpilot-radius-bridge')
  cleanup            Remove all NetPilot nftables, PBR, tc, and DHCP Option 114 rules
                     Flags: -iface <csv> (defaults to UCI netpilot.main.iface)
  version            Print NetPilot version and build platform
  help               Show this help message

Examples:
  netpilot status
  netpilot secret -apply
  netpilot radius mode external -server 127.0.0.1 -auth-port 1812 -acct-port 1813 -coa 127.0.0.1:3799
  netpilot radius test alice secret123
  netpilot radius coa -user alice -down 8000 -up 2000 -quota 5000
  netpilot radius disconnect -user alice
  netpilot user add reza StrongPass -down 4096 -up 2048 -quota 5000 -expire day -expire-val 30
  netpilot session list
  netpilot session kick 192.168.1.50
  netpilot voucher gen -count 10 -prefix CAFE -quota 2000 -expire day
  netpilot voucher export > vouchers.csv
  netpilot radius sync
  netpilot cleanup -iface br-lan

Daemon flags (used by /etc/init.d/netpilot or 'netpilot run'):
  -listen <addr>     HTTP listen address (UCI default)
  -tls-listen <addr> HTTPS listen address (UCI default)
  -cert-dir <path>   Directory for TLS certificates
  -theme-dir <path>  Directory for custom captive portal theme
  -db <path>         JSON store directory (or legacy .db path, mapped automatically)
  -iface <csv>       Comma-separated LAN/WLAN interfaces
  -secret <str>      FreeRADIUS shared secret
  -mode <mode>       Operating mode: quota_only, captive_portal, hybrid
  -outgoing <iface>  Default outgoing VPN/WAN interface (e.g. wg0, tun0, vpn-oc0)
  -kill-switch       Drop WAN traffic if default outgoing interface is down
  -cleanup           Legacy alias for 'netpilot cleanup'
`, version)
}

func generateSecret(length int, useHex bool) (string, error) {
	if length < 16 || length > 128 {
		return "", fmt.Errorf("length must be between 16 and 128 (got %d)", length)
	}
	if useHex {
		buf := make([]byte, (length+1)/2)
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		return hex.EncodeToString(buf)[:length], nil
	}
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	// URL-safe base64 (A-Za-z0-9-_) contains no whitespace, quotes, #, \, or shell metacharacters.
	return base64.RawURLEncoding.EncodeToString(buf)[:length], nil
}

func parseIfacesCSV(csv string) []string {
	var out []string
	for _, part := range strings.Split(csv, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runSecretCmd(args []string, stdout, stderr io.Writer, env cliEnv) int {
	fs := flag.NewFlagSet("secret", flag.ContinueOnError)
	fs.SetOutput(stderr)
	length := fs.Int("len", 32, "Secret length (16..128 characters)")
	useHex := fs.Bool("hex", false, "Output lowercase hexadecimal instead of base64url")
	apply := fs.Bool("apply", false, "Save secret to UCI (netpilot.main.radius_secret); never modifies /etc/freeradius3")
	_ = fs.String("db", "", "Deprecated (Core no longer writes /etc/freeradius3)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		fmt.Fprintln(stderr, "Usage: netpilot secret [-len N] [-hex] [-apply] [length]")
		return 2
	}
	if fs.NArg() == 1 {
		n, err := strconv.Atoi(fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "invalid length %q: %v\n", fs.Arg(0), err)
			return 2
		}
		*length = n
	}
	sec, err := generateSecret(*length, *useHex)
	if err != nil {
		fmt.Fprintf(stderr, "error generating secret: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, sec)
	if *apply {
		cfg := uci.Load("netpilot")
		cfg.RadiusSecret = sec
		if !env.skipService {
			if err := uci.SaveMain("netpilot", cfg); err != nil {
				fmt.Fprintf(stderr, "failed to save secret to UCI: %v\n", err)
				return 1
			}
			fmt.Fprintln(stderr, "Saved netpilot.main.radius_secret in UCI.")
		}
		fmt.Fprintln(stderr, "Note: This updates ONLY NetPilot's client-side credential (netpilot.main.radius_secret).")
		fmt.Fprintln(stderr, "NetPilot does not modify your RADIUS Server. Update the matching client secret on the RADIUS Server separately (or use the explicitly approved 'netpilot-radius-bridge wizard').")
	}
	return 0
}

func runStatusCmd(args []string, stdout, stderr io.Writer) int {
	cfg := uci.Load("netpilot")
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", cfg.DBPath, "JSON store directory (or legacy .db path)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	major := radius.OpenWrtMajor()
	if major == "" {
		major = "unknown"
	}
	fmt.Fprintf(stdout, "NetPilot %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(stdout, "OpenWrt major: %s | Package manager: %s\n", major, radius.PkgManager())
	fmt.Fprintf(stdout, "UCI: enabled=%v mode=%s listen=%s tls_listen=%s ifaces=%s\n",
		cfg.Enabled, cfg.Mode, cfg.Listen, cfg.TLSListen, strings.Join(cfg.Ifaces, ","))
	radMode := uci.NormalizeRadiusMode(cfg.RadiusMode)
	coaState := "disabled"
	if radMode != "off" && strings.TrimSpace(cfg.RadiusCoAListen) != "" {
		coaState = "enabled(" + cfg.RadiusCoAListen + ")"
	}
	acctSrv := cfg.RadiusAcctServer
	if acctSrv == "" {
		acctSrv = cfg.RadiusServer
	}
	fmt.Fprintf(stdout, "RADIUS: mode=%s auth=%s:%d acct=%s:%d coa=%s nas_id=%s nas_ip=%s strict_msg_auth=%v acct_on_off=%v\n",
		radMode, cfg.RadiusServer, cfg.RadiusAuthPort, acctSrv, cfg.RadiusAcctPort, coaState, cfg.RadiusNASID, cfg.RadiusNASIP, cfg.RadiusRequireMsgAuth, cfg.RadiusAcctOnOff)

	// Live runtime probes (read-only)
	npPID := probePid("netpilot")
	radPID := probePid("radiusd")
	nftState := "missing"
	if _, err := exec.LookPath("nft"); err == nil {
		if err := exec.Command("nft", "list", "table", "inet", "netpilot").Run(); err == nil {
			nftState = "active"
		}
	} else {
		nftState = "unavailable"
	}
	pbrRules := 0
	if _, err := exec.LookPath("ip"); err == nil {
		if out, err := exec.Command("ip", "rule", "show").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(strings.ToLower(line), "fwmark 0x4e50") {
					pbrRules++
				}
			}
		}
	}
	fmt.Fprintf(stdout, "Runtime: daemon=%s | local_radiusd=%s (this host only) | nft(inet netpilot)=%s | pbr_rules=%d\n",
		npPID, radPID, nftState, pbrRules)

	storeDir := db.ResolveStoreDir(*dbPath)
	if _, err := os.Stat(storeDir); err == nil {
		if store, err := db.Open(storeDir); err == nil {
			users, _ := store.ListUsers()
			enabledUsers, pendingUsers := 0, 0
			for _, u := range users {
				if u.PendingApproval {
					pendingUsers++
				} else if u.Enabled {
					enabledUsers++
				}
			}
			sessions, _ := store.ListActiveSessions()
			radSessions := 0
			for _, ss := range sessions {
				if ss.AuthSource == "radius" {
					radSessions++
				}
			}
			devs, _ := store.ListDevices()
			onlineDevs := 0
			for _, d := range devs {
				if d.Online && d.Policy != "unmanaged" {
					onlineDevs++
				}
			}
			vouchers, _ := store.ListVouchers()
			unusedV := 0
			for _, v := range vouchers {
				if v.Status == "unused" {
					unusedV++
				}
			}
			_ = store.Close()
			fmt.Fprintf(stdout, "Store (%s): users=%d (enabled=%d pending=%d) | sessions=%d (radius=%d) | devices=%d (online=%d) | vouchers=%d (unused=%d)\n",
				storeDir, len(users), enabledUsers, pendingUsers, len(sessions), radSessions, len(devs), onlineDevs, len(vouchers), unusedV)
			if ob, obErr := radius.NewAccountingOutbox(storeDir, radius.DefaultOutboxMaxEvents); obErr == nil {
				ost := ob.Status()
				fmt.Fprintf(stdout, "Accounting Outbox: pending=%d/%d acked=%d retries=%d overflow=%d\n",
					ost.PendingCount, ost.MaxEvents, ost.TotalAcked, ost.TotalRetries, ost.OverflowCount)
			}
		}
	} else {
		fmt.Fprintf(stdout, "Store (%s): not initialized yet\n", storeDir)
	}

	fmt.Fprintln(stdout, "\nDependencies:")
	for _, d := range radius.CheckDependencies() {
		status := "MISSING"
		if d.Installed {
			status = "OK"
		}
		line := fmt.Sprintf("  [%-7s] %s", status, d.Name)
		if d.Purpose != "" {
			line += " — " + d.Purpose
		}
		if d.Installed && d.Detail != "" {
			line += " (" + d.Detail + ")"
		}
		fmt.Fprintln(stdout, line)
	}

	conflicts := radius.CheckConflicts()
	fmt.Fprintln(stdout, "\nService Conflicts:")
	if len(conflicts) == 0 {
		fmt.Fprintln(stdout, "  [OK     ] No active SQM/UPnP conflicts detected")
	} else {
		for _, c := range conflicts {
			fmt.Fprintf(stdout, "  [CONFLICT] %s (%s) — %s\n", c.Service, c.Package, c.Detail)
		}
	}
	return 0
}

func probePid(name string) string {
	pidof, err := exec.LookPath("pidof")
	if err != nil {
		return "unknown"
	}
	out, err := exec.Command(pidof, name).Output()
	if err != nil {
		return "stopped"
	}
	self := strconv.Itoa(os.Getpid())
	var filtered []string
	for _, p := range strings.Fields(string(out)) {
		if p != self {
			filtered = append(filtered, p)
		}
	}
	if len(filtered) == 0 {
		return "stopped"
	}
	return "running(" + strings.Join(filtered, " ") + ")"
}

func runCleanupCmd(args []string, stdout, stderr io.Writer) int {
	cfg := uci.Load("netpilot")
	fs := flag.NewFlagSet("cleanup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	iface := fs.String("iface", strings.Join(cfg.Ifaces, ","), "Comma-separated LAN/WLAN interfaces")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	ifaces := parseIfacesCSV(*iface)
	portal.CleanupNetworking(ifaces)
	fmt.Fprintf(stdout, "netpilot: network rules cleaned up (ifaces=%v)\n", ifaces)
	return 0
}

// dispatchCLI executes standalone subcommands without starting the daemon.
// Returns handled=false (plus daemonArgs to parse) when the daemon should start normally.
func dispatchCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) (handled bool, exitCode int, daemonArgs []string) {
	return dispatchCLIWithEnv(args, stdin, stdout, stderr, defaultCLIEnv())
}

func dispatchCLIWithEnv(args []string, _ io.Reader, stdout, stderr io.Writer, env cliEnv) (handled bool, exitCode int, daemonArgs []string) {
	if len(args) == 0 {
		return false, 0, args
	}
	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	switch cmd {
	case "run":
		return false, 0, args[1:]
	case "help", "-h", "--help":
		printUsage(stdout)
		return true, 0, nil
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "netpilot %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return true, 0, nil
	case "status", "check", "doctor":
		return true, runStatusCmd(args[1:], stdout, stderr), nil
	case "secret", "gen-secret", "radius-secret":
		return true, runSecretCmd(args[1:], stdout, stderr, env), nil
	case "user", "users":
		return true, runUserCmd(args[1:], stdout, stderr, env), nil
	case "session", "sessions":
		return true, runSessionCmd(args[1:], stdout, stderr, env), nil
	case "voucher", "vouchers":
		return true, runVoucherCmd(args[1:], stdout, stderr), nil
	case "radius":
		return true, runRadiusCmd(args[1:], stdout, stderr, env), nil
	case "cleanup":
		return true, runCleanupCmd(args[1:], stdout, stderr), nil
	default:
		if strings.HasPrefix(args[0], "-") {
			return false, 0, args
		}
		fmt.Fprintf(stderr, "Unknown command: %s\nRun 'netpilot help' for usage.\n", args[0])
		return true, 1, nil
	}
}
