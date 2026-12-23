package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/pbr"
	"netpilot/internal/radius"
	"netpilot/internal/tc"
	"netpilot/internal/uci"
)

func openStore(dbOverride string) (*db.Store, string, error) {
	path := strings.TrimSpace(dbOverride)
	if path == "" {
		path = uci.Load("netpilot").DBPath
	}
	store, err := db.Open(path)
	return store, path, err
}

func clientOwnershipNote(stderr io.Writer) {
	if uci.NormalizeRadiusMode(uci.Load("netpilot").RadiusMode) != "off" {
		fmt.Fprintln(stderr, "note: updated NetPilot local store only. The configured RADIUS Server remains authoritative for its own users and policies; NetPilot does not automatically synchronize server-side records.")
	}
}

func cleanupClientLive(ip, mac string, ifaces []string, env cliEnv) {
	if env.skipNet {
		return
	}
	if ip != "" {
		pbr.RemoveClientRoute(ip)
		for _, ifc := range ifaces {
			tc.RemoveLimit(ifc, ip)
		}
	}
	if mac != "" {
		tc.RemoveAllowedMAC(mac)
	}
}

// --- netpilot user ---

func runUserCmd(args []string, stdout, stderr io.Writer, env cliEnv) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: netpilot user <list|add|passwd|reset|enable|disable|del> [options]")
		return 2
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "Usage: netpilot user <list|add|passwd|reset|enable|disable|del> [options]")
		return 0
	case "list", "ls":
		fs := flag.NewFlagSet("user list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "JSON store directory (or legacy .db path)")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		users, err := store.ListUsers()
		if err != nil {
			fmt.Fprintf(stderr, "list users: %v\n", err)
			return 1
		}
		if len(users) == 0 {
			fmt.Fprintln(stdout, "No users found.")
			return 0
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tUSERNAME\tSTATE\tDOWN/UP(Kbps)\tUSED/LIMIT(MB)\tEXPIRES\tOUTGOING")
		for _, u := range users {
			state := "enabled"
			if u.PendingApproval {
				state = "pending"
			} else if !u.Enabled {
				state = "disabled"
			}
			exp := "unlimited"
			if u.ExpiresAt != "" {
				exp = u.ExpiresAt
			} else if u.ExpireType != "" && u.ExpireType != "unlimited" {
				exp = fmt.Sprintf("%d %s", u.ExpireValue, u.ExpireType)
			}
			out := u.OutgoingIface
			if out == "" {
				out = "-"
			} else if u.KillSwitch {
				out += " [KS]"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%d/%d\t%d/%d\t%s\t%s\n",
				u.ID, u.Username, state, u.DownloadKbps, u.UploadKbps, u.TrafficUsedMB, u.TrafficLimitMB, exp, out)
		}
		_ = tw.Flush()
		return 0

	case "add":
		fs := flag.NewFlagSet("user add", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "SQLite database path")
		down := fs.Int("down", 0, "Download limit in Kbps (0 = unlimited)")
		up := fs.Int("up", 0, "Upload limit in Kbps (0 = unlimited)")
		quota := fs.Int64("quota", 0, "Traffic quota in MB (0 = unlimited)")
		expType := fs.String("expire", "unlimited", "Expiration policy: unlimited, day, week, year")
		expVal := fs.Int("expire-val", 1, "Expiration count for relative policy")
		shared := fs.Int("shared", 0, "Max simultaneous devices (0 = unlimited)")
		outIf := fs.String("outgoing", "", "Outgoing VPN/WAN interface override")
		ks := fs.Bool("kill-switch", false, "Enable VPN kill-switch")
		disabled := fs.Bool("disabled", false, "Create user in disabled state")
		// Support flags either before or after positional username/password via manual split.
		pos, flagArgs := splitPositionalAndFlags(rest)
		if err := fs.Parse(flagArgs); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if len(pos) < 2 {
			fmt.Fprintln(stderr, "Usage: netpilot user add <username> <password> [-down Kbps] [-up Kbps] [-quota MB] [-expire unlimited|day|week|year] [-expire-val N] [-shared N] [-outgoing iface] [-kill-switch] [-disabled] [-db path]")
			return 2
		}
		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		u := &db.User{
			Username:       strings.TrimSpace(pos[0]),
			Password:       pos[1],
			DownloadKbps:   *down,
			UploadKbps:     *up,
			TrafficLimitMB: *quota,
			ExpireType:     strings.TrimSpace(*expType),
			ExpireValue:    *expVal,
			SharedUsers:    *shared,
			OutgoingIface:  strings.TrimSpace(*outIf),
			KillSwitch:     *ks,
			Enabled:        !*disabled,
		}
		if err := store.CreateUser(u); err != nil {
			fmt.Fprintf(stderr, "create user failed: %v\n", err)
			return 1
		}
		clientOwnershipNote(stderr)
		if uci.NormalizeRadiusMode(uci.Load("netpilot").RadiusMode) == "external" {
			fmt.Fprintln(stderr, "note: radius_mode=external — portal logins authenticate against your external RADIUS server, not local users.json.")
		}
		fmt.Fprintf(stdout, "Created user %s (id=%d)\n", u.Username, u.ID)
		return 0

	case "passwd":
		pos, flagArgs := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("user passwd", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "SQLite database path")
		if err := fs.Parse(flagArgs); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if len(pos) < 2 {
			fmt.Fprintln(stderr, "Usage: netpilot user passwd <username> <new-password> [-db path]")
			return 2
		}
		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		u, err := store.GetUserByUsername(pos[0])
		if err != nil {
			fmt.Fprintf(stderr, "user %q not found\n", pos[0])
			return 1
		}
		u.Password = pos[1]
		if err := store.UpdateUser(u); err != nil {
			fmt.Fprintf(stderr, "update password failed: %v\n", err)
			return 1
		}
		clientOwnershipNote(stderr)
		fmt.Fprintf(stdout, "Password updated for %s\n", u.Username)
		return 0

	case "reset", "enable", "disable", "del", "delete":
		pos, flagArgs := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "SQLite database path")
		if err := fs.Parse(flagArgs); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if len(pos) < 1 {
			fmt.Fprintf(stderr, "Usage: netpilot user %s <username> [-db path]\n", sub)
			return 2
		}
		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		u, err := store.GetUserByUsername(pos[0])
		if err != nil {
			fmt.Fprintf(stderr, "user %q not found\n", pos[0])
			return 1
		}
		cfg := uci.Load("netpilot")
		switch sub {
		case "reset":
			u.TrafficUsedMB = 0
			if u.ExpireType != "" && u.ExpireType != "unlimited" && u.ExpireType != "custom" {
				u.ExpiresAt = db.ComputeExpiresAt(u.ExpireType, u.ExpireValue, u.ExpireCalendar, u.ExpireDate)
			}
			if err := store.UpdateUser(u); err != nil {
				fmt.Fprintf(stderr, "reset user failed: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "Reset usage/expiry for %s\n", u.Username)
		case "enable":
			u.Enabled = true
			u.PendingApproval = false
			if err := store.UpdateUser(u); err != nil {
				fmt.Fprintf(stderr, "enable user failed: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "Enabled %s\n", u.Username)
		case "disable":
			u.Enabled = false
			if err := store.UpdateUser(u); err != nil {
				fmt.Fprintf(stderr, "disable user failed: %v\n", err)
				return 1
			}
			disconnectUserSessions(store, u.Username, cfg, env)
			fmt.Fprintf(stdout, "Disabled %s\n", u.Username)
		case "del", "delete":
			disconnectUserSessions(store, u.Username, cfg, env)
			if err := store.DeleteUser(u.ID); err != nil {
				fmt.Fprintf(stderr, "delete user failed: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "Deleted %s\n", u.Username)
		}
		clientOwnershipNote(stderr)
		return 0

	default:
		fmt.Fprintf(stderr, "Unknown user subcommand: %s\nUsage: netpilot user <list|add|passwd|reset|enable|disable|del>\n", sub)
		return 2
	}
}

func disconnectUserSessions(store *db.Store, username string, cfg uci.Config, env cliEnv) {
	sessions, err := store.ListActiveSessions()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: list active sessions failed: %v\n", err)
		return
	}
	ps, _ := store.GetPortalSettings()
	acctOn := ps != nil && ps.RadiusAccounting
	for _, sess := range sessions {
		if sess.Username != username {
			continue
		}
		if err := kickOneSession(store, sess, cfg, acctOn || sess.AuthSource == "radius", env); err != nil {
			fmt.Fprintf(os.Stderr, "warning: kick session id=%d failed: %v\n", sess.ID, err)
		}
	}
}

func kickOneSession(store *db.Store, sess db.Session, cfg uci.Config, sendAcct bool, env cliEnv) error {
	var pending *db.PendingAccountingStop
	if sendAcct {
		if sess.PendingStop != nil {
			pending = sess.PendingStop
		} else {
			dur := 0
			if st, err := time.Parse(time.RFC3339, sess.StartedAt); err == nil {
				dur = int(time.Since(st).Seconds())
				if dur < 0 {
					dur = 0
				}
			}
			pending = &db.PendingAccountingStop{
				EventID:        "stop-" + sess.EffectiveAcctSessionID() + "-" + strconv.FormatInt(sess.ID, 10),
				Cause:          radius.CauseAdminReset,
				SessionTimeSec: dur,
				BytesIn:        sess.BytesIn,
				BytesOut:       sess.BytesOut,
				RequestedAt:    time.Now().UTC().Format(time.RFC3339),
			}
		}
		// 1. Persist durable Stop intent BEFORE deactivation or live teardown.
		if err := store.SetSessionPendingStop(sess.ID, pending); err != nil {
			return fmt.Errorf("persist PendingStop for session %d: %w", sess.ID, err)
		}
		if list, err := store.ListPendingStopSessions(); err == nil {
			for i := range list {
				if list[i].ID == sess.ID && list[i].PendingStop != nil {
					pending = list[i].PendingStop
					break
				}
			}
		}
	}

	// 2. Deactivate session BEFORE sending Accounting-Stop.
	if err := store.DeactivateSession(sess.ID); err != nil {
		return fmt.Errorf("deactivate session %d: %w", sess.ID, err)
	}

	// 3. Tear down live kernel rules and MAC cookie.
	cleanupClientLive(sess.IP, sess.MAC, cfg.Ifaces, env)
	if sess.MAC != "" {
		_ = store.DeleteMACCookie(sess.MAC)
	}

	// 4. Durably enqueue Stop into the Accounting Outbox (never fall back to unpersisted direct send).
	if pending != nil {
		ob, err := radius.NewAccountingOutbox(store.Dir(), radius.DefaultOutboxMaxEvents)
		if err != nil {
			return fmt.Errorf("accounting outbox unavailable (Stop retained in PendingStop for sid=%s): %w", sess.EffectiveAcctSessionID(), err)
		}
		cCfg := radius.ClientConfig{
			Server:                 cfg.RadiusServer,
			AcctServer:             cfg.RadiusAcctServer,
			AcctPort:               cfg.RadiusAcctPort,
			NASID:                  cfg.RadiusNASID,
			NASIP:                  cfg.RadiusNASIP,
			Secret:                 cfg.RadiusSecret,
			AllowInsecureNoMsgAuth: !cfg.RadiusRequireMsgAuth,
		}
		nasIP, _ := cCfg.EffectiveNASIP(true)
		if nasIP == "" && sess.NASIPAddress != "" {
			nasIP = sess.NASIPAddress
		}
		nasID := cCfg.NASID
		if sess.NASIdentifier != "" {
			nasID = sess.NASIdentifier
		}
		evTime := time.Now().UTC().Unix()
		if t, pErr := time.Parse(time.RFC3339, pending.RequestedAt); pErr == nil {
			evTime = t.Unix()
		}
		if _, err := ob.Enqueue(radius.AccountingEvent{
			ID:             pending.EventID,
			StatusType:     "Stop",
			Username:       sess.Username,
			SessionID:      sess.EffectiveAcctSessionID(),
			IP:             sess.IP,
			MAC:            sess.MAC,
			NASID:          nasID,
			NASIP:          nasIP,
			BytesIn:        pending.BytesIn,
			BytesOut:       pending.BytesOut,
			SessionTimeSec: pending.SessionTimeSec,
			TermCause:      pending.Cause,
			EventTime:      evTime,
		}); err != nil {
			return fmt.Errorf("enqueue Stop failed (retained in PendingStop for sid=%s): %w", sess.EffectiveAcctSessionID(), err)
		}
		if err := store.SetSessionPendingStop(sess.ID, nil); err != nil {
			fmt.Fprintf(os.Stderr, "warning: clear PendingStop sid=%s failed (idempotent retry safe): %v\n", sess.EffectiveAcctSessionID(), err)
		}
		if !env.skipNet {
			if _, _, err := ob.ProcessDue(cCfg, 16); err != nil {
				fmt.Fprintf(os.Stderr, "warning: accounting outbox flush failed: %v\n", err)
			}
		}
	}
	return nil
}

// --- netpilot session ---

func runSessionCmd(args []string, stdout, stderr io.Writer, env cliEnv) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: netpilot session <list|kick> [options]")
		return 2
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "Usage: netpilot session <list|kick> [options]")
		return 0
	case "list", "ls":
		fs := flag.NewFlagSet("session list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "JSON store directory (or legacy .db path)")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		sessions, err := store.ListActiveSessions()
		if err != nil {
			fmt.Fprintf(stderr, "list sessions: %v\n", err)
			return 1
		}
		if len(sessions) == 0 {
			fmt.Fprintln(stdout, "No active sessions.")
			return 0
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tUSERNAME\tSRC\tIP\tMAC\tLIMIT(MB)\tSPEED(D/U)\tUSED(MB)\tSTARTED")
		for _, s := range sessions {
			src := s.AuthSource
			if src == "" {
				src = "local"
			}
			lim := "-"
			if s.TrafficLimitBytes > 0 {
				lim = fmt.Sprintf("%.0f", float64(s.TrafficLimitBytes)/(1024*1024))
			}
			spd := "-"
			if s.DownloadKbps > 0 || s.UploadKbps > 0 {
				spd = fmt.Sprintf("%d/%d", s.DownloadKbps, s.UploadKbps)
			}
			usedMB := float64(s.BytesIn+s.BytesOut) / (1024 * 1024)
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%.2f\t%s\n",
				s.ID, s.Username, src, s.IP, s.MAC, lim, spd, usedMB, s.StartedAt)
		}
		_ = tw.Flush()
		return 0

	case "kick", "disconnect":
		pos, flagArgs := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("session kick", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "JSON store directory (or legacy .db path)")
		if err := fs.Parse(flagArgs); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if len(pos) < 1 {
			fmt.Fprintln(stderr, "Usage: netpilot session kick <id|username|ip|mac> [-db path]")
			return 2
		}
		target := strings.TrimSpace(pos[0])
		targetLow := strings.ToLower(target)
		targetID, isID := strconv.ParseInt(target, 10, 64)

		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		sessions, err := store.ListActiveSessions()
		if err != nil {
			fmt.Fprintf(stderr, "list sessions: %v\n", err)
			return 1
		}
		cfg := uci.Load("netpilot")
		ps, _ := store.GetPortalSettings()
		sendAcct := ps != nil && ps.RadiusAccounting
		kicked := 0
		hadErr := false
		for _, s := range sessions {
			if (isID == nil && s.ID == targetID) ||
				s.Username == target ||
				s.IP == target ||
				(s.MAC != "" && strings.ToLower(s.MAC) == targetLow) {
				if err := kickOneSession(store, s, cfg, sendAcct || s.AuthSource == "radius", env); err != nil {
					fmt.Fprintf(stderr, "Disconnect session id=%d failed: %v\n", s.ID, err)
					hadErr = true
					continue
				}
				fmt.Fprintf(stdout, "Disconnected session id=%d user=%s ip=%s mac=%s\n", s.ID, s.Username, s.IP, s.MAC)
				kicked++
			}
		}
		if hadErr {
			return 1
		}
		if kicked == 0 {
			fmt.Fprintf(stderr, "No active session matched %q\n", target)
			return 1
		}
		return 0

	default:
		fmt.Fprintf(stderr, "Unknown session subcommand: %s\nUsage: netpilot session <list|kick>\n", sub)
		return 2
	}
}

// --- netpilot voucher ---

func runVoucherCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: netpilot voucher <gen|list|export> [options]")
		return 2
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "Usage: netpilot voucher <gen|list|export> [options]")
		return 0
	case "gen", "generate":
		fs := flag.NewFlagSet("voucher gen", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "JSON store directory (or legacy .db path)")
		count := fs.Int("count", 5, "Number of vouchers to generate (1..500)")
		prefix := fs.String("prefix", "NP", "Voucher code prefix")
		batch := fs.String("batch", "", "Batch label")
		profileID := fs.Int64("profile", 0, "Profile ID to copy settings from")
		down := fs.Int("down", 0, "Download limit in Kbps")
		up := fs.Int("up", 0, "Upload limit in Kbps")
		quota := fs.Int64("quota", 1000, "Traffic quota in MB")
		expType := fs.String("expire", "day", "Expiration type: unlimited, day, week, year")
		expVal := fs.Int("expire-val", 1, "Expiration count")
		shared := fs.Int("shared", 0, "Max simultaneous devices")
		outIf := fs.String("outgoing", "", "Outgoing VPN/WAN interface")
		ks := fs.Bool("kill-switch", false, "Enable VPN kill-switch")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if *count < 1 || *count > 500 {
			fmt.Fprintf(stderr, "count must be between 1 and 500 (got %d)\n", *count)
			return 2
		}
		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		if *profileID > 0 {
			prof, pErr := store.GetProfileByID(*profileID)
			if pErr != nil {
				fmt.Fprintf(stderr, "profile %d not found\n", *profileID)
				return 1
			}
			*down = prof.DownloadKbps
			*up = prof.UploadKbps
			*quota = prof.TrafficLimitMB
			*expType = prof.ExpireType
			*expVal = prof.ExpireValue
			*shared = prof.SharedUsers
			*outIf = prof.OutgoingIface
			*ks = prof.KillSwitch
		}
		for i := 0; i < *count; i++ {
			v := db.Voucher{
				Code:           db.GenerateVoucherCode(*prefix),
				ProfileID:      *profileID,
				DownloadKbps:   *down,
				UploadKbps:     *up,
				TrafficLimitMB: *quota,
				ExpireType:     strings.TrimSpace(*expType),
				ExpireValue:    *expVal,
				SharedUsers:    *shared,
				OutgoingIface:  strings.TrimSpace(*outIf),
				KillSwitch:     *ks,
				Status:         "unused",
				BatchLabel:     strings.TrimSpace(*batch),
			}
			if err := store.CreateVoucher(&v); err != nil {
				fmt.Fprintf(stderr, "create voucher failed: %v\n", err)
				return 1
			}
			fmt.Fprintln(stdout, v.Code)
		}
		return 0

	case "list", "ls":
		fs := flag.NewFlagSet("voucher list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "JSON store directory (or legacy .db path)")
		status := fs.String("status", "all", "Filter by status: all, unused, active, expired")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		list, err := store.ListVouchers()
		if err != nil {
			fmt.Fprintf(stderr, "list vouchers: %v\n", err)
			return 1
		}
		filter := strings.ToLower(strings.TrimSpace(*status))
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		shown := 0
		for _, v := range list {
			if filter != "" && filter != "all" && strings.ToLower(v.Status) != filter {
				continue
			}
			if shown == 0 {
				fmt.Fprintln(tw, "ID\tCODE\tSTATUS\tBATCH\tDOWN/UP(Kbps)\tQUOTA(MB)\tEXPIRES")
			}
			exp := v.ExpiresAt
			if exp == "" {
				exp = fmt.Sprintf("%d %s", v.ExpireValue, v.ExpireType)
			}
			batch := v.BatchLabel
			if batch == "" {
				batch = "-"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d/%d\t%d\t%s\n",
				v.ID, v.Code, v.Status, batch, v.DownloadKbps, v.UploadKbps, v.TrafficLimitMB, exp)
			shown++
		}
		if shown == 0 {
			fmt.Fprintln(stdout, "No matching vouchers.")
			return 0
		}
		_ = tw.Flush()
		return 0

	case "export", "csv":
		fs := flag.NewFlagSet("voucher export", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "JSON store directory (or legacy .db path)")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		store, _, err := openStore(*dbPath)
		if err != nil {
			fmt.Fprintf(stderr, "open db: %v\n", err)
			return 1
		}
		defer store.Close()
		list, err := store.ListVouchers()
		if err != nil {
			fmt.Fprintf(stderr, "list vouchers: %v\n", err)
			return 1
		}
		w := csv.NewWriter(stdout)
		_ = w.Write([]string{"code", "status", "batch_label", "download_kbps", "upload_kbps", "traffic_limit_mb", "expire_type", "expire_value", "expires_at", "used_by_mac"})
		for _, v := range list {
			_ = w.Write([]string{
				v.Code,
				v.Status,
				v.BatchLabel,
				strconv.Itoa(v.DownloadKbps),
				strconv.Itoa(v.UploadKbps),
				strconv.FormatInt(v.TrafficLimitMB, 10),
				v.ExpireType,
				strconv.Itoa(v.ExpireValue),
				v.ExpiresAt,
				v.UsedByMAC,
			})
		}
		w.Flush()
		return 0

	default:
		fmt.Fprintf(stderr, "Unknown voucher subcommand: %s\nUsage: netpilot voucher <gen|list|export>\n", sub)
		return 2
	}
}

// --- netpilot radius ---

func runRadiusCmd(args []string, stdout, stderr io.Writer, env cliEnv) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: netpilot radius <mode|sync|check|test|coa|disconnect> [options]")
		return 2
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, `Usage: netpilot radius <mode|check|outbox|test|coa|disconnect> [options]
  mode [off|managed|external] [-server host] [-acct-server host] [-auth-port 1812] [-acct-port 1813]
       [-coa addr] [-coa-clients cidrs] [-nas-id id] [-nas-ip ipv4] [-require-msg-auth=true|false] [-acct-on-off=true|false]
  check [-db path]          Validate Core RADIUS client configuration and outbox state
  outbox [-db path]         Show persistent Accounting Outbox queue & retry diagnostics
  test <username> <password> [-server host] [-port 1812] [-secret str] [-nas id] [-nas-ip ipv4]
  coa [-user U|-session ID|-ip IP|-mac MAC] [-down Kbps] [-up Kbps] [-quota MB] [-session-timeout Sec] [-idle-timeout Sec] [-addr host:port]
  disconnect [-user U|-session ID|-ip IP|-mac MAC] [-addr host:port] [-secret str]

FreeRADIUS server administration (files sync, dictionaries, SQL init/sync, wizard, radiusd -C) lives in
the optional 'netpilot-radius-bridge' package.`)
		return 0
	case "mode":
		pos, flagArgs := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("radius mode", flag.ContinueOnError)
		fs.SetOutput(stderr)
		server := fs.String("server", "", "RADIUS auth server IP/hostname")
		acctServer := fs.String("acct-server", "", "Optional separate RADIUS accounting server")
		authPort := fs.Int("auth-port", 0, "RADIUS auth UDP port (default 1812)")
		acctPort := fs.Int("acct-port", 0, "RADIUS acct UDP port (default 1813)")
		coa := fs.String("coa", "", "CoA/Disconnect UDP listen address (e.g. 127.0.0.1:3799)")
		coaClients := fs.String("coa-clients", "", "Comma-separated allowed CoA source IPs/CIDRs")
		nasID := fs.String("nas-id", "", "RADIUS NAS-Identifier")
		nasIP := fs.String("nas-ip", "", "Explicit IPv4 NAS-IP-Address")
		reqMA := fs.String("require-msg-auth", "", "Require Message-Authenticator (true|false; default true)")
		acctOnOff := fs.String("acct-on-off", "", "Emit Accounting-On/Off on start/stop (true|false)")
		if err := fs.Parse(flagArgs); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		cfg := uci.Load("netpilot")
		if len(pos) == 0 && *server == "" && *acctServer == "" && *authPort == 0 && *acctPort == 0 && *coa == "" && *coaClients == "" && *nasID == "" && *nasIP == "" && *reqMA == "" && *acctOnOff == "" {
			fmt.Fprintf(stdout, "mode=%s server=%s acct_server=%s auth_port=%d acct_port=%d coa_listen=%s coa_clients=%s nas_id=%s nas_ip=%s require_msg_auth=%v acct_on_off=%v\n",
				uci.NormalizeRadiusMode(cfg.RadiusMode), cfg.RadiusServer, cfg.RadiusAcctServer, cfg.RadiusAuthPort, cfg.RadiusAcctPort, cfg.RadiusCoAListen, cfg.RadiusCoAClients, cfg.RadiusNASID, cfg.RadiusNASIP, cfg.RadiusRequireMsgAuth, cfg.RadiusAcctOnOff)
			return 0
		}
		if len(pos) >= 1 {
			m := strings.ToLower(strings.TrimSpace(pos[0]))
			if m != "off" && m != "managed" && m != "external" {
				fmt.Fprintf(stderr, "invalid radius mode %q (choose: off, managed, external)\n", pos[0])
				return 2
			}
			cfg.RadiusMode = m
		}
		if *server != "" {
			cfg.RadiusServer = strings.TrimSpace(*server)
		}
		if *acctServer != "" {
			cfg.RadiusAcctServer = strings.TrimSpace(*acctServer)
		}
		if *authPort > 0 && *authPort <= 65535 {
			cfg.RadiusAuthPort = *authPort
		}
		if *acctPort > 0 && *acctPort <= 65535 {
			cfg.RadiusAcctPort = *acctPort
		}
		if *coa != "" {
			cfg.RadiusCoAListen = strings.TrimSpace(*coa)
		}
		if *coaClients != "" {
			cfg.RadiusCoAClients = strings.TrimSpace(*coaClients)
		}
		if *nasID != "" {
			cfg.RadiusNASID = strings.TrimSpace(*nasID)
		}
		if *nasIP != "" {
			cfg.RadiusNASIP = strings.TrimSpace(*nasIP)
		}
		if *reqMA != "" {
			b, err := strconv.ParseBool(strings.TrimSpace(*reqMA))
			if err != nil {
				fmt.Fprintf(stderr, "invalid -require-msg-auth value %q (use true or false)\n", *reqMA)
				return 2
			}
			cfg.RadiusRequireMsgAuth = b
		}
		if *acctOnOff != "" {
			b, err := strconv.ParseBool(strings.TrimSpace(*acctOnOff))
			if err != nil {
				fmt.Fprintf(stderr, "invalid -acct-on-off value %q (use true or false)\n", *acctOnOff)
				return 2
			}
			cfg.RadiusAcctOnOff = b
		}
		if !env.skipService {
			if err := uci.SaveMain("netpilot", cfg); err != nil {
				fmt.Fprintf(stderr, "failed to save UCI config: %v\n", err)
				return 1
			}
		}
		fmt.Fprintf(stdout, "Updated RADIUS config: mode=%s server=%s:%d/%d coa=%s nas_id=%s nas_ip=%s strict_msg_auth=%v acct_on_off=%v (restart netpilot to apply)\n",
			cfg.RadiusMode, cfg.RadiusServer, cfg.RadiusAuthPort, cfg.RadiusAcctPort, cfg.RadiusCoAListen, cfg.RadiusNASID, cfg.RadiusNASIP, cfg.RadiusRequireMsgAuth, cfg.RadiusAcctOnOff)
		return 0

	case "sync":
		fmt.Fprintln(stderr, "Automatic or direct RADIUS Server synchronization is disabled.")
		fmt.Fprintln(stderr, "NetPilot is a RADIUS Client / NAS and never silently modifies your RADIUS Server's users or configs.")
		fmt.Fprintln(stderr, "Manage users directly on your RADIUS Server, or use the previewed, explicitly approved 'netpilot-radius-bridge wizard' workflow.")
		return 1

	case "outbox":
		fs := flag.NewFlagSet("radius outbox", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "JSON store directory (or legacy .db path)")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		cfg := uci.Load("netpilot")
		path := strings.TrimSpace(*dbPath)
		if path == "" {
			path = cfg.DBPath
		}
		storeDir := db.ResolveStoreDir(path)
		ob, err := radius.NewAccountingOutbox(storeDir, radius.DefaultOutboxMaxEvents)
		if err != nil {
			fmt.Fprintf(stderr, "open accounting outbox: %v\n", err)
			return 1
		}
		st := ob.Status()
		fmt.Fprintf(stdout, "Outbox Dir: %s\n", st.Dir)
		fmt.Fprintf(stdout, "Pending: %d / %d\n", st.PendingCount, st.MaxEvents)
		fmt.Fprintf(stdout, "Totals: enqueued=%d acked=%d retries=%d overflow=%d corrupt_backups=%d\n",
			st.TotalEnqueued, st.TotalAcked, st.TotalRetries, st.OverflowCount, st.CorruptBackups)
		if st.OldestCreatedAt != "" {
			fmt.Fprintf(stdout, "Oldest Pending: %s (next_retry=%s)\n", st.OldestCreatedAt, st.NextRetryAt)
		}
		if st.LastSentAt != "" || st.LastAckAt != "" {
			fmt.Fprintf(stdout, "Last Sent: %s | Last Ack: %s\n", st.LastSentAt, st.LastAckAt)
		}
		if st.LastOnAt != "" || st.LastOffAt != "" {
			fmt.Fprintf(stdout, "Last Accounting-On: %s | Last Accounting-Off: %s\n", st.LastOnAt, st.LastOffAt)
		}
		if st.LastError != "" {
			fmt.Fprintf(stdout, "Last Error: %s\n", st.LastError)
		}
		return 0

	case "check":
		fs := flag.NewFlagSet("radius check", flag.ContinueOnError)
		fs.SetOutput(stderr)
		dbPath := fs.String("db", "", "JSON store directory (or legacy .db path)")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		cfg := uci.Load("netpilot")
		cCfg := radius.ClientConfig{
			Server:                 cfg.RadiusServer,
			AcctServer:             cfg.RadiusAcctServer,
			AuthPort:               cfg.RadiusAuthPort,
			AcctPort:               cfg.RadiusAcctPort,
			NASID:                  cfg.RadiusNASID,
			NASIP:                  cfg.RadiusNASIP,
			Secret:                 cfg.RadiusSecret,
			AllowInsecureNoMsgAuth: !cfg.RadiusRequireMsgAuth,
		}
		mode := uci.NormalizeRadiusMode(cfg.RadiusMode)
		fmt.Fprintf(stdout, "Core RADIUS Mode: %s\n", mode)
		fmt.Fprintf(stdout, "Auth Server: %s:%d | Acct Server: %s:%d\n", cCfg.Server, cCfg.AuthPort, cCfg.EffectiveAcctServer(), cCfg.AcctPort)
		fmt.Fprintf(stdout, "NAS-Identifier: %s | Strict Message-Authenticator: %v | Accounting-On/Off: %v\n",
			cCfg.NASID, cfg.RadiusRequireMsgAuth, cfg.RadiusAcctOnOff)
		issues := 0
		if mode != "off" {
			if nasIP, err := cCfg.EffectiveNASIP(true); err != nil {
				fmt.Fprintf(stdout, "  [WARN] NAS-IP-Address: %v\n", err)
				issues++
			} else {
				fmt.Fprintf(stdout, "  [OK  ] NAS-IP-Address: %s\n", nasIP)
			}
			if cfg.RadiusSecret == "" || cfg.RadiusSecret == "netpilot-secret" {
				fmt.Fprintln(stdout, "  [WARN] Shared secret is empty or using default 'netpilot-secret' (run 'netpilot secret -apply').")
				issues++
			} else {
				fmt.Fprintln(stdout, "  [OK  ] Custom shared secret configured")
			}
			if !cfg.RadiusRequireMsgAuth {
				fmt.Fprintln(stdout, "  [WARN] radius_require_msg_auth=0 (legacy insecure mode enabled)")
				issues++
			}
			if strings.HasPrefix(cfg.RadiusCoAListen, "0.0.0.0:") || strings.HasPrefix(cfg.RadiusCoAListen, "[::]:") {
				if strings.TrimSpace(cfg.RadiusCoAClients) == "" {
					fmt.Fprintln(stdout, "  [INFO] CoA listens on wildcard interface; allowed sources default to loopback + configured RADIUS server(s).")
				}
			}
		}
		path := strings.TrimSpace(*dbPath)
		if path == "" {
			path = cfg.DBPath
		}
		if ob, err := radius.NewAccountingOutbox(db.ResolveStoreDir(path), radius.DefaultOutboxMaxEvents); err == nil {
			ost := ob.Status()
			fmt.Fprintf(stdout, "  [INFO] Outbox: pending=%d/%d overflow=%d\n", ost.PendingCount, ost.MaxEvents, ost.OverflowCount)
		}
		fmt.Fprintln(stdout, "Scope: This checks LOCAL client settings and outbox state only. Remote RADIUS server modules, SQL drivers, and dictionaries cannot be inspected via standard RADIUS.")
		fmt.Fprintln(stdout, "Tip: Use 'netpilot radius test <user> <pass>' to verify protocol-level reachability and reply attributes. For a LOCAL FreeRADIUS directory, run 'netpilot-radius-bridge doctor -dir <path>'.")
		if issues > 0 {
			return 1
		}
		return 0

	case "coa":
		fs := flag.NewFlagSet("radius coa", flag.ContinueOnError)
		fs.SetOutput(stderr)
		addr := fs.String("addr", "", "CoA target UDP addr (defaults to UCI radius_coa_listen)")
		secret := fs.String("secret", "", "Shared secret (defaults to UCI radius_secret)")
		user := fs.String("user", "", "Username")
		sessID := fs.String("session", "", "Acct-Session-Id")
		ip := fs.String("ip", "", "Framed-IP-Address")
		mac := fs.String("mac", "", "Calling-Station-Id")
		down := fs.Int("down", -1, "New download limit in Kbps")
		up := fs.Int("up", -1, "New upload limit in Kbps")
		quotaMB := fs.Int64("quota", -1, "New total traffic limit in MB (64-bit Gigawords)")
		sessTimeout := fs.Int("session-timeout", -1, "New Session-Timeout in seconds")
		idleTimeout := fs.Int("idle-timeout", -1, "New Idle-Timeout in seconds")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if *user == "" && *sessID == "" && *ip == "" && *mac == "" {
			fmt.Fprintln(stderr, "Usage: netpilot radius coa [-user U|-session ID|-ip IP|-mac MAC] [-down Kbps] [-up Kbps] [-quota MB] [-session-timeout Sec] [-idle-timeout Sec]")
			return 2
		}
		cfg := uci.Load("netpilot")
		target := strings.TrimSpace(*addr)
		if target == "" {
			target = strings.TrimSpace(cfg.RadiusCoAListen)
		}
		if target == "" {
			fmt.Fprintln(stderr, "CoA target address not configured (pass -addr host:port or set radius_coa_listen).")
			return 1
		}
		sec := *secret
		if sec == "" {
			sec = cfg.RadiusSecret
		}
		req := radius.CoARequest{
			Username:  *user,
			SessionID: *sessID,
			IP:        *ip,
			MAC:       *mac,
		}
		if *down >= 0 {
			req.HasDown, req.DownloadKbps = true, *down
		}
		if *up >= 0 {
			req.HasUp, req.UploadKbps = true, *up
		}
		if *quotaMB >= 0 {
			req.HasLimit, req.TrafficLimitBytes = true, *quotaMB*1024*1024
		}
		if *sessTimeout >= 0 {
			req.HasSessionTimeout, req.SessionTimeoutSec = true, *sessTimeout
		}
		if *idleTimeout >= 0 {
			req.HasIdleTimeout, req.IdleTimeoutSec = true, *idleTimeout
		}
		ack, msg, err := radius.SendCoAPacketWithOpts(target, sec, req, 2*time.Second, !cfg.RadiusRequireMsgAuth)
		if msg != "" {
			fmt.Fprintln(stdout, msg)
		}
		if err != nil {
			fmt.Fprintf(stderr, "CoA failed: %v\n", err)
			return 1
		}
		if !ack {
			return 1
		}
		return 0

	case "disconnect":
		fs := flag.NewFlagSet("radius disconnect", flag.ContinueOnError)
		fs.SetOutput(stderr)
		addr := fs.String("addr", "", "Disconnect target UDP addr (defaults to UCI radius_coa_listen)")
		secret := fs.String("secret", "", "Shared secret (defaults to UCI radius_secret)")
		user := fs.String("user", "", "Username")
		sessID := fs.String("session", "", "Acct-Session-Id")
		ip := fs.String("ip", "", "Framed-IP-Address")
		mac := fs.String("mac", "", "Calling-Station-Id")
		if err := fs.Parse(rest); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if *user == "" && *sessID == "" && *ip == "" && *mac == "" {
			fmt.Fprintln(stderr, "Usage: netpilot radius disconnect [-user U] [-session ID] [-ip IP] [-mac MAC] [-addr host:port] [-secret str]")
			return 2
		}
		cfg := uci.Load("netpilot")
		target := strings.TrimSpace(*addr)
		if target == "" {
			target = strings.TrimSpace(cfg.RadiusCoAListen)
		}
		if target == "" {
			fmt.Fprintln(stderr, "Disconnect target address not configured (pass -addr host:port or set radius_coa_listen).")
			return 1
		}
		sec := *secret
		if sec == "" {
			sec = cfg.RadiusSecret
		}
		ack, out, err := radius.SendDisconnectPacketWithOpts(target, sec, *user, *sessID, *ip, *mac, 2*time.Second, !cfg.RadiusRequireMsgAuth)
		if out != "" {
			fmt.Fprintln(stdout, out)
		}
		if err != nil {
			fmt.Fprintf(stderr, "disconnect failed: %v\n", err)
			return 1
		}
		if !ack {
			return 1
		}
		return 0

	case "test":
		pos, flagArgs := splitPositionalAndFlags(rest)
		fs := flag.NewFlagSet("radius test", flag.ContinueOnError)
		fs.SetOutput(stderr)
		server := fs.String("server", "", "RADIUS server IP/host override")
		port := fs.Int("port", 0, "RADIUS auth port override")
		secret := fs.String("secret", "", "Shared secret override")
		nasID := fs.String("nas", "", "NAS-Identifier override")
		nasIP := fs.String("nas-ip", "", "Explicit IPv4 NAS-IP-Address override")
		if err := fs.Parse(flagArgs); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 2
		}
		if len(pos) < 2 {
			fmt.Fprintln(stderr, "Usage: netpilot radius test <username> <password> [-server host] [-port 1812] [-secret str] [-nas id] [-nas-ip ipv4]")
			return 2
		}
		cfg := uci.Load("netpilot")
		cCfg := radius.ClientConfig{
			Server:                 cfg.RadiusServer,
			AcctServer:             cfg.RadiusAcctServer,
			AuthPort:               cfg.RadiusAuthPort,
			AcctPort:               cfg.RadiusAcctPort,
			NASID:                  cfg.RadiusNASID,
			NASIP:                  cfg.RadiusNASIP,
			Secret:                 cfg.RadiusSecret,
			AllowInsecureNoMsgAuth: !cfg.RadiusRequireMsgAuth,
		}
		if *server != "" {
			cCfg.Server = strings.TrimSpace(*server)
		}
		if *port > 0 && *port <= 65535 {
			cCfg.AuthPort = *port
		}
		if *secret != "" {
			cCfg.Secret = *secret
		}
		if *nasID != "" {
			cCfg.NASID = strings.TrimSpace(*nasID)
		}
		if *nasIP != "" {
			cCfg.NASIP = strings.TrimSpace(*nasIP)
		}
		rep, err := radius.Authenticate(cCfg, pos[0], pos[1], "127.0.0.1", "")
		if err != nil {
			fmt.Fprintf(stderr, "RADIUS auth failed: %v\n", err)
			return 1
		}
		if !rep.Accepted {
			fmt.Fprintf(stdout, "REJECTED (%s)\n", rep.ReplyMessage)
			return 1
		}
		fmt.Fprintf(stdout, "ACCEPTED down=%dkbps up=%dkbps limit_bytes=%d session_timeout=%ds idle_timeout=%ds filter_id=%q\n",
			rep.DownloadKbps, rep.UploadKbps, rep.TrafficLimitBytes, rep.SessionTimeoutSec, rep.IdleTimeoutSec, rep.FilterID)
		if rep.DownloadKbps == 0 && rep.UploadKbps == 0 && rep.TrafficLimitBytes == 0 && rep.SessionTimeoutSec == 0 && rep.IdleTimeoutSec == 0 && rep.FilterID == "" {
			fmt.Fprintln(stdout, "  [INFO] No optional policy reply attributes (WISPr/MikroTik/ChilliSpot/Session-Timeout/Idle-Timeout/Filter-Id) were received in Access-Accept.")
			fmt.Fprintln(stdout, "         This does not identify which server module is installed; verify your RADIUS Server reply policy if shaping or quotas are expected.")
		}
		return 0

	default:
		fmt.Fprintf(stderr, "Unknown radius subcommand: %s\nUsage: netpilot radius <mode|sync|check|test|coa|disconnect>\n", sub)
		return 2
	}
}

// splitPositionalAndFlags separates positional args from flags so users can type
// either `user add alice pw -down 1024` or `user add -down 1024 alice pw`.
func splitPositionalAndFlags(args []string) (pos []string, flags []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(a, "=") && isValueFlag(name) && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			pos = append(pos, a)
		}
	}
	return pos, flags
}

func isValueFlag(name string) bool {
	switch name {
	case "db", "down", "up", "quota", "expire", "expire-val", "shared", "outgoing", "dir",
		"server", "acct-server", "port", "auth-port", "acct-port", "coa", "coa-clients", "nas", "nas-id", "nas-ip", "secret", "addr", "user", "session", "ip", "mac", "session-timeout", "idle-timeout", "require-msg-auth", "acct-on-off":
		return true
	}
	return false
}
