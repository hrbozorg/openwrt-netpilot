package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/portal"
	"netpilot/internal/uci"
)

func main() {
	handled, exitCode, daemonArgs := dispatchCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if handled {
		os.Exit(exitCode)
	}

	cfg := uci.Load("netpilot")

	flag.Usage = func() { printUsage(os.Stderr) }
	listen := flag.String("listen", cfg.Listen, "HTTP listen address")
	tlsListen := flag.String("tls-listen", cfg.TLSListen, "HTTPS listen address (used when cert exists)")
	certDir := flag.String("cert-dir", cfg.CertDir, "Directory for SSL certificates")
	themeDir := flag.String("theme-dir", cfg.ThemeDir, "Directory for custom captive portal theme")
	dbPath := flag.String("db", cfg.DBPath, "JSON store directory path (legacy .db paths are mapped automatically)")
	iface := flag.String("iface", strings.Join(cfg.Ifaces, ","), "Comma-separated LAN/WLAN interfaces")
	secret := flag.String("secret", cfg.RadiusSecret, "FreeRADIUS shared secret")
	mode := flag.String("mode", cfg.Mode, "Operating mode: quota_only, captive_portal, hybrid")
	outgoing := flag.String("outgoing", cfg.DefaultOutgoing, "Default outgoing interface (e.g. wg0, tun0, vpn-oc0)")
	killSwitch := flag.Bool("kill-switch", cfg.DefaultKillSwitch, "Drop WAN traffic if default outgoing interface is down")
	cleanup := flag.Bool("cleanup", false, "Remove all NetPilot firewall, PBR, tc, and DHCP Option 114 rules and exit")
	_ = flag.CommandLine.Parse(daemonArgs)

	ifaces := parseIfacesCSV(*iface)

	if *cleanup {
		portal.CleanupNetworking(ifaces)
		log.Printf("netpilot: network rules cleaned up (ifaces=%v)", ifaces)
		return
	}

	store, err := db.Open(*dbPath)
	if err != nil {
		log.Fatalf("failed to open db: %v", err)
	}
	defer store.Close()

	// Sync UCI guest & global defaults into the JSON store on startup (preserving active global period window)
	_ = store.UpdateGuestConfig(&cfg.Guest)
	if curG, err := store.GetGlobalConfig(); err == nil && curG.Period == cfg.Global.Period && curG.PeriodResetAt != "" {
		cfg.Global.PeriodResetAt = curG.PeriodResetAt
	}
	_ = store.UpdateGlobalConfig(&cfg.Global)

	srv := portal.NewServer(store, ifaces, *secret, *certDir)
	srv.ThemeDir = *themeDir
	srv.Mode = *mode
	srv.RadiusMode = uci.NormalizeRadiusMode(cfg.RadiusMode)
	srv.RadiusServer = cfg.RadiusServer
	srv.RadiusAcctServer = cfg.RadiusAcctServer
	srv.RadiusAuthPort = cfg.RadiusAuthPort
	srv.RadiusAcctPort = cfg.RadiusAcctPort
	srv.RadiusCoAListen = cfg.RadiusCoAListen
	srv.RadiusCoAClients = cfg.RadiusCoAClients
	srv.RadiusNASID = cfg.RadiusNASID
	srv.RadiusNASIP = cfg.RadiusNASIP
	srv.RadiusRequireMsgAuth = cfg.RadiusRequireMsgAuth
	srv.RadiusAcctOnOff = cfg.RadiusAcctOnOff
	srv.DefaultOutgoing = *outgoing
	srv.DefaultKillSwitch = *killSwitch
	srv.ListenPort = uci.ExtractPort(*listen, "8085")
	srv.TLSListenPort = uci.ExtractPort(*tlsListen, "8443")
	handler := srv.Routes()

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	tlsSrv := &http.Server{
		Addr:              *tlsListen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: srv.Certs.GetCertificate,
		},
	}

	var tlsOnce sync.Once
	startTLS := func() {
		if !srv.Certs.Status().Present {
			return
		}
		tlsOnce.Do(func() {
			go func() {
				log.Printf("netpilot HTTPS listening on %s", *tlsListen)
				if err := tlsSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("HTTPS server error: %v", err)
				}
			}()
		})
	}
	srv.OnCertReady = startTLS
	startTLS()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv.StartEnforcerCtx(ctx, 5*time.Second)
	srv.EmitAccountingOnOff("Accounting-On", 0)
	if coaSrv, coaErr := srv.StartCoAServer(ctx); coaErr != nil {
		log.Printf("netpilot radius coa error (%s): %v", srv.RadiusCoAListen, coaErr)
	} else if coaSrv != nil {
		log.Printf("netpilot radius coa listening on %s", coaSrv.Addr())
	}

	go func() {
		<-ctx.Done()
		log.Printf("netpilot shutting down cleanly...")
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		_ = tlsSrv.Shutdown(shutCtx)
	}()

	log.Printf("netpilot listening on %s (mode=%s, db=%s, ifaces=%v)", *listen, *mode, *dbPath, ifaces)
	err = httpSrv.ListenAndServe()
	srv.StopEnforcer()
	srv.EmitAccountingOnOff("Accounting-Off", 6) // CauseAdminReset
	srv.CleanupNetworking()
	log.Printf("netpilot: network rules restored to pre-install state")
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
