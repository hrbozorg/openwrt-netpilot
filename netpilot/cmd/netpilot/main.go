package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/pbr"
	"netpilot/internal/portal"
	"netpilot/internal/radius"
	"netpilot/internal/tc"
	"netpilot/internal/uci"
)

const (
	httpShutdownTimeout       = 5 * time.Second
	handlerWaitTimeout        = 5 * time.Second
	coaShutdownTimeout        = 5 * time.Second
	enforcerShutdownTimeout   = 5 * time.Second
	accountingShutdownTimeout = 10 * time.Second
	acctOffDeliveryTimeout    = 5 * time.Second
	networkCleanupTimeout     = portal.DefaultNetworkCleanupTimeout
)

// requestTracker tracks active HTTP/HTTPS handlers so shutdown never closes the Store
// while a request handler is still running. Once Wait begins, draining is permanently true
// and any racing request receives 503 without invoking the underlying handler.
type requestTracker struct {
	mu       sync.Mutex
	cond     *sync.Cond
	active   int
	draining bool
}

func (t *requestTracker) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()
		if t.draining {
			t.mu.Unlock()
			w.Header().Set("Connection", "close")
			http.Error(w, "server shutting down", http.StatusServiceUnavailable)
			return
		}
		if t.cond == nil {
			t.cond = sync.NewCond(&t.mu)
		}
		t.active++
		t.mu.Unlock()

		defer func() {
			t.mu.Lock()
			t.active--
			if t.active == 0 && t.cond != nil {
				t.cond.Broadcast()
			}
			t.mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}

func (t *requestTracker) beginDrain() {
	t.mu.Lock()
	t.draining = true
	if t.cond == nil {
		t.cond = sync.NewCond(&t.mu)
	}
	t.mu.Unlock()
}

func (t *requestTracker) wait(timeout time.Duration) error {
	t.mu.Lock()
	t.draining = true
	if t.cond == nil {
		t.cond = sync.NewCond(&t.mu)
	}
	if t.active == 0 {
		t.mu.Unlock()
		return nil
	}
	t.mu.Unlock()

	done := make(chan struct{})
	go func() {
		t.mu.Lock()
		for t.active > 0 {
			t.cond.Wait()
		}
		t.mu.Unlock()
		close(done)
	}()
	if timeout <= 0 {
		<-done
		return nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		t.mu.Lock()
		rem := t.active
		t.mu.Unlock()
		return fmt.Errorf("timed out after %s waiting for %d active HTTP/HTTPS handler(s)", timeout, rem)
	}
}

type shutdownDeps struct {
	cancel         func()
	stopTLSIntake  func() bool // sets shuttingDown under lock; returns true if TLS listener was started
	httpSrv        *http.Server
	tlsSrv         *http.Server
	httpDone       <-chan struct{} // closed when HTTP listener exits (optional)
	tlsDone        <-chan struct{} // closed when TLS listener exits (if started)
	waitHandlers   func(time.Duration) error
	coaSrv         *radius.CoAServer
	stopCoAIntake  func() error
	waitCoA        func(time.Duration) error
	stopEnf        func(time.Duration) error
	shutAcct       func(time.Duration) error
	acctOff        func(time.Duration) portal.AccountingOffReport
	cleanupNet     func(context.Context) error
	closeStore     func() error
	httpTimeout    time.Duration
	handlerTimeout time.Duration
	coaTimeout     time.Duration
	enfTimeout     time.Duration
	acctTimeout    time.Duration
	acctOffTimeout time.Duration
	cleanupTimeout time.Duration
}

type shutdownReport struct {
	Clean             bool
	StoreClosed       bool
	NetworkCleaned    bool
	HandlersExited    bool
	CoAExited         bool
	EnforcerExited    bool
	AccountingDrained bool
	AccountingOff     portal.AccountingOffReport
	IncompleteReasons []string
}

func waitChanTimeout(ch <-chan struct{}, timeout time.Duration, label string) error {
	if ch == nil {
		return nil
	}
	if timeout <= 0 {
		<-ch
		return nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return nil
	case <-timer.C:
		return fmt.Errorf("timed out after %s waiting for %s", timeout, label)
	}
}

// runShutdown executes the strict, bounded, deadlock-free daemon teardown ordering:
//  1. Cancel background contexts (signal, Enforcer ctx, CoA ctx).
//  2. Stop HTTP, TLS, and CoA intake concurrently (sealing startTLS against races),
//     attempting forced connection Close() if graceful Shutdown() fails or times out.
//  3. Wait for HTTP/TLS listener exits and all in-flight HTTP/HTTPS handlers & CoA callbacks.
//  4. Stop the Enforcer and wait (bounded) for any active tick.
//  5. Permanently close the async Accounting Outbox flush gate and wait (bounded) for active flushes.
//  6. Emit synchronous Accounting-Off ONLY if the async Accounting flush worker exited cleanly.
//  7. Cleanup networking rules ONLY if HTTP/HTTPS handlers, CoA callbacks, and Enforcer all exited.
//  8. Close the Store ONLY if ALL tracked consumers (HTTP/HTTPS, CoA, Enforcer, Accounting) exited.
//
// NOTE on process exit: When runShutdown returns Clean=false, runMain returns a non-nil error so
// the daemon exits non-zero rather than silently reporting success. Skipping Store.Close() avoids
// concurrent close races while the process is alive; OS exit then forcibly terminates any still-blocked
// goroutines.
func runShutdown(d shutdownDeps) shutdownReport {
	httpTO := d.httpTimeout
	if httpTO <= 0 {
		httpTO = httpShutdownTimeout
	}
	handlerTO := d.handlerTimeout
	if handlerTO <= 0 {
		handlerTO = handlerWaitTimeout
	}
	coaTO := d.coaTimeout
	if coaTO <= 0 {
		coaTO = coaShutdownTimeout
	}
	enfTO := d.enfTimeout
	if enfTO <= 0 {
		enfTO = enforcerShutdownTimeout
	}
	acctTO := d.acctTimeout
	if acctTO <= 0 {
		acctTO = accountingShutdownTimeout
	}
	acctOffTO := d.acctOffTimeout
	if acctOffTO <= 0 {
		acctOffTO = acctOffDeliveryTimeout
	}
	cleanupTO := d.cleanupTimeout
	if cleanupTO <= 0 {
		cleanupTO = networkCleanupTimeout
	}

	rep := shutdownReport{
		HandlersExited:    true,
		CoAExited:         true,
		EnforcerExited:    true,
		AccountingDrained: true,
	}
	addIncomplete := func(reason string) {
		rep.IncompleteReasons = append(rep.IncompleteReasons, reason)
		log.Printf("netpilot shutdown INCOMPLETE: %s", reason)
	}

	// 1. Cancel contexts first.
	if d.cancel != nil {
		d.cancel()
	}

	// 2. Stop intake across TLS startup gate, CoA, HTTP, and HTTPS concurrently.
	tlsStarted := false
	if d.stopTLSIntake != nil {
		tlsStarted = d.stopTLSIntake()
	}
	stopCoA := d.stopCoAIntake
	if stopCoA == nil && d.coaSrv != nil {
		stopCoA = d.coaSrv.Stop
	}
	waitCoA := d.waitCoA
	if waitCoA == nil && d.coaSrv != nil {
		waitCoA = d.coaSrv.Wait
	}
	if stopCoA != nil {
		if err := stopCoA(); err != nil {
			log.Printf("netpilot CoA socket close error: %v", err)
		}
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), httpTO)
	defer cancel()
	var shutWG sync.WaitGroup
	if d.httpSrv != nil {
		shutWG.Add(1)
		go func() {
			defer shutWG.Done()
			if err := d.httpSrv.Shutdown(shutCtx); err != nil {
				log.Printf("netpilot HTTP graceful shutdown error (%v); forcing Close()", err)
				_ = d.httpSrv.Close()
			}
		}()
	}
	if d.tlsSrv != nil && (tlsStarted || d.stopTLSIntake == nil) {
		shutWG.Add(1)
		go func() {
			defer shutWG.Done()
			if err := d.tlsSrv.Shutdown(shutCtx); err != nil {
				log.Printf("netpilot HTTPS graceful shutdown error (%v); forcing Close()", err)
				_ = d.tlsSrv.Close()
			}
		}()
	}
	shutWG.Wait()

	// 3. Explicitly wait for listener exits and active HTTP/HTTPS handlers & CoA callbacks.
	if err := waitChanTimeout(d.httpDone, handlerTO, "HTTP listener exit"); err != nil {
		rep.HandlersExited = false
		addIncomplete(err.Error())
	}
	if tlsStarted {
		if err := waitChanTimeout(d.tlsDone, handlerTO, "HTTPS listener exit"); err != nil {
			rep.HandlersExited = false
			addIncomplete(err.Error())
		}
	}
	if d.waitHandlers != nil {
		if err := d.waitHandlers(handlerTO); err != nil {
			rep.HandlersExited = false
			addIncomplete(err.Error())
		}
	}
	if waitCoA != nil {
		if err := waitCoA(coaTO); err != nil {
			rep.CoAExited = false
			addIncomplete(err.Error())
		}
	}

	// 4. Stop Enforcer and wait (bounded) for active tick.
	if d.stopEnf != nil {
		if err := d.stopEnf(enfTO); err != nil {
			rep.EnforcerExited = false
			addIncomplete(err.Error())
		}
	}

	// 5. Permanently close async Accounting flush gate and wait (bounded) for active flushes.
	if d.shutAcct != nil {
		if err := d.shutAcct(acctTO); err != nil {
			rep.AccountingDrained = false
			addIncomplete(err.Error())
		}
	}

	// 6. Emit synchronous Accounting-Off ONLY if no async accounting flush timed out.
	if d.acctOff != nil {
		if !rep.AccountingDrained {
			rep.AccountingOff = portal.AccountingOffReport{
				Status: portal.AcctOffPersistFailed,
				Detail: "skipped synchronous Accounting-Off because an active accounting flush timed out",
			}
			addIncomplete(rep.AccountingOff.Detail)
		} else {
			offRep := d.acctOff(acctOffTO)
			rep.AccountingOff = offRep
			switch offRep.Status {
			case portal.AcctOffDisabled, portal.AcctOffDelivered:
				// Clean accounting-off outcome.
			case portal.AcctOffDeliveredCleanupIncomplete:
				addIncomplete(fmt.Sprintf("Accounting-Off delivered & target files durable (id=%s), but journal cleanup incomplete: %v", offRep.EventID, offRep.Err))
			case portal.AcctOffDeliveredPendingMaterialize:
				addIncomplete(fmt.Sprintf("Accounting-Off delivered & ACK journaled (id=%s), but target-file materialization incomplete: %v", offRep.EventID, offRep.Err))
			case portal.AcctOffDeliveredCommitUncertain:
				addIncomplete(fmt.Sprintf("Accounting-Off delivered & ACK journal renamed (id=%s), but dir fsync failed (ACK durability uncertain): %v", offRep.EventID, offRep.Err))
			case portal.AcctOffCommitUncertain:
				addIncomplete(fmt.Sprintf("Accounting-Off journal renamed (id=%s), but dir fsync failed (durability uncertain): %v", offRep.EventID, offRep.Err))
			case portal.AcctOffPersistedPendingDelivery:
				addIncomplete(fmt.Sprintf("Accounting-Off persisted pending delivery (id=%s): %v", offRep.EventID, offRep.Err))
			default:
				addIncomplete(fmt.Sprintf("Accounting-Off failed (%s): %s", offRep.Status, offRep.Detail))
			}
		}
	}

	// 7. Restore networking rules ONLY if no network-mutating consumer may still be active,
	// under ONE aggregate Context deadline covering all subsystems and commands.
	networkConsumersUnsafe := !rep.HandlersExited || !rep.CoAExited || !rep.EnforcerExited
	if d.cleanupNet != nil {
		if networkConsumersUnsafe {
			log.Printf("netpilot shutdown INCOMPLETE: skipping CleanupNetworking() while handler/CoA/enforcer may still be active (handlers=%v coa=%v enforcer=%v)",
				rep.HandlersExited, rep.CoAExited, rep.EnforcerExited)
		} else {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), cleanupTO)
			cErr := d.cleanupNet(cleanupCtx)
			cleanupCancel()
			if cErr != nil {
				rep.NetworkCleaned = false
				addIncomplete(fmt.Sprintf("network cleanup incomplete: %v", cErr))
			} else {
				rep.NetworkCleaned = true
			}
		}
	}

	// 8. Close Store ONLY if ALL tracked in-flight consumers exited cleanly.
	activeConsumersUnsafe := networkConsumersUnsafe || !rep.AccountingDrained
	if activeConsumersUnsafe {
		log.Printf("netpilot shutdown INCOMPLETE: skipping Store.Close() while tracked consumers may still be active (handlers=%v coa=%v enforcer=%v accounting=%v)",
			rep.HandlersExited, rep.CoAExited, rep.EnforcerExited, rep.AccountingDrained)
		rep.Clean = false
		rep.StoreClosed = false
		return rep
	}
	if d.closeStore != nil {
		if err := d.closeStore(); err != nil {
			addIncomplete(fmt.Sprintf("store close error: %v", err))
			rep.Clean = false
			rep.StoreClosed = false
			return rep
		}
		rep.StoreClosed = true
	}
	rep.Clean = len(rep.IncompleteReasons) == 0
	return rep
}

func main() {
	if err := runMain(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func runStandaloneCleanup(ifaces []string, cleanupFn func([]string) error, out io.Writer) error {
	if err := cleanupFn(ifaces); err != nil {
		_, _ = fmt.Fprintf(out, "netpilot: network cleanup FAILED (ifaces=%v): %v\n", ifaces, err)
		return fmt.Errorf("network cleanup failed: %w", err)
	}
	_, _ = fmt.Fprintf(out, "netpilot: network rules cleaned up (ifaces=%v)\n", ifaces)
	return nil
}

func runMain() error {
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
	storeDir := db.ResolveStoreDir(*dbPath)
	pbr.SetRecoveryFilePath(filepath.Join(storeDir, "pbr-recovery.json"))
	tc.SetRecoveryFilePath(filepath.Join(storeDir, "tc-recovery.json"))
	uci.SetOption114StatePath(filepath.Join(storeDir, "dhcp-option114-pending.json"))

	if *cleanup {
		return runStandaloneCleanup(ifaces, portal.CleanupNetworking, os.Stderr)
	}

	store, err := db.Open(*dbPath)
	if err != nil {
		log.Fatalf("failed to open db: %v", err)
	}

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

	var tracker requestTracker
	handler := tracker.wrap(srv.Routes())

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

	var tlsMu sync.Mutex
	var tlsStarted bool
	var shuttingDown bool
	tlsDone := make(chan struct{})
	httpDone := make(chan struct{})
	startTLS := func() {
		if !srv.Certs.Status().Present {
			return
		}
		tlsMu.Lock()
		if shuttingDown || tlsStarted {
			tlsMu.Unlock()
			return
		}
		tlsStarted = true
		tlsMu.Unlock()
		go func() {
			defer close(tlsDone)
			log.Printf("netpilot HTTPS listening on %s", *tlsListen)
			if err := tlsSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("HTTPS server error: %v", err)
			}
		}()
	}
	stopTLSIntake := func() bool {
		tlsMu.Lock()
		shuttingDown = true
		started := tlsStarted
		tlsMu.Unlock()
		return started
	}
	srv.OnCertReady = startTLS
	startTLS()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv.StartEnforcerCtx(ctx, 5*time.Second)
	srv.EmitAccountingOnOff("Accounting-On", 0)
	coaSrv, coaErr := srv.StartCoAServer(ctx)
	if coaErr != nil {
		log.Printf("netpilot radius coa error (%s): %v", srv.RadiusCoAListen, coaErr)
	} else if coaSrv != nil {
		log.Printf("netpilot radius coa listening on %s", coaSrv.Addr())
	}

	shutOnce := sync.Once{}
	shutDone := make(chan struct{})
	var shutRep shutdownReport
	doShutdown := func() {
		shutOnce.Do(func() {
			defer close(shutDone)
			log.Printf("netpilot shutting down cleanly...")
			tracker.beginDrain()
			rep := runShutdown(shutdownDeps{
				cancel:        stop,
				stopTLSIntake: stopTLSIntake,
				httpSrv:       httpSrv,
				tlsSrv:        tlsSrv,
				httpDone:      httpDone,
				tlsDone:       tlsDone,
				waitHandlers:  tracker.wait,
				coaSrv:        coaSrv,
				stopEnf:       srv.StopEnforcerWithTimeout,
				shutAcct:      srv.ShutdownAccountingWithTimeout,
				acctOff: func(to time.Duration) portal.AccountingOffReport {
					return srv.EmitAccountingOnOffReport("Accounting-Off", 6, to)
				}, // CauseAdminReset
				cleanupNet: srv.CleanupNetworkingContext,
				closeStore: store.Close,
			})
			shutRep = rep
			if rep.Clean {
				log.Printf("netpilot: shutdown complete; network rules restored and store closed")
			} else {
				log.Printf("netpilot: shutdown INCOMPLETE (%s); net_cleaned=%v store_closed=%v (exiting non-zero; OS exit terminates any remaining goroutines)",
					strings.Join(rep.IncompleteReasons, "; "), rep.NetworkCleaned, rep.StoreClosed)
			}
		})
	}

	go func() {
		<-ctx.Done()
		doShutdown()
	}()

	log.Printf("netpilot listening on %s (mode=%s, db=%s, ifaces=%v)", *listen, *mode, *dbPath, ifaces)
	err = httpSrv.ListenAndServe()
	close(httpDone)
	doShutdown()
	<-shutDone
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	if !shutRep.Clean {
		return fmt.Errorf("incomplete shutdown: %s", strings.Join(shutRep.IncompleteReasons, "; "))
	}
	return nil
}
