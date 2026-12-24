package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/portal"
	"netpilot/internal/radius"
)

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
}

func TestRunShutdownOrderAndAccountingGate(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "daemon-shut.db"))
	if err != nil {
		t.Fatal(err)
	}
	srv := portal.NewServer(store, []string{"br-lan"}, "strong-secret-shut-01", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusAcctOnOff = true
	srv.RadiusServer = "127.0.0.1"

	ob, err := radius.NewAccountingOutbox(store.Dir(), 32)
	if err != nil {
		t.Fatal(err)
	}
	srv.Outbox = ob

	var mu sync.Mutex
	var order []string
	record := func(step string) {
		mu.Lock()
		order = append(order, step)
		mu.Unlock()
	}

	var acctOffSent atomic.Bool
	ob.SetSendFunc(func(_ radius.ClientConfig, ev radius.AccountingEvent) error {
		if ev.StatusType == "Accounting-Off" {
			acctOffSent.Store(true)
		}
		return nil
	})

	tlsDone := make(chan struct{})
	httpDone := make(chan struct{})
	close(tlsDone)
	close(httpDone)

	rep := runShutdown(shutdownDeps{
		cancel:        func() { record("cancel") },
		stopTLSIntake: func() bool { record("stop-tls-intake"); return true },
		stopCoAIntake: func() error { record("stop-coa-intake"); return nil },
		httpDone:      httpDone,
		tlsDone:       tlsDone,
		waitHandlers:  func(time.Duration) error { record("wait-handlers"); return nil },
		waitCoA:       func(time.Duration) error { record("wait-coa"); return nil },
		stopEnf:       func(time.Duration) error { record("stop-enforcer"); return nil },
		shutAcct: func(to time.Duration) error {
			record("shutdown-accounting")
			return srv.ShutdownAccountingWithTimeout(to)
		},
		acctOff: func(to time.Duration) portal.AccountingOffReport {
			record("accounting-off")
			return srv.EmitAccountingOnOffReport("Accounting-Off", 6, to)
		},
		cleanupNet: func(context.Context) error { record("cleanup-net"); return nil },
		closeStore: func() error { record("close-store"); return store.Close() },
	})
	if !rep.Clean || !rep.NetworkCleaned || !rep.StoreClosed {
		t.Fatalf("expected clean shutdown with cleaned net and closed store, got %+v", rep)
	}

	want := []string{
		"cancel",
		"stop-tls-intake",
		"stop-coa-intake",
		"wait-handlers",
		"wait-coa",
		"stop-enforcer",
		"shutdown-accounting",
		"accounting-off",
		"cleanup-net",
		"close-store",
	}
	mu.Lock()
	got := append([]string(nil), order...)
	mu.Unlock()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("shutdown order mismatch:\n got: %v\nwant: %v", got, want)
	}
	if !acctOffSent.Load() {
		t.Fatal("expected Accounting-Off emitted synchronously during shutdown after closing async gate")
	}
}

func TestShutdownWaitsForBlockedHTTPHTTPSAndCoA(t *testing.T) {
	var tracker requestTracker
	httpStarted := make(chan struct{})
	httpRelease := make(chan struct{})
	httpsStarted := make(chan struct{})
	httpsRelease := make(chan struct{})
	var storeClosed atomic.Bool
	var httpDoneFlag atomic.Bool
	var httpsDoneFlag atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/http-block", func(w http.ResponseWriter, r *http.Request) {
		close(httpStarted)
		<-httpRelease
		if storeClosed.Load() {
			t.Error("store closed while HTTP handler still running")
		}
		httpDoneFlag.Store(true)
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/https-block", func(w http.ResponseWriter, r *http.Request) {
		close(httpsStarted)
		<-httpsRelease
		if storeClosed.Load() {
			t.Error("store closed while HTTPS handler still running")
		}
		httpsDoneFlag.Store(true)
		w.WriteHeader(http.StatusOK)
	})
	handler := tracker.wrap(mux)

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: handler}
	httpDone := make(chan struct{})
	go func() {
		defer close(httpDone)
		_ = httpSrv.Serve(httpLn)
	}()

	tlsCfg := selfSignedTLSConfig(t)
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	tlsSrv := &http.Server{Handler: handler}
	tlsDone := make(chan struct{})
	go func() {
		defer close(tlsDone)
		_ = tlsSrv.Serve(tlsLn)
	}()

	// Trigger blocked HTTP & HTTPS requests.
	go func() {
		_, _ = http.Get("http://" + httpLn.Addr().String() + "/http-block")
	}()
	httpsClient := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	go func() {
		_, _ = httpsClient.Get("https://" + tlsLn.Addr().String() + "/https-block")
	}()

	<-httpStarted
	<-httpsStarted

	// CoA server with a blocked callback gate simulated via waitCoA.
	coaRelease := make(chan struct{})
	var coaDoneFlag atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	coaSrv, err := radius.StartCoAServer(ctx, "127.0.0.1:0", "strong-coa-test-01", radius.CoAHandlers{})
	if err != nil {
		t.Fatal(err)
	}

	var tlsMu sync.Mutex
	shuttingDown := false
	tlsStarted := true
	stopTLSIntake := func() bool {
		tlsMu.Lock()
		shuttingDown = true
		started := tlsStarted
		tlsMu.Unlock()
		return started
	}

	repCh := make(chan shutdownReport, 1)
	go func() {
		tracker.beginDrain()
		repCh <- runShutdown(shutdownDeps{
			cancel:        cancel,
			stopTLSIntake: stopTLSIntake,
			httpSrv:       httpSrv,
			tlsSrv:        tlsSrv,
			httpDone:      httpDone,
			tlsDone:       tlsDone,
			waitHandlers:  tracker.wait,
			coaSrv:        coaSrv,
			waitCoA: func(to time.Duration) error {
				<-coaRelease
				if storeClosed.Load() {
					t.Error("store closed while CoA callback still running")
				}
				coaDoneFlag.Store(true)
				return coaSrv.Wait(to)
			},
			closeStore: func() error {
				if !httpDoneFlag.Load() || !httpsDoneFlag.Load() || !coaDoneFlag.Load() {
					t.Error("store closed before HTTP, HTTPS, and CoA handlers exited")
				}
				storeClosed.Store(true)
				return nil
			},
			httpTimeout:    300 * time.Millisecond,
			handlerTimeout: 2 * time.Second,
			coaTimeout:     2 * time.Second,
		})
	}()

	// Shutdown MUST still be waiting while handlers/callback are blocked.
	select {
	case rep := <-repCh:
		t.Fatalf("runShutdown finished prematurely while handlers blocked: %+v", rep)
	case <-time.After(120 * time.Millisecond):
	}
	if storeClosed.Load() {
		t.Fatal("store must not close while handlers are blocked")
	}

	// Unblock all three; verify clean shutdown and closed store.
	close(httpRelease)
	close(httpsRelease)
	close(coaRelease)

	select {
	case rep := <-repCh:
		if !rep.Clean || !rep.StoreClosed {
			t.Fatalf("expected clean shutdown after unblocking, got %+v", rep)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("runShutdown did not complete after unblocking")
	}

	// Verify startTLS race guard sees shuttingDown==true.
	tlsMu.Lock()
	if !shuttingDown {
		t.Fatal("expected shuttingDown=true after stopTLSIntake")
	}
	tlsMu.Unlock()
}

func TestShutdownIncompleteSkipsStoreClose(t *testing.T) {
	var tracker requestTracker
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)

	srv := &http.Server{
		Handler: tracker.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
		})),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpDone := make(chan struct{})
	go func() {
		defer close(httpDone)
		_ = srv.Serve(ln)
	}()

	go func() {
		_, _ = http.Get("http://" + ln.Addr().String() + "/")
	}()
	<-started

	var storeClosed atomic.Bool
	var netCleaned atomic.Bool
	tracker.beginDrain()
	rep := runShutdown(shutdownDeps{
		httpSrv:        srv,
		httpDone:       httpDone,
		waitHandlers:   tracker.wait,
		httpTimeout:    50 * time.Millisecond,
		handlerTimeout: 50 * time.Millisecond,
		cleanupNet: func(context.Context) error {
			netCleaned.Store(true)
			return nil
		},
		closeStore: func() error {
			storeClosed.Store(true)
			return nil
		},
	})
	if rep.Clean || rep.StoreClosed || rep.NetworkCleaned || rep.HandlersExited || len(rep.IncompleteReasons) == 0 {
		t.Fatalf("expected incomplete shutdown skipping net cleanup & store close, got %+v", rep)
	}
	if netCleaned.Load() {
		t.Fatal("CleanupNetworking MUST be skipped when active HTTP handler timed out")
	}
	if storeClosed.Load() {
		t.Fatal("store.Close MUST be skipped when active handlers timed out")
	}
}

func TestShutdownGatesCleanupOnCoAEnforcerAndAccountingTimeouts(t *testing.T) {
	t.Run("coa_timeout_skips_cleanup_and_store_close", func(t *testing.T) {
		var netCleaned, storeClosed atomic.Bool
		rep := runShutdown(shutdownDeps{
			waitCoA:    func(time.Duration) error { return context.DeadlineExceeded },
			cleanupNet: func(context.Context) error { netCleaned.Store(true); return nil },
			closeStore: func() error { storeClosed.Store(true); return nil },
		})
		if rep.Clean || rep.CoAExited || rep.NetworkCleaned || rep.StoreClosed || netCleaned.Load() || storeClosed.Load() {
			t.Fatalf("CoA timeout must block cleanupNet & store.Close: %+v", rep)
		}
	})

	t.Run("enforcer_timeout_skips_cleanup_and_store_close", func(t *testing.T) {
		var netCleaned, storeClosed atomic.Bool
		rep := runShutdown(shutdownDeps{
			stopEnf:    func(time.Duration) error { return context.DeadlineExceeded },
			cleanupNet: func(context.Context) error { netCleaned.Store(true); return nil },
			closeStore: func() error { storeClosed.Store(true); return nil },
		})
		if rep.Clean || rep.EnforcerExited || rep.NetworkCleaned || rep.StoreClosed || netCleaned.Load() || storeClosed.Load() {
			t.Fatalf("Enforcer timeout must block cleanupNet & store.Close: %+v", rep)
		}
	})

	t.Run("accounting_flush_timeout_skips_acct_off_and_store_close", func(t *testing.T) {
		var acctOffCalled, storeClosed atomic.Bool
		rep := runShutdown(shutdownDeps{
			shutAcct: func(time.Duration) error { return context.DeadlineExceeded },
			acctOff: func(time.Duration) portal.AccountingOffReport {
				acctOffCalled.Store(true)
				return portal.AccountingOffReport{Status: portal.AcctOffDelivered}
			},
			cleanupNet: func(context.Context) error { return nil },
			closeStore: func() error { storeClosed.Store(true); return nil },
		})
		if rep.Clean || rep.AccountingDrained || rep.StoreClosed || acctOffCalled.Load() || storeClosed.Load() {
			t.Fatalf("Accounting timeout must skip sync Accounting-Off & store.Close: %+v", rep)
		}
	})

	t.Run("acct_off_pending_never_reports_clean_true", func(t *testing.T) {
		rep := runShutdown(shutdownDeps{
			acctOff: func(time.Duration) portal.AccountingOffReport {
				return portal.AccountingOffReport{
					Status:  portal.AcctOffPersistedPendingDelivery,
					EventID: "nas-accounting-off-1",
					Err:     context.DeadlineExceeded,
				}
			},
			cleanupNet: func(context.Context) error { return nil },
			closeStore: func() error { return nil },
		})
		if rep.Clean || !rep.NetworkCleaned || !rep.StoreClosed {
			t.Fatalf("expected Clean=false (pending delivery) with safe net/store teardown, got %+v", rep)
		}
		if rep.AccountingOff.Status != portal.AcctOffPersistedPendingDelivery {
			t.Fatalf("expected persisted_pending_delivery, got %+v", rep.AccountingOff)
		}
	})

	t.Run("acct_off_delivered_pending_materialize_never_reports_clean_true", func(t *testing.T) {
		rep := runShutdown(shutdownDeps{
			acctOff: func(time.Duration) portal.AccountingOffReport {
				return portal.AccountingOffReport{
					Status:  portal.AcctOffDeliveredPendingMaterialize,
					EventID: "nas-accounting-off-2",
					Err:     context.DeadlineExceeded,
				}
			},
			cleanupNet: func(context.Context) error { return nil },
			closeStore: func() error { return nil },
		})
		if rep.Clean || !rep.NetworkCleaned || !rep.StoreClosed {
			t.Fatalf("expected Clean=false on delivered_pending_materialize, got %+v", rep)
		}
	})

	t.Run("acct_off_delivered_cleanup_incomplete_and_commit_uncertain", func(t *testing.T) {
		for _, st := range []portal.AccountingOffStatus{
			portal.AcctOffDeliveredCleanupIncomplete,
			portal.AcctOffDeliveredCommitUncertain,
			portal.AcctOffCommitUncertain,
		} {
			rep := runShutdown(shutdownDeps{
				acctOff: func(time.Duration) portal.AccountingOffReport {
					return portal.AccountingOffReport{Status: st, EventID: "nas-off-x", Err: errors.New("dirsync failed")}
				},
				cleanupNet: func(context.Context) error { return nil },
				closeStore: func() error { return nil },
			})
			if rep.Clean || !rep.NetworkCleaned || !rep.StoreClosed {
				t.Fatalf("expected Clean=false for status=%s, got %+v", st, rep)
			}
		}
	})

	t.Run("partial_network_cleanup_error_marks_network_cleaned_false_and_clean_false", func(t *testing.T) {
		var sawDeadline bool
		rep := runShutdown(shutdownDeps{
			cleanupTimeout: 250 * time.Millisecond,
			cleanupNet: func(ctx context.Context) error {
				_, sawDeadline = ctx.Deadline()
				return context.DeadlineExceeded
			},
			closeStore: func() error { return nil },
		})
		if !sawDeadline {
			t.Fatal("expected cleanupNet to receive a context with aggregate deadline")
		}
		if rep.Clean || rep.NetworkCleaned || !rep.StoreClosed {
			t.Fatalf("expected NetworkCleaned=false and Clean=false on cleanup error, got %+v", rep)
		}
	})
}

func TestStandaloneCleanupErrorHandling(t *testing.T) {
	t.Run("success_prints_cleaned_message", func(t *testing.T) {
		var buf bytes.Buffer
		err := runStandaloneCleanup([]string{"br-lan"}, func([]string) error { return nil }, &buf)
		if err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
		if !bytes.Contains(buf.Bytes(), []byte("network rules cleaned up")) {
			t.Fatalf("expected success message, got %q", buf.String())
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"nft_permission_denied", errors.New("nft delete table inet netpilot: operation not permitted")},
		{"tc_timeout", errors.Join(errors.New("tc class show dev br-lan"), context.DeadlineExceeded)},
		{"uci_commit_failure", errors.New("uci commit dhcp: exit status 1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := runStandaloneCleanup([]string{"br-lan"}, func([]string) error { return tc.err }, &buf)
			if err == nil {
				t.Fatalf("expected non-nil error for %s", tc.name)
			}
			if bytes.Contains(buf.Bytes(), []byte("network rules cleaned up")) {
				t.Fatalf("must NEVER print success message on failure: %q", buf.String())
			}
			if !bytes.Contains(buf.Bytes(), []byte("FAILED")) {
				t.Fatalf("expected failure message in output: %q", buf.String())
			}
		})
	}
}
