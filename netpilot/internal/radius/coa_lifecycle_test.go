package radius

import (
	"context"
	"crypto/rand"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func sendSignedCoAPacket(t *testing.T, addr, secret string, code, id byte, attrs []rawAttr) {
	t.Helper()
	var randAuth [16]byte
	_, _ = rand.Read(randAuth[:])
	pkt, err := buildSignedPacket(code, id, randAuth, attrs, secret, false, true)
	if err != nil {
		t.Fatalf("buildSignedPacket: %v", err)
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	if _, err := conn.Write(pkt); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestCoAServerShutdownWaitsForCallbackAndHandlesTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const secret = "coa-lifecycle-test-secret-01"
	started := make(chan struct{})
	release := make(chan struct{})
	var callbackDone atomic.Bool
	var storeClosed atomic.Bool

	srv, err := StartCoAServerWithConfig(ctx, CoAServerConfig{
		ListenAddr: "127.0.0.1:0",
		Secret:     secret,
	}, CoAHandlers{
		OnCoAResult: func(req CoARequest) CoAResult {
			close(started)
			<-release
			if storeClosed.Load() {
				t.Error("store was closed while CoA callback was still running")
			}
			callbackDone.Store(true)
			return CoAResult{OK: true}
		},
	})
	if err != nil {
		t.Fatalf("StartCoAServerWithConfig: %v", err)
	}

	sendSignedCoAPacket(t, srv.Addr(), secret, CodeCoARequest, 41, []rawAttr{
		{typ: attrAcctSessionID, val: []byte("np-shut-1")},
	})

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for CoA callback to start")
	}

	// Stop() closes the intake socket immediately without waiting for the callback.
	if err := srv.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	// Shutdown with short timeout must return a timeout error while callback is blocked.
	if err := srv.Shutdown(60 * time.Millisecond); err == nil {
		t.Fatal("expected Shutdown timeout error while CoA callback is blocked")
	}
	if callbackDone.Load() {
		t.Fatal("expected callback to still be running when Shutdown timed out")
	}

	// Wait in background until callback is released; Store must NOT close before Shutdown finishes.
	shutDone := make(chan error, 1)
	go func() {
		shutDone <- srv.Shutdown(2 * time.Second)
	}()

	select {
	case err := <-shutDone:
		t.Fatalf("Shutdown returned early before callback exited: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(release)
	if err := <-shutDone; err != nil {
		t.Fatalf("expected clean Shutdown after callback exited: %v", err)
	}
	if !callbackDone.Load() {
		t.Fatal("expected callback completed before Shutdown returned")
	}
	storeClosed.Store(true)

	// Repeated Close/Shutdown calls must be safe and idempotent.
	if err := srv.Close(); err != nil {
		t.Fatalf("repeated Close 1: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("repeated Close 2: %v", err)
	}
	if err := srv.Shutdown(100 * time.Millisecond); err != nil {
		t.Fatalf("repeated Shutdown: %v", err)
	}
}

func TestCoAServerNormalStartupAndClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	srv, err := StartCoAServer(ctx, "127.0.0.1:0", "coa-normal-secret-02", CoAHandlers{
		OnCoAResult: func(CoARequest) CoAResult { return CoAResult{OK: true} },
	})
	if err != nil {
		t.Fatalf("StartCoAServer: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	cancel()
	if err := srv.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}
