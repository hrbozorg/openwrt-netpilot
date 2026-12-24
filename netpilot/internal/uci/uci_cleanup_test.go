package uci

import (
	"context"
	"strings"
	"testing"
)

func TestSyncDHCPCaptiveOption114MissingUCI(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	// Required cleanup MUST fail loudly when uci is unavailable.
	err := SyncDHCPCaptiveOption114ContextRequired(context.Background(), "", false, true)
	if err == nil || !strings.Contains(err.Error(), "uci binary unavailable") {
		t.Fatalf("expected error when required uci binary unavailable, got %v", err)
	}

	// Optional sync remains a clean no-op on non-OpenWrt hosts.
	if err := SyncDHCPCaptiveOption114ContextRequired(context.Background(), "", false, false); err != nil {
		t.Fatalf("expected nil when uci is optional and absent, got %v", err)
	}
}
