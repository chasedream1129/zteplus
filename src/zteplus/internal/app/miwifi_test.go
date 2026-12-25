package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/hwprofile"
	"zteplus/internal/platform"
)

func TestAppMiWiFiPlatformWiringAndReadOnlyTelemetry(t *testing.T) {
	root := filepath.Join(t.TempDir(), "miwifi-data")
	rt := filepath.Join(t.TempDir(), "miwifi-run")
	cfgDir := filepath.Join(root, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultWithDataDir(root)
	cfg.Listen = "127.0.0.1:9099"
	cfg.RuntimeDir = rt
	cfg.Dataplane.BrIface = "br-lan"
	cfg.Dataplane.BindAddress = "192.0.2.1"
	cfg.Dataplane.LanCIDR = "192.0.2.0/24"
	cfg.ModelName = ""
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	hw := hwprofile.Profile{
		Vendor:          "xiaomi",
		BoardType:       "RD03",
		FirmwareVersion: "1.0.84",
		Tier:            hwprofile.TierCompact,
		WiFiVendor:      "mediatek",
		Capabilities:    []string{hwprofile.CapWiFiMediaTek, hwprofile.CapAESCE},
		Limits:          hwprofile.LimitsForTier(hwprofile.TierCompact),
	}
	a, err := New(Options{
		DataDir:    root,
		ConfigPath: cfgPath,
		RuntimeDir: rt,
		Platform:   platform.MiWiFiAdapter{},
		Hardware:   &hw,
		Plane:      &fakePlane{},
	})
	if err != nil {
		t.Fatalf("app.New with MiWiFiAdapter: %v", err)
	}
	defer func() { _ = a.Close(context.Background()) }()

	if a.StockTuningSupported() {
		t.Fatal("StockTuningSupported() = true on MiWiFi, want false")
	}
	if got := a.displayModelName(a.Store().Get()); got != "Xiaomi AX3000T (RD03)" {
		t.Fatalf("displayModelName = %q, want Xiaomi AX3000T (RD03)", got)
	}
	if _, err := a.InspectStockNetwork(context.Background()); err != nil {
		t.Fatalf("InspectStockNetwork on MiWiFi failed: %v", err)
	}
	if rep, err := a.InspectStockWiFi(context.Background()); err != nil || rep.WiFiApplyMode != "unsupported" {
		t.Fatalf("InspectStockWiFi on MiWiFi = (%+v, %v)", rep, err)
	}
	if _, err := a.InspectStockHardwarePerf(context.Background()); err != nil {
		t.Fatalf("InspectStockHardwarePerf on MiWiFi failed: %v", err)
	}
	if _, err := a.InspectStockCSP(context.Background(), "DevInfo"); err == nil {
		t.Fatal("InspectStockCSP should fail on MiWiFi without stocktune engine")
	}
}
