package app

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"zteplus/internal/stocktune"
)

func (a *App) ensureStockEngine() error {
	if a.stock == nil {
		return errors.New("原厂底层调优引擎未初始化")
	}
	return nil
}

// StockTuningSupported reports whether the host stock tuning engine is available.
func (a *App) StockTuningSupported() bool {
	return a.stock != nil && (a.plat == nil || a.plat.SupportsStockTuning())
}

// StockTuningStatus implements server.Backend.
func (a *App) StockTuningStatus() stocktune.Status {
	if a.stock == nil {
		return stocktune.Status{
			Capabilities:  stocktune.Capabilities{WiFiApplyMode: "unsupported", ReadinessMode: "none", CSPTables: map[string]bool{}},
			RecentEntries: []stocktune.JournalEntry{},
		}
	}
	return a.stock.Status()
}

func (a *App) InspectStockNetwork(ctx context.Context) (stocktune.NetworkSummary, error) {
	if a.stock == nil {
		if !a.hw.IsMiWiFi() {
			return stocktune.NetworkSummary{}, a.ensureStockEngine()
		}
		cfg := a.store.Get()
		n := stocktune.InspectLinuxNetwork(stocktune.OSFS{}, a.now, cfg.Dataplane.BrIface, cfg.Dataplane.LanCIDR)
		c := a.clockStatus()
		n.Clock = &stocktune.ClockSummary{BeforeBuild: c.Suspect, Clamped: c.Clamped, SNTPApplied: c.SNTPOK}
		return n, nil
	}
	n := a.stock.InspectNetwork(ctx)
	c := a.clockStatus()
	n.Clock = &stocktune.ClockSummary{BeforeBuild: c.Suspect, Clamped: c.Clamped, SNTPApplied: c.SNTPOK}
	return n, nil
}

// InspectStockWiFi implements server.Backend (Level 1 read-only).
func (a *App) InspectStockWiFi(ctx context.Context) (stocktune.WiFiStatusReport, error) {
	if a.stock == nil {
		if !a.hw.IsMiWiFi() {
			return stocktune.WiFiStatusReport{}, a.ensureStockEngine()
		}
		return a.inspectMiWiFiStatus(ctx), nil
	}
	return a.stock.InspectWiFi(ctx, a.Hardware())
}

func (a *App) inspectMiWiFiStatus(ctx context.Context) stocktune.WiFiStatusReport {
	hw := a.Hardware()
	rep := stocktune.WiFiStatusReport{
		Vendor:        hw.WiFiVendor,
		HasMLO:        hw.HasMLO,
		WiFiApplyMode: "unsupported",
		CollectedAt:   a.now().UTC().Format(time.RFC3339),
	}
	if rep.Vendor == "" {
		rep.Vendor = "mediatek"
	}
	if a.wifiDrv == nil {
		return rep
	}
	onlineByIface := map[string]int{}
	nameByMAC := map[string]string{}
	if a.devs != nil {
		for _, d := range a.devs.List() {
			mac := strings.ToLower(strings.TrimSpace(d.MAC))
			if mac != "" {
				if name := strings.TrimSpace(d.Alias); name != "" {
					nameByMAC[mac] = name
				} else if name := strings.TrimSpace(d.Hostname); name != "" {
					nameByMAC[mac] = name
				}
			}
			if d.Online && !d.Internal && d.Interface != "" {
				onlineByIface[d.Interface]++
			}
		}
	}
	radios := a.wifiDrv.Radios(ctx, onlineByIface)
	ifaceBand := map[string]string{}
	var ifaces []string
	for idx, r := range radios {
		rep.Radios = append(rep.Radios, stocktune.WiFiRadioDetail{
			CardIdx:     idx,
			Band:        r.Band,
			Iface:       r.Iface,
			Channel:     r.Channel,
			WidthMHz:    r.WidthMHz,
			TxPowerDBm:  r.TxPowerDBm,
			ClientCount: r.ClientCount,
			MLO:         r.MLO,
		})
		if r.Iface != "" {
			ifaceBand[r.Iface] = r.Band
			ifaces = append(ifaces, r.Iface)
		}
	}
	byIface := a.wifiDrv.Stations(ctx, ifaces, nil)
	for iface, stMap := range byIface {
		if strings.TrimSpace(iface) == "" {
			continue // skip wired trafficd entries in Wi-Fi report
		}
		band := ifaceBand[iface]
		for mac, st := range stMap {
			if st == nil || strings.TrimSpace(st.Iface) == "" {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(mac))
			rep.Stations = append(rep.Stations, stocktune.WiFiStationDetail{
				DeviceName: nameByMAC[key],
				MAC:        key,
				Iface:      st.Iface,
				Band:       band,
				RSSIDBm:    st.SignalDBm,
				LinkMbps:   st.LinkMbps,
				Mode:       st.Mode,
				TxBytes:    st.TxBytes,
				RxBytes:    st.RxBytes,
			})
		}
	}
	sort.Slice(rep.Stations, func(i, j int) bool {
		if rep.Stations[i].Band != rep.Stations[j].Band {
			return rep.Stations[i].Band < rep.Stations[j].Band
		}
		return rep.Stations[i].MAC < rep.Stations[j].MAC
	})
	return rep
}

// InspectStockHardwarePerf implements server.Backend (Level 1 read-only).
func (a *App) InspectStockHardwarePerf(ctx context.Context) (stocktune.HardwarePerfReport, error) {
	if a.stock == nil {
		if !a.hw.IsMiWiFi() {
			return stocktune.HardwarePerfReport{}, a.ensureStockEngine()
		}
		hw := a.Hardware()
		cfg := a.store.Get()
		var ethIfaces []string
		for _, p := range hw.Ports {
			if p.Name != "" {
				ethIfaces = append(ethIfaces, p.Name)
			}
		}
		if len(ethIfaces) == 0 {
			ethIfaces = []string{"eth0", "eth1"}
		}
		rpsIfaces := []string{cfg.Dataplane.BrIface, "eth0", "eth1"}
		rpsIfaces = append(rpsIfaces, ethIfaces...)
		for _, r := range hw.Radios {
			if r.Iface != "" {
				rpsIfaces = append(rpsIfaces, r.Iface)
			}
		}
		if len(hw.Radios) == 0 {
			rpsIfaces = append(rpsIfaces, "wl0", "wl1")
		}
		return stocktune.InspectLinuxHardwarePerf(stocktune.OSFS{}, a.now, ethIfaces, rpsIfaces), nil
	}
	return a.stock.InspectHardwarePerf(ctx)
}

// InspectStockCSP implements server.Backend (Level 1 read-only).
func (a *App) InspectStockCSP(ctx context.Context, table string) (stocktune.CSPInspectReport, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.CSPInspectReport{}, err
	}
	return a.stock.InspectCSP(ctx, table)
}

// StockRuntimeTune implements server.Backend (Level 3).
func (a *App) StockRuntimeTune(ctx context.Context, req stocktune.RuntimeTuneRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.RuntimeTune(ctx, req)
}

// StockWiFiTune implements server.Backend (Level 3).
func (a *App) StockWiFiTune(ctx context.Context, req stocktune.WiFiTuneRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.WiFiTune(ctx, req)
}

// StockDHCPLeases implements server.Backend (Level 3).
func (a *App) StockDHCPLeases(ctx context.Context, req stocktune.DHCPLeaseRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.DHCPLeases(ctx, req)
}

// StockPortForward implements server.Backend (Level 3).
func (a *App) StockPortForward(ctx context.Context, req stocktune.PortForwardRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.PortForward(ctx, req)
}

// StockSystemPrefs implements server.Backend (Level 3).
func (a *App) StockSystemPrefs(ctx context.Context, req stocktune.SystemPrefsRequest) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.SystemPrefs(ctx, req)
}

// StockTuningConfirm implements server.Backend.
func (a *App) StockTuningConfirm(ctx context.Context, txID string) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.Confirm(ctx, txID)
}

// StockTuningCancel implements server.Backend.
func (a *App) StockTuningCancel(ctx context.Context, txID string) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.Cancel(ctx, txID)
}

// StockTuningRollbackAll implements server.Backend.
func (a *App) StockTuningRollbackAll(ctx context.Context) (stocktune.ActionResult, error) {
	if err := a.ensureStockEngine(); err != nil {
		return stocktune.ActionResult{}, err
	}
	return a.stock.RollbackAll(ctx)
}
