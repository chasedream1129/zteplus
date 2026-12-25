package app

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/server"
)

const (
	// doctorBudget bounds the whole one-click doctor run.
	doctorBudget = 8 * time.Second
	// checkBudget bounds a single check.
	checkBudget = 2500 * time.Millisecond
	// diagMaxBytes bounds the in-memory diagnostic report.
	diagMaxBytes = 512 * 1024
	// diagAlertLimit bounds the scrubbed alert tail.
	diagAlertLimit = 30
	// defaultWANProbe is the lightweight TCP reachability target.
	defaultWANProbe = "223.5.5.5:443"
)

// now returns the injected clock or the wall clock.
func (a *App) now() time.Time {
	if a.opts.Now != nil {
		return a.opts.Now()
	}
	return time.Now()
}

// clockStatus derives the forward-only clock view from the last guard result.
func (a *App) clockStatus() *model.ClockStatus {
	res := a.ClockResult()
	now := a.now()
	epoch := clock.BuildEpoch()
	return &model.ClockStatus{
		Time:       now.UTC().Format(time.RFC3339),
		BuildEpoch: epoch.Format(time.RFC3339),
		Clamped:    res.Clamped,
		SNTPOK:     res.SNTPOK,
		Suspect:    now.Before(epoch),
		Error:      res.Error,
	}
}

// SyncClock implements server.Backend.  It runs the forward-only guard again
// and never moves the system clock backward.
func (a *App) SyncClock(ctx context.Context) (model.ClockStatus, error) {
	var res clock.StartupResult
	switch {
	case a.opts.ClockSync != nil:
		res = a.opts.ClockSync(ctx)
	case a.opts.NoClockWrite:
		// Read-only smoke-test mode: report status without touching the clock.
		now := a.now()
		res = clock.StartupResult{Before: now, After: now, Epoch: clock.BuildEpoch(), Error: "只读模式：未写入系统时钟"}
	default:
		res = clock.New(nil).CheckStartup(ctx)
	}
	a.setClockResult(res)
	st := a.clockStatus()
	a.condition("clock_unsynced", clockUnsyncedMessage, st.Suspect)
	return *st, nil
}

const clockUnsyncedMessage = "系统时钟早于构建时间（可能停留在 1970），TLS 与加密 DNS 将失效"

// Doctor implements server.Backend.  Every probe is injectable and bounded so
// unit tests run fully offline.
func (a *App) Doctor(ctx context.Context) (server.DoctorReport, error) {
	start := a.now()
	ctx, cancel := context.WithTimeout(ctx, doctorBudget)
	defer cancel()
	cfg := a.store.Get()
	checks := []server.Check{
		a.checkClock(),
		a.checkWAN(ctx),
		a.checkDNS(ctx),
		a.checkAdblockStorage(cfg),
	}
	overall := "ok"
	for _, c := range checks {
		switch c.Status {
		case "fail":
			overall = "fail"
		case "warn":
			if overall != "fail" {
				overall = "warn"
			}
		}
	}
	return server.DoctorReport{
		CheckedAt:  start.UTC().Format(time.RFC3339),
		Overall:    overall,
		DurationMS: a.now().Sub(start).Milliseconds(),
		Checks:     checks,
	}, nil
}

func (a *App) checkClock() server.Check {
	c := server.Check{ID: "clock", Label: "系统时钟"}
	st := a.clockStatus()
	switch {
	case st.Suspect:
		c.Status = "fail"
		c.Summary = "系统时钟早于构建时间（可能停留在 1970）"
		c.Detail = "当前 " + st.Time + "，构建时间 " + st.BuildEpoch
		c.Suggestion = "点击「同步时钟」向前校准，TLS 与加密 DNS 才能正常工作"
	case st.Clamped && !st.SNTPOK:
		c.Status = "warn"
		c.Summary = "已从构建时间起步，但尚未取得网络时间"
		c.Detail = "当前 " + st.Time
		c.Suggestion = "确认外网可用后再次点击「同步时钟」"
	default:
		c.Status = "ok"
		c.Summary = "时钟正常"
		c.Detail = "当前 " + st.Time
	}
	return c
}

func (a *App) checkWAN(ctx context.Context) server.Check {
	c := server.Check{ID: "wan", Label: "外网链路"}
	start := a.now()
	wan := a.mon.WAN()
	c.Detail = fmt.Sprintf("接口 %s · 下行 %d bps · 上行 %d bps", orDash(wan.Iface), wan.RxBps, wan.TxBps)
	probeCtx, cancel := context.WithTimeout(ctx, checkBudget)
	defer cancel()
	var err error
	if a.opts.DoctorDial != nil {
		err = a.opts.DoctorDial(probeCtx, defaultWANProbe, checkBudget)
	} else {
		var d net.Dialer
		var conn net.Conn
		conn, err = d.DialContext(probeCtx, "tcp", defaultWANProbe)
		if err == nil {
			_ = conn.Close()
		}
	}
	c.LatencyMS = a.now().Sub(start).Milliseconds()
	if err != nil {
		c.Status = "fail"
		if wan.Iface == "" {
			c.Summary = "外网链路不可用"
			c.Suggestion = "检查 WAN 口网线与上游光猫/PPPoE 状态"
		} else {
			c.Summary = "外网链路探测失败"
			c.Suggestion = "检查 WAN 口网线、光猫/PPPoE 拨号或运营商线路"
		}
		c.Detail += " · 探测失败：" + shortErr(err)
	} else {
		c.Status = "ok"
		c.Summary = "外网链路正常"
	}
	return c
}

func (a *App) checkDNS(ctx context.Context) server.Check {
	c := server.Check{ID: "dns", Label: "DNS 解析与去广告"}
	cfg := a.store.Get()
	start := a.now()
	needLocal := a.localDNSNeeded(cfg)
	real := a.dns.Running()
	if !needLocal {
		c.Detail = "原厂 DNS 直通"
	} else {
		c.Detail = fmt.Sprintf(":%d %s（独立本地解析）", cfg.DNS.EffectiveRealDNSPort(), runningText(real))
	}

	var answers []string
	var err error
	probeCtx, cancel := context.WithTimeout(ctx, checkBudget)
	if a.opts.DoctorDNS != nil {
		answers, err = a.opts.DoctorDNS(probeCtx)
	} else {
		answers, err = a.liveDNSProbe(probeCtx, "www.baidu.com")
	}
	cancel()
	c.LatencyMS = a.now().Sub(start).Milliseconds()

	tripped := 0
	for _, h := range a.dns.UpstreamHealth() {
		if h.Tripped {
			tripped++
		}
	}
	if tripped > 0 {
		c.Detail += fmt.Sprintf(" · %d 个上游异常冷却", tripped)
	}
	localMissing := needLocal && !a.safeMode.Load() && !real
	switch {
	case localMissing:
		c.Status = "fail"
		c.Summary = "本地 DNS 服务未运行"
		c.Suggestion = "在「DNS 与去广告」页确认配置已开启，或重启 ZTEPlus 服务"
	case err != nil:
		c.Status = "fail"
		c.Summary = "DNS 解析失败"
		c.Detail += " · " + shortErr(err)
		c.Suggestion = "检查上游 DNS 与网络连接，必要时切回原厂 DNS 备用"
	case tripped > 0:
		c.Status = "warn"
		c.Summary = "DNS 可用，但部分上游异常冷却"
		c.Suggestion = "在「DNS 优选」中测速并套用最快组合"
	case !needLocal:
		c.Status = "ok"
		c.Summary = "原厂 DNS 直通"
		if len(answers) > 0 {
			c.Detail += " · " + strings.Join(answers[:min(len(answers), 2)], ", ")
		}
	default:
		c.Status = "ok"
		c.Summary = "DNS 解析正常"
		if len(answers) > 0 {
			c.Detail += " · " + strings.Join(answers[:min(len(answers), 2)], ", ")
		}
	}
	return c
}

// liveDNSProbe builds one A query and answers it through the running resolver.
func (a *App) liveDNSProbe(ctx context.Context, domain string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	query, err := buildAQuery(domain, 0x2a2a)
	if err != nil {
		return nil, err
	}
	done := make(chan []byte, 1)
	go func() { done <- a.dns.Process(query, "127.0.0.1", "udp") }()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case resp := <-done:
		if len(resp) < 12 {
			return nil, errors.New("解析器未返回有效响应")
		}
		if rcode := int(binary.BigEndian.Uint16(resp[2:4]) & 0xf); rcode != 0 {
			return nil, fmt.Errorf("解析器返回错误码 %d", rcode)
		}
		ips := dnsguard.AnswerIPs(resp)
		if len(ips) == 0 {
			return nil, errors.New("解析器未返回有效 IP 记录")
		}
		return ips, nil
	}
}

func buildAQuery(domain string, id uint16) ([]byte, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if name == "" || len(name) > 253 {
		return nil, errors.New("无效的探测域名")
	}
	out := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x0100) // RD
	binary.BigEndian.PutUint16(out[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("无效的探测域名")
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	out = append(out, 0, 1, 0, 1) // QTYPE A, QCLASS IN
	return out, nil
}

func (a *App) checkAdblockStorage(cfg config.Config) server.Check {
	c := server.Check{ID: "adblock_storage", Label: "去广告与存储"}
	ads := a.adblockStatus(cfg)
	parts := []string{
		fmt.Sprintf("广告规则 %d 条", ads.BlocklistDomains),
	}
	free, freeErr := a.flashFree(cfg.Plugins.Dir)
	if freeErr == nil {
		parts = append(parts, fmt.Sprintf("可用存储空间 %s", bytesText(free)))
	}
	c.Detail = strings.Join(parts, " · ")

	switch {
	case freeErr == nil && free < cfg.Plugins.FlashFloorBytes:
		c.Status = "fail"
		c.Summary = "扩展存储区可用空间低于安全底线"
		c.Suggestion = "清理旧备份或卸载不用的插件"
	case ads.LastError != "":
		c.Status = "warn"
		c.Summary = "广告过滤列表或规则应用有错误"
		c.Detail += " · " + shortErr(errors.New(ads.LastError))
		c.Suggestion = "在「DNS 与去广告」页检查开关状态并重新刷新过滤列表"
	default:
		c.Status = "ok"
		c.Summary = "去广告与存储正常"
	}
	return c
}

// ExportDiagnostics implements server.Backend.  The report is assembled fully
// in memory with a strict allowlist and never writes to flash.
func (a *App) ExportDiagnostics(ctx context.Context, includeDoctor bool) (server.DiagnosticsBundle, error) {
	now := a.now().UTC()
	doc := a.diagnosticDocument(ctx, includeDoctor)

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return server.DiagnosticsBundle{}, err
	}
	if len(raw) > diagMaxBytes {
		// Drop the optional sections and retry once before failing.
		delete(doc, "doctor")
		delete(doc, "recent_alerts")
		if raw, err = json.MarshalIndent(doc, "", "  "); err != nil {
			return server.DiagnosticsBundle{}, err
		}
	}
	if len(raw) > diagMaxBytes {
		return server.DiagnosticsBundle{}, errors.New("诊断报告超过 512 KiB 上限")
	}
	return server.DiagnosticsBundle{
		Filename:       "zteplus-diag-" + now.Format("20060102-150405") + ".json",
		GeneratedAt:    now.Format(time.RFC3339),
		SizeBytes:      len(raw),
		RedactedFields: diagnosticRedactions,
		Content:        string(raw),
	}, nil
}

// diagnosticRedactions documents exactly what the bundle never carries.
var diagnosticRedactions = []string{
	"auth", "ai.token", "notifications",
	"devices.mac", "wol.mac", "dns.hosts", "dns.query_logs",
}

func (a *App) diagnosticDocument(ctx context.Context, includeDoctor bool) map[string]any {
	cfg := a.store.Get()
	now := a.now()
	st := a.Status()

	clockCopy := a.clockStatus()
	if clockCopy != nil && clockCopy.Error != "" {
		clockCopy.Error = scrubText(clockCopy.Error)
	}
	hw := a.Hardware()
	curFW, baseline := "", ""
	if hw.IsMiWiFi() {
		curFW = hw.FirmwareVersion
	} else {
		if a.stock != nil {
			curFW = a.stock.Attestation().CurrentFirmware
		}
		baseline = model.FirmwareBaselineFor(hw.BoardType, st.Model, curFW)
	}
	doc := map[string]any{
		"meta": map[string]any{
			"version":           model.Version,
			"api_version":       model.APIVersion,
			"build":             buildStamp,
			"model":             a.displayModelName(cfg),
			"kernel":            kernelVersion(),
			"firmware":          curFW,
			"firmware_baseline": baseline,
			"uptime_seconds":    int64(now.Sub(a.started).Seconds()),
			"generated_at":      now.UTC().Format(time.RFC3339),
		},
		"hardware": map[string]any{
			"board_type":   hw.BoardType,
			"cpu_name":     hw.CPUName,
			"cpu_cores":    hw.CPUCores,
			"ram_mb":       hw.RAMMB,
			"flash_mb":     hw.FlashMB,
			"tier":         hw.Tier,
			"wifi_vendor":  hw.WiFiVendor,
			"has_mlo":      hw.HasMLO,
			"capabilities": hw.Capabilities,
		},
		"clock":           clockCopy,
		"status":          a.diagnosticStatus(st, cfg),
		"dns":             a.diagnosticDNS(cfg),
		"feeds":           a.diagnosticFeeds(),
		"adblock":         a.diagnosticAdblock(st.Adblock),
		"devices_summary": a.diagnosticDevices(),
		"self_update":     a.diagnosticSelfUpdate(),
		"recent_alerts":   scrubAlerts(a.alerts.Tail(diagAlertLimit)),
	}
	if includeDoctor {
		if report, err := a.Doctor(ctx); err == nil {
			doc["doctor"] = report
		}
	}
	return doc
}

func (a *App) diagnosticStatus(st model.Status, cfg config.Config) map[string]any {
	plane := a.dp.Snapshot()
	out := map[string]any{
		"mode":               st.Mode,
		"preferred_mode":     st.PreferredMode,
		"dns_capture_active": st.DNSCapture,
		"safe_mode":          st.SafeMode,
		"recovery": map[string]any{
			"state": st.Recovery.State, "crashes_in_120s": st.Recovery.CrashesInWindow,
			"safe_mode": st.Recovery.SafeMode, "last_action": scrubText(st.Recovery.LastAction),
		},
		"storage": map[string]any{
			"plugin_free_bytes":      st.Storage.PluginFreeBytes,
			"plugin_floor_bytes":     st.Storage.PluginFloorBytes,
			"plugin_total_bytes":     st.Storage.PluginTotalBytes,
			"plugin_installed_bytes": st.Storage.PluginInstalledBytes,
			"runtime_free_bytes":     st.Storage.RuntimeFreeBytes,
		},
		"dataplane": map[string]any{
			"mode": plane.Mode, "applied": plane.Applied, "sec_guard": plane.SecGuard,
			"ip_forward_owned": plane.IPForwardOwned, "aborted": plane.Aborted,
			"last_error": scrubText(plane.LastError),
		},
		"daemon_rss_bytes": core.ProcessRSS(os.Getpid()),
		"stewards":         st.Stewards,
		"vendor":           a.diagnosticVendor(),
		"active_alerts":    scrubAlerts(st.Alerts),
	}
	return out
}

func (a *App) diagnosticVendor() map[string]any {
	v := a.vendor.Last()
	return map[string]any{
		"uu": map[string]any{
			"detected": v.UU.Detected, "running": v.UU.Running, "state": v.UU.State,
		},
		"wanchen": map[string]any{
			"detected": v.Wanchen.Detected, "running": v.Wanchen.Running, "state": v.Wanchen.State,
		},
		"uu_ports": v.UUPorts,
		"conflict": v.Conflict,
	}
}

func (a *App) diagnosticDNS(cfg config.Config) map[string]any {
	presetAddr := make(map[string]string, len(dnsPresets()))
	for _, p := range dnsPresets() {
		presetAddr[p.ID] = p.Address
	}
	health := make([]map[string]any, 0, len(a.dns.UpstreamHealth()))
	customSeq := 0
	for _, h := range a.dns.UpstreamHealth() {
		id := h.ID
		address := h.Address
		switch {
		case h.Stock || h.ID == "stock":
			// The stock resolver's address is local; keep only the label.
			id = "stock"
			address = "stock"
		case presetAddr[h.ID] != h.Address:
			// Mask both ID (which may embed a slug of the custom URL) and address.
			customSeq++
			id = fmt.Sprintf("custom-%d", customSeq)
			switch {
			case strings.HasPrefix(address, "https://"):
				address = "custom-doh"
			case strings.HasPrefix(address, "tls://"):
				address = "custom-dot"
			default:
				address = "custom-plain"
			}
		}
		health = append(health, map[string]any{
			"id": id, "address": address, "role": h.Role, "queries": h.Queries,
			"errors": h.Errors, "consecutive_fails": h.ConsecutiveFails,
			"ewma_ms": h.EWMAMS, "last_rtt_ms": h.LastRTTMS, "tripped": h.Tripped,
			"success_rate": h.SuccessRate, "stock": h.Stock,
		})
	}
	cache := a.dns.CacheStats()
	return map[string]any{
		"strategy":           cfg.DNS.Strategy,
		"stock_fallback":     cfg.DNS.StockFallback,
		"cache":              map[string]any{"entries": cache.Entries, "capacity": cache.Capacity, "hits": cache.Hits, "misses": cache.Misses, "hit_rate": cache.HitRate},
		"anti_pollution":     cfg.DNS.AntiPollution,
		"anti_dot":           cfg.Dataplane.AntiDOT,
		"quic_reject":        cfg.Dataplane.QuicReject,
		"hosts_count":        len(cfg.DNS.Hosts),
		"upstreams":          health,
		"running":            a.dns.Running(),
		"resolver_active":    a.dns.ResolverEnabled(),
		"active_scope":       a.dnsActiveScope(cfg),
		"dns_capture_active": a.dnsCaptureActive(),
	}
}

func (a *App) diagnosticFeeds() map[string]any {
	out := make(map[string]any, len(feedKinds))
	for _, kind := range feedKinds {
		if f := a.feedByKind(kind); f != nil {
			out[kind] = f.diagnostics()
		}
	}
	return out
}

func (a *App) diagnosticAdblock(ads model.AdblockStatus) map[string]any {
	return map[string]any{
		"enabled": ads.Enabled, "paused": ads.Paused, "block_mode": ads.BlockMode,
		"blocklist_domains": ads.BlocklistDomains,
		"whitelist_count":   ads.WhitelistDomains, "blacklist_count": ads.BlacklistDomains,
		"blocked_today": ads.BlockedToday, "allowed_today": ads.AllowedToday,
		"errors_today": ads.ErrorsToday, "recovered_today": ads.RecoveredToday,
	}
}

func (a *App) diagnosticDevices() map[string]any {
	list := a.devs.List()
	roles := map[string]int{}
	paused, online := 0, 0
	for _, d := range list {
		roles[string(d.Role)]++
		if d.Paused {
			paused++
		}
		if d.Online {
			online++
		}
	}
	return map[string]any{
		"total": len(list), "online": online, "paused": paused, "roles": roles,
	}
}

func (a *App) diagnosticSelfUpdate() map[string]any {
	up := a.UpdateStatus()
	out := map[string]any{
		"version": up.Version, "build": up.Build,
		"package_exists": up.PackageExists,
		"state": map[string]any{
			"pending": up.State.Pending, "boot_attempts": up.State.BootAttempts,
			"target_version": up.State.TargetVersion, "previous_version": up.State.PreviousVersion,
		},
	}
	if up.Backup != nil {
		out["backup"] = map[string]any{"exists": up.Backup.Exists, "size": up.Backup.Size}
	} else {
		out["backup"] = map[string]any{"exists": false}
	}
	return out
}

var (
	scrubURL   = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)
	scrubIPv4  = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	scrubMAC   = regexp.MustCompile(`(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b`)
	scrubToken = regexp.MustCompile(`\b[A-Za-z0-9_\-+/=]{32,}\b`)
)

// scrubText removes URLs, IPv4s, MACs, HA/JSON secrets, and long opaque tokens from free text.
func scrubText(s string) string {
	s = netcap.ScrubSecrets(s)
	s = scrubURL.ReplaceAllString(s, "[url]")
	s = scrubMAC.ReplaceAllString(s, "[mac]")
	s = scrubIPv4.ReplaceAllString(s, "[ip]")
	s = scrubToken.ReplaceAllString(s, "[secret]")
	return s
}

func scrubAlerts(alerts []model.Alert) []map[string]any {
	out := make([]map[string]any, 0, len(alerts))
	for _, al := range alerts {
		out = append(out, map[string]any{
			"code": al.Code, "level": al.Level, "message": scrubText(al.Message),
			"time": al.Time.UTC().Format(time.RFC3339),
		})
	}
	return out
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	msg := scrubText(err.Error())
	if len([]rune(msg)) > 120 {
		msg = string([]rune(msg)[:120]) + "…"
	}
	return msg
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func runningText(on bool) string {
	if on {
		return "运行中"
	}
	return "未运行"
}

func bytesText(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := []string{"KiB", "MiB", "GiB"}
	v := float64(n) / 1024
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}
