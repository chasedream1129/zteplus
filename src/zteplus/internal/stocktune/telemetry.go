package stocktune

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/hwprofile"
	"zteplus/internal/wifi"
)

// sensitiveKeySubstrings enforces field-level CSP redaction across every
// whitelisted table so credentials, PMKs, SNs, tokens, or Wi-Fi PSKs can never
// leak to an AI client.
var sensitiveKeySubstrings = []string{
	"pass", "pwd", "pw", "secret", "psk", "pmk", "pin", "loid", "token",
	"auth", "key", "serial", "cipher", "username", "pppuser", "pppoe",
	"user", "usr", "account", "acct", "login", "credential", "cookie",
	"session", "cert", "salt", "scbcode", "hostname",
	"bssid", "essid", "ssid",
}

// safeExactKeys are known non-secret CSP keys whose names contain a sensitive
// substring (e.g. "SSIDIsolationEnable" is a boolean, numeric user/session counts).
var safeExactKeys = map[string]bool{
	"ssidisolationenable": true,
	"autochannelskipdfs":  true,
	"usernum":             true,
	"maxusernum":          true,
	"usercount":           true,
	"maxusers":            true,
	"onlineusernum":       true,
	"sessionnum":          true,
	"sessioncount":        true,
	"maxsession":          true,
}

// IsSensitiveField reports whether a CSP field name must be redacted before
// returning it to an AI/API caller.
func IsSensitiveField(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return false
	}
	if safeExactKeys[low] {
		return false
	}
	if low == "sn" || strings.HasSuffix(low, "sn") || strings.HasPrefix(low, "sn_") {
		return true
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(low, sub) {
			return true
		}
	}
	return false
}

// ParseCSPRows parses `sendcmd 1 DB p <Table>` XML output into structured rows.
// Handles both multi-line and single-line XML (`<Tbl ...><Row No="0"><DM .../></Row></Tbl>`).
// When redact is true, all sensitive fields are replaced with "<REDACTED>".
func ParseCSPRows(raw []byte, redact bool) ([]CSPRow, []string) {
	var rows []CSPRow
	var cur *CSPRow
	redactedSet := map[string]bool{}

	for line := range strings.SplitSeq(string(raw), "\n") {
		rest := strings.TrimSpace(line)
		for rest != "" {
			rowIdx := strings.Index(rest, "<Row")
			if rowIdx >= 0 {
				afterRow := rowIdx + 4
				if afterRow < len(rest) && rest[afterRow] != ' ' && rest[afterRow] != '>' && rest[afterRow] != '\t' {
					rowIdx = -1
				}
			}
			dmIdx := strings.Index(rest, "<DM ")
			if rowIdx < 0 && dmIdx < 0 {
				break
			}
			if rowIdx >= 0 && (dmIdx < 0 || rowIdx < dmIdx) {
				rest = rest[rowIdx+4:]
				end := strings.IndexByte(rest, '>')
				tag := rest
				if end >= 0 {
					tag = rest[:end]
					rest = rest[end+1:]
				} else {
					rest = ""
				}
				rowNo := len(rows)
				if v, ok := extractAttr(tag, "No"); ok {
					if n, err := strconv.Atoi(v); err == nil {
						rowNo = n
					}
				}
				rows = append(rows, CSPRow{No: rowNo, Fields: map[string]string{}})
				cur = &rows[len(rows)-1]
				continue
			}
			rest = rest[dmIdx+4:]
			end := strings.IndexByte(rest, '>')
			tag := rest
			if end >= 0 {
				tag = rest[:end]
				rest = rest[end+1:]
			} else {
				rest = ""
			}
			if cur == nil {
				continue
			}
			k, okK := extractAttr(tag, "name")
			if !okK || k == "" {
				continue
			}
			v, _ := extractAttr(tag, "val")
			if redact && IsSensitiveField(k) {
				if v != "" {
					v = "<REDACTED>"
				}
				redactedSet[k] = true
			}
			cur.Fields[k] = v
		}
	}

	var redacted []string
	for k := range redactedSet {
		redacted = append(redacted, k)
	}
	sort.Strings(redacted)
	return rows, redacted
}

// resolveWLANBaseBand maps a WLANBase row to "2.4G" or "5G" using Band first
// ("0" -> 2.4G, "1" -> 5G), falling back to Row No only when Band is empty.
func resolveWLANBaseBand(r CSPRow) (string, bool) {
	b := strings.TrimSpace(r.Fields["Band"])
	if b != "" {
		switch b {
		case "0":
			return "2.4G", true
		case "1":
			return "5G", true
		default:
			return "", false
		}
	}
	switch r.No {
	case 0:
		return "2.4G", true
	case 1:
		return "5G", true
	default:
		return "", false
	}
}

func extractAttr(tag, attr string) (string, bool) {
	for _, q := range []string{`"`, `'`} {
		marker := attr + "=" + q
		idx := strings.Index(tag, marker)
		if idx < 0 {
			continue
		}
		after := tag[idx+len(marker):]
		if val, _, ok := strings.Cut(after, q); ok {
			return val, true
		}
	}
	return "", false
}

// InspectCSP reads one whitelisted CSP table via `sendcmd 1 DB p <table>` and
// applies the table policy before constructing any result rows.
func (e *Engine) InspectCSP(ctx context.Context, table string) (CSPInspectReport, error) {
	table = strings.TrimSpace(table)
	if !IsAllowedCSPTable(table) {
		return CSPInspectReport{}, fmt.Errorf("表 %q 不在允许查询的白名单内（允许表：%s）", table, strings.Join(AllowedCSPTables, ", "))
	}
	if !e.caps.HasSendcmd || e.cmd == nil {
		return CSPInspectReport{}, errors.New("unsupported_on_device: 当前设备不支持 sendcmd 数据库查询")
	}
	if len(e.caps.CSPTables) > 0 && !e.caps.CSPTables[table] {
		return CSPInspectReport{}, fmt.Errorf("unsupported_on_device: 当前机型不存在配置表 %s", table)
	}
	out, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", table)
	var rows []CSPRow
	var redacted []string
	if IsProjectedCSPTable(table) {
		// A runner error may contain stderr or part of the unfiltered XML.
		if err != nil {
			return CSPInspectReport{}, fmt.Errorf("读取配置表 %s 失败", table)
		}
		rows, err = parseWANRows(out, table)
		if err != nil {
			return CSPInspectReport{}, err
		}
	} else {
		if err != nil {
			return CSPInspectReport{}, fmt.Errorf("读取配置表 %s 失败: %w", table, err)
		}
		rows, redacted = ParseCSPRows(out, true)
	}
	return CSPInspectReport{
		Table:          table,
		RowCount:       len(rows),
		RedactedFields: redacted,
		Rows:           rows,
		CollectedAt:    e.now().UTC().Format(time.RFC3339),
	}, nil
}

// InspectWiFi aggregates read-only radio settings (iw + WLANBase + legal
// channel lists) and per-station telemetry (wifi.Driver + redacted WLANAD).
// It never reads WLANPSK/WLANWEP/WLANWPS or any SSID/password fields.
func (e *Engine) InspectWiFi(ctx context.Context, hw hwprofile.Profile) (WiFiStatusReport, error) {
	rep := WiFiStatusReport{
		Vendor:        hw.WiFiVendor,
		HasMLO:        hw.HasMLO,
		WiFiApplyMode: e.caps.WiFiApplyMode,
		Radios:        []WiFiRadioDetail{},
		Stations:      []WiFiStationDetail{},
		CollectedAt:   e.now().UTC().Format(time.RFC3339),
	}

	// 1. Live `iw dev` radios + interface band mapping.
	var liveRadios []hwprofile.RadioSummary
	ifaceBand := map[string]string{}
	if e.cmd != nil && e.caps.HasIW {
		if raw, _, err := e.cmd.Run(ctx, e.caps.IWPath, "dev"); err == nil {
			liveRadios, ifaceBand = wifi.ParseIwDev(raw)
		}
	}
	radioByBand := map[string]hwprofile.RadioSummary{}
	for _, r := range liveRadios {
		radioByBand[r.Band] = r
	}

	// 2. Read WLANAD before querying wifi.Driver so MediaTek devices (where
	// `iw station dump` can return only one client per radio) receive targeted
	// per-MAC `iw station get` hints.
	var wlanIfaces []string
	for iface := range ifaceBand {
		if wifi.IsWiFiIface(iface) {
			wlanIfaces = append(wlanIfaces, iface)
		}
	}
	sort.Strings(wlanIfaces)

	var wlanadRows []CSPRow
	var wlanadBands []string
	targetMACs := map[string][]string{}
	targetSeen := map[string]map[string]bool{}
	addTarget := func(iface, mac string) {
		if iface == "" || mac == "" {
			return
		}
		if targetSeen[iface] == nil {
			targetSeen[iface] = map[string]bool{}
		}
		if targetSeen[iface][mac] {
			return
		}
		targetSeen[iface][mac] = true
		targetMACs[iface] = append(targetMACs[iface], mac)
	}
	if e.caps.HasSendcmd && e.cmd != nil {
		if raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "WLANAD"); err == nil {
			wlanadRows, _ = ParseCSPRows(raw, true)
			wlanadBands = make([]string, len(wlanadRows))
			for i, r := range wlanadRows {
				band := inferWLANADBand(r.Fields)
				wlanadBands[i] = band
				mac := strings.ToLower(strings.TrimSpace(r.Fields["MACAddr"]))
				if mac == "" {
					continue
				}
				if band != "" {
					if iface := radioByBand[band].Iface; iface != "" {
						addTarget(iface, mac)
					}
					continue
				}
				for _, iface := range wlanIfaces {
					addTarget(iface, mac)
				}
			}
		}
	}

	// 3. Live station stats via unified wifi.Driver across discovered wlan ifaces.
	drv := wifi.NewDriverWithIW(hw.WiFiVendor, e.cmd, e.caps.IWPath)
	drvStations := map[string]*wifi.Station{}
	if len(wlanIfaces) > 0 && e.cmd != nil {
		stMap := drv.Stations(ctx, wlanIfaces, targetMACs)
		for _, m := range stMap {
			for mac, st := range m {
				drvStations[mac] = st
			}
		}
	}

	// 4. CSP WLANBase radio configuration (non-secret radio parameters only).
	baseByBand := map[string]CSPRow{}
	if e.caps.HasSendcmd && e.cmd != nil {
		if raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "WLANBase"); err == nil {
			rows, _ := ParseCSPRows(raw, true)
			for _, r := range rows {
				if band, ok := resolveWLANBaseBand(r); ok {
					baseByBand[band] = r
				}
			}
		}
	}

	// 5. Merge per-station telemetry from WLANAD + wifi.Driver.
	seenMAC := map[string]bool{}
	for i, r := range wlanadRows {
		mac := strings.ToLower(strings.TrimSpace(r.Fields["MACAddr"]))
		if mac != "" {
			if seenMAC[mac] {
				continue
			}
			seenMAC[mac] = true
		}
		inferredBand := wlanadBands[i]
		st := WiFiStationDetail{
			DeviceName:  r.Fields["DeviceName"],
			MAC:         mac,
			Mode:        r.Fields["CurrentMode"],
			BeamForming: r.Fields["BeamForming"] == "1",
		}
		st.RSSIDBm, _ = strconv.Atoi(r.Fields["RSSI"])
		st.SNR, _ = strconv.Atoi(r.Fields["SNR"])
		st.MCS, _ = strconv.Atoi(r.Fields["MCS"])
		st.Antenna, _ = strconv.Atoi(r.Fields["Antenna"])
		if kbps, err := strconv.ParseFloat(r.Fields["TXRate"], 64); err == nil && kbps > 0 {
			st.LinkMbps = kbps / 1000.0
		}
		if kbps, err := strconv.ParseFloat(r.Fields["RXRate"], 64); err == nil && kbps > 0 {
			st.RxMbps = kbps / 1000.0
		}
		st.RetryCount, _ = strconv.ParseUint(r.Fields["RetransCount"], 10, 64)
		st.TxBytes, _ = strconv.ParseUint(r.Fields["StaTxBytes"], 10, 64)
		st.RxBytes, _ = strconv.ParseUint(r.Fields["StaRxBytes"], 10, 64)
		if ds := drvStations[mac]; ds != nil {
			st.Iface = ds.Iface
			st.Band = ifaceBand[ds.Iface]
			if st.Band == "" && inferredBand != "" {
				st.Band = inferredBand
			}
			if ds.SignalDBm < 0 {
				st.RSSIDBm = ds.SignalDBm
			}
			if ds.Mode != "" {
				st.Mode = ds.Mode
			}
			if ds.LinkMbps > 0 && st.LinkMbps == 0 {
				st.LinkMbps = ds.LinkMbps
			}
		} else if inferredBand != "" {
			st.Band = inferredBand
			st.Iface = radioByBand[inferredBand].Iface
		}
		rep.Stations = append(rep.Stations, st)
	}
	// Include any stations reported by wifi.Driver not present in WLANAD.
	for mac, ds := range drvStations {
		if seenMAC[mac] {
			continue
		}
		rep.Stations = append(rep.Stations, WiFiStationDetail{
			MAC:      mac,
			Iface:    ds.Iface,
			Band:     ifaceBand[ds.Iface],
			RSSIDBm:  ds.SignalDBm,
			LinkMbps: ds.LinkMbps,
			Mode:     ds.Mode,
			TxBytes:  ds.TxBytes,
			RxBytes:  ds.RxBytes,
		})
	}
	sort.Slice(rep.Stations, func(i, j int) bool {
		return rep.Stations[i].MAC < rep.Stations[j].MAC
	})

	bandClients := map[string]int{}
	for _, st := range rep.Stations {
		if st.Band != "" {
			bandClients[st.Band]++
		}
	}

	// Merge 2.4G, 5G, and optional MLO radio entries.
	for idx, band := range []string{"2.4G", "5G"} {
		lr, hasLive := radioByBand[band]
		br, hasBase := baseByBand[band]
		if !hasLive && !hasBase {
			continue
		}
		cardIdx := idx
		if hasBase {
			cardIdx = br.No
		}
		detail := WiFiRadioDetail{
			CardIdx:     cardIdx,
			Band:        band,
			Iface:       lr.Iface,
			Enabled:     true,
			Channel:     lr.Channel,
			WidthMHz:    lr.WidthMHz,
			TxPowerDBm:  lr.TxPowerDBm,
			ClientCount: bandClients[band],
		}
		if hasBase {
			detail.Enabled = br.Fields["RadioStatus"] != "0"
			detail.AutoChannel = br.Fields["AutoChannelEnabled"] == "1"
			if detail.Channel == 0 {
				detail.Channel, _ = strconv.Atoi(br.Fields["Channel"])
			}
			detail.WidthSetting = formatCSPBandWidth(br.Fields["BandWidth"])
			detail.TxPowerMode = formatCSPTxPower(br.Fields["PowerEnhance"], br.Fields["TxPower"])
		}
		if e.caps.HasWlanMgr && e.cmd != nil {
			if raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "wlan_mgr", "get_channel_list", strconv.Itoa(cardIdx)); err == nil {
				detail.LegalChannels = parseLegalChannels(raw)
			}
		}
		rep.Radios = append(rep.Radios, detail)
	}
	if lr, ok := radioByBand["MLO"]; ok {
		rep.Radios = append(rep.Radios, WiFiRadioDetail{
			CardIdx: -1,
			Band:    "MLO",
			Iface:   lr.Iface,
			Enabled: true,
			MLO:     true,
		})
	}
	return rep, nil
}

// InspectHardwarePerf collects zero-write FFE/NPU, conntrack, memory, NET_RX
// softirq balance, top network IRQs, RPS masks, multi-sensor thermals, and MTD
// bad-block health. Never touches /proc/zte/ledkey_m/errcount or /proc/zte/bbx.
func (e *Engine) InspectHardwarePerf(ctx context.Context) (HardwarePerfReport, error) {
	now := e.now().UTC()
	rep := HardwarePerfReport{
		Ethernet:         ethernetLinks(e.fs),
		IPv4DefaultRoute: defaultRouteV4(e.fs),
		CollectedAt:      now.Format(time.RFC3339),
		RPSCPUs:          map[string]string{},
	}

	// 1. Conntrack
	if b, err := e.fs.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count"); err == nil {
		rep.ConntrackCount, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if b, err := e.fs.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max"); err == nil {
		rep.ConntrackMax, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if rep.ConntrackMax > 0 {
		rep.ConntrackPct = float64(rep.ConntrackCount) * 100.0 / float64(rep.ConntrackMax)
	}

	// 2. /proc/meminfo
	if b, err := e.fs.ReadFile("/proc/meminfo"); err == nil {
		mi := parseMemInfoBytes(b)
		rep.MemTotalBytes = mi["MemTotal"]
		rep.MemAvailableBytes = mi["MemAvailable"]
		rep.SlabBytes = mi["Slab"]
		rep.CachedBytes = mi["Cached"]
	}

	// 3. FFE / NPU offload (/proc/zte/sys/ffe/ffeinfo)
	if b, err := e.fs.ReadFile("/proc/zte/sys/ffe/ffeinfo"); err == nil {
		rep.FFE = parseFFEInfo(b)
	}

	// 4. NET_RX per-CPU distribution (/proc/softirqs)
	if b, err := e.fs.ReadFile("/proc/softirqs"); err == nil {
		if counts := parseSoftirqLine(b, "NET_RX"); len(counts) > 0 {
			rep.NetRXPerCPU = counts
			var sum uint64
			for _, v := range counts {
				sum += v
			}
			if sum > 0 {
				rep.NetRXCPU0SharePct = float64(counts[0]) * 100.0 / float64(sum)
			}

			e.mu.Lock()
			prev := e.lastNetRX
			prevAt := e.lastNetRXAt
			if len(prev) == len(counts) && !prevAt.IsZero() && now.After(prevAt) {
				delta := make([]uint64, len(counts))
				var deltaSum uint64
				monotonic := true
				for i, v := range counts {
					if v < prev[i] {
						monotonic = false
						break
					}
					d := v - prev[i]
					delta[i] = d
					deltaSum += d
				}
				if monotonic {
					rep.NetRXDeltaPerCPU = delta
					rep.NetRXDeltaWindowSec = math.Round(now.Sub(prevAt).Seconds()*100) / 100
					if deltaSum > 0 {
						share := float64(delta[0]) * 100.0 / float64(deltaSum)
						rep.NetRXDeltaCPU0SharePct = &share
					}
				}
			}
			e.lastNetRX = slices.Clone(counts)
			e.lastNetRXAt = now
			e.mu.Unlock()
		}
	}

	// 5. Top network / Wi-Fi / PCIe IRQs (/proc/interrupts)
	if b, err := e.fs.ReadFile("/proc/interrupts"); err == nil {
		rep.TopIRQs = parseTopNetIRQs(b, 8)
	}

	// 6. RPS masks on br0, eth0..eth4, wlan0..wlan7
	for _, iface := range []string{
		"br0",
		"eth0", "eth1", "eth2", "eth3", "eth4",
		"wlan0", "wlan1", "wlan2", "wlan3", "wlan4", "wlan5", "wlan6", "wlan7",
	} {
		p := filepath.Join("/sys/class/net", iface, "queues/rx-0/rps_cpus")
		if b, err := e.fs.ReadFile(p); err == nil {
			rep.RPSCPUs[iface] = strings.TrimSpace(string(b))
		}
	}

	// 7. Hardware thermals: /proc/tempsensor (SoC) + thermaltool (wifi0/wifi1) + thermal_zone fallback.
	if b, err := e.fs.ReadFile("/proc/tempsensor"); err == nil {
		if tr, ok := parseTempSensor(b); ok {
			rep.Thermals = append(rep.Thermals, tr)
		}
	}
	if e.caps.HasThermalTool && e.cmd != nil {
		for _, radio := range []string{"wifi0", "wifi1"} {
			if out, _, err := e.cmd.Run(ctx, "/sbin/thermaltool", "-i", radio, "-get"); err == nil {
				if tr, ok := parseThermalTool(radio, out); ok {
					rep.Thermals = append(rep.Thermals, tr)
				}
			}
		}
	}
	if len(rep.Thermals) == 0 {
		if entries, err := e.fs.ReadDir("/sys/class/thermal"); err == nil {
			for _, ent := range entries {
				if !strings.HasPrefix(ent.Name(), "thermal_zone") {
					continue
				}
				if b, err := e.fs.ReadFile(filepath.Join("/sys/class/thermal", ent.Name(), "temp")); err == nil {
					if milli, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && milli > 0 {
						rep.Thermals = append(rep.Thermals, ThermalReading{
							Sensor: ent.Name(),
							TempC:  float64(milli) / 1000.0,
						})
					}
				}
			}
		}
	}

	// 8. MTD bad_blocks summary (skip whole-flash aggregate mtd0 when child
	// partitions are present to avoid double-counting factory bad blocks).
	if entries, err := e.fs.ReadDir("/sys/class/mtd"); err == nil {
		var childBad, childCount, wholeBad int
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasPrefix(name, "mtd") || strings.HasSuffix(name, "ro") {
				continue
			}
			if _, err := strconv.Atoi(name[3:]); err != nil {
				continue
			}
			rep.MTDCount++
			label := ""
			if nb, err := e.fs.ReadFile(filepath.Join("/sys/class/mtd", name, "name")); err == nil {
				label = strings.ToLower(strings.TrimSpace(string(nb)))
			}
			isWhole := label == "whole flash" || label == "full flash" || label == "all" || label == "spi-nand" || label == "spinand"
			if b, err := e.fs.ReadFile(filepath.Join("/sys/class/mtd", name, "bad_blocks")); err == nil {
				if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n >= 0 {
					if isWhole {
						wholeBad += n
					} else {
						childBad += n
						childCount++
					}
				}
			}
		}
		if childCount > 0 {
			rep.MTDBadBlocks = childBad
		} else {
			rep.MTDBadBlocks = wholeBad
		}
	}

	return rep, nil
}

// InspectLinuxHardwarePerf collects vendor-agnostic read-only Linux hardware
// telemetry (Ethernet counters, conntrack, meminfo, NET_RX softirq, top IRQs,
// RPS masks, thermal_zone sensors, and MTD bad blocks) without sendcmd or ZTE
// /proc/zte nodes.
func InspectLinuxHardwarePerf(fs FS, now func() time.Time, ethIfaces, rpsIfaces []string) HardwarePerfReport {
	if fs == nil {
		fs = OSFS{}
	}
	if now == nil {
		now = time.Now
	}
	rep := HardwarePerfReport{
		Ethernet:         ethernetLinksFor(fs, ethIfaces),
		IPv4DefaultRoute: defaultRouteV4(fs),
		CollectedAt:      now().UTC().Format(time.RFC3339),
		RPSCPUs:          map[string]string{},
	}
	if b, err := fs.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count"); err == nil {
		rep.ConntrackCount, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if b, err := fs.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max"); err == nil {
		rep.ConntrackMax, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if rep.ConntrackMax > 0 {
		rep.ConntrackPct = float64(rep.ConntrackCount) * 100.0 / float64(rep.ConntrackMax)
	}
	if b, err := fs.ReadFile("/proc/meminfo"); err == nil {
		mi := parseMemInfoBytes(b)
		rep.MemTotalBytes = mi["MemTotal"]
		rep.MemAvailableBytes = mi["MemAvailable"]
		rep.SlabBytes = mi["Slab"]
		rep.CachedBytes = mi["Cached"]
	}
	if b, err := fs.ReadFile("/proc/softirqs"); err == nil {
		if counts := parseSoftirqLine(b, "NET_RX"); len(counts) > 0 {
			rep.NetRXPerCPU = counts
			var sum uint64
			for _, v := range counts {
				sum += v
			}
			if sum > 0 {
				rep.NetRXCPU0SharePct = float64(counts[0]) * 100.0 / float64(sum)
			}
		}
	}
	if b, err := fs.ReadFile("/proc/interrupts"); err == nil {
		rep.TopIRQs = parseTopNetIRQs(b, 8)
	}
	if len(rpsIfaces) == 0 {
		rpsIfaces = []string{"br-lan", "eth0", "eth1", "wl0", "wl1"}
	}
	for _, iface := range rpsIfaces {
		iface = strings.TrimSpace(iface)
		if iface == "" {
			continue
		}
		p := filepath.Join("/sys/class/net", iface, "queues/rx-0/rps_cpus")
		if b, err := fs.ReadFile(p); err == nil {
			rep.RPSCPUs[iface] = strings.TrimSpace(string(b))
		}
	}
	if entries, err := fs.ReadDir("/sys/class/thermal"); err == nil {
		for _, ent := range entries {
			if !strings.HasPrefix(ent.Name(), "thermal_zone") {
				continue
			}
			if b, err := fs.ReadFile(filepath.Join("/sys/class/thermal", ent.Name(), "temp")); err == nil {
				if milli, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && milli > 0 {
					sensor := ent.Name()
					if tb, err := fs.ReadFile(filepath.Join("/sys/class/thermal", ent.Name(), "type")); err == nil {
						if typ := strings.TrimSpace(string(tb)); typ != "" {
							sensor = typ
						}
					}
					rep.Thermals = append(rep.Thermals, ThermalReading{
						Sensor: sensor,
						TempC:  float64(milli) / 1000.0,
					})
				}
			}
		}
	}
	if entries, err := fs.ReadDir("/sys/class/mtd"); err == nil {
		var childBad, childCount, wholeBad int
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasPrefix(name, "mtd") || strings.HasSuffix(name, "ro") {
				continue
			}
			if _, err := strconv.Atoi(name[3:]); err != nil {
				continue
			}
			rep.MTDCount++
			label := ""
			if nb, err := fs.ReadFile(filepath.Join("/sys/class/mtd", name, "name")); err == nil {
				label = strings.ToLower(strings.TrimSpace(string(nb)))
			}
			isWhole := label == "whole flash" || label == "full flash" || label == "all" || label == "spi-nand" || label == "spinand" || strings.HasPrefix(label, "spi")
			if b, err := fs.ReadFile(filepath.Join("/sys/class/mtd", name, "bad_blocks")); err == nil {
				if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n >= 0 {
					if isWhole {
						wholeBad += n
					} else {
						childBad += n
						childCount++
					}
				}
			}
		}
		if childCount > 0 {
			rep.MTDBadBlocks = childBad
		} else {
			rep.MTDBadBlocks = wholeBad
		}
	}
	return rep
}

// ---- Parsers ----

func inferWLANADBand(fields map[string]string) string {
	for _, key := range []string{"WLANViewName", "ViewName"} {
		if band := bandFromWLANViewName(fields[key]); band != "" {
			return band
		}
	}
	return ""
}

func bandFromWLANViewName(raw string) string {
	rest, ok := strings.CutPrefix(strings.ToUpper(strings.TrimSpace(raw)), "DEV.WIFI.AP")
	if !ok {
		return ""
	}
	tok, _, _ := strings.Cut(rest, ".")
	n, err := strconv.Atoi(tok)
	if err != nil {
		return ""
	}
	switch {
	case n >= 1 && n <= 4:
		return "2.4G"
	case n >= 5 && n <= 8:
		return "5G"
	case n >= 9 && n <= 12:
		return "6G"
	default:
		return ""
	}
}

func parseLegalChannels(raw []byte) []int {
	var out []int
	for line := range strings.SplitSeq(string(raw), "\n") {
		if _, after, ok := strings.Cut(line, "channel_list="); ok {
			for tok := range strings.SplitSeq(strings.TrimSpace(after), ",") {
				if n, err := strconv.Atoi(strings.TrimSpace(tok)); err == nil && n > 0 {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

func formatCSPBandWidth(v string) string {
	switch strings.TrimSpace(v) {
	case "0", "20MHz":
		return "20MHz"
	case "1", "40MHz":
		return "40MHz"
	case "2", "Auto":
		return "auto"
	case "3", "80MHz":
		return "80MHz"
	case "4", "160MHz":
		return "160MHz"
	default:
		return v
	}
}

func formatCSPTxPower(enhance, power string) string {
	if enhance == "1" {
		return "high"
	}
	switch strings.TrimSpace(power) {
	case "2", "20%", "3", "40%":
		return "eco"
	default:
		return "standard"
	}
}

func parseMemInfoBytes(b []byte) map[string]uint64 {
	out := map[string]uint64{}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		k, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		if v, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			out[strings.TrimSpace(k)] = v * 1024
		}
	}
	return out
}

func parseFFEInfo(b []byte) FFEPerf {
	f := FFEPerf{Available: true}
	inNPU := false
	for line := range strings.SplitSeq(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		lowTrim := strings.ToLower(trimmed)
		if strings.HasPrefix(lowTrim, "npuinfo") {
			inNPU = true
			continue
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			k, v, ok = strings.Cut(trimmed, "=")
		}
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		switch key {
		case "version":
			if !inNPU {
				f.Version = val
			}
		case "enable", "ffe_enable":
			if !inNPU {
				f.Enabled = val == "1" || strings.EqualFold(val, "on")
			}
		case "max flow", "max_flow":
			f.MaxFlows, _ = strconv.Atoi(val)
		case "curr", "curr flow", "current":
			f.Current, _ = strconv.Atoi(val)
		case "high_wm", "high wm":
			f.HighWM, _ = strconv.Atoi(val)
		case "overflow_cnt", "overflow":
			f.OverflowCnt, _ = strconv.ParseUint(val, 10, 64)
		case "slowpathcnt", "slowpath_cnt":
			f.SlowpathCnt, _ = strconv.ParseUint(val, 10, 64)
		case "createfail", "create_fail":
			f.CreateFail, _ = strconv.ParseUint(val, 10, 64)
		case "dropped", "drop_cnt":
			f.Dropped, _ = strconv.ParseUint(val, 10, 64)
		case "npuflowcnt", "npu_flow_cnt":
			f.NPUFlows, _ = strconv.Atoi(val)
		}
	}
	return f
}

func parseSoftirqLine(b []byte, target string) []uint64 {
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if strings.TrimSuffix(f[0], ":") == target {
			out := make([]uint64, 0, len(f)-1)
			for _, tok := range f[1:] {
				if n, err := strconv.ParseUint(tok, 10, 64); err == nil {
					out = append(out, n)
				}
			}
			return out
		}
	}
	return nil
}

func parseTopNetIRQs(b []byte, limit int) []IRQSummary {
	lines := strings.Split(string(b), "\n")
	cpuCount := 0
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) > 0 && strings.HasPrefix(f[0], "CPU") {
			cpuCount = len(f)
			break
		}
	}
	if cpuCount == 0 {
		return nil
	}
	type item struct {
		sum uint64
		rec IRQSummary
	}
	var all []item
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < cpuCount+2 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		irq := strings.TrimSuffix(f[0], ":")
		name := strings.Join(f[cpuCount+1:], " ")
		low := strings.ToLower(name)
		if !strings.Contains(low, "wlan") && !strings.Contains(low, "wifi") &&
			!strings.Contains(low, "pci") && !strings.Contains(low, "eth") &&
			!strings.Contains(low, "npu") && !strings.Contains(low, "ffe") &&
			!strings.Contains(low, "usb") && !strings.Contains(low, "gmac") &&
			!strings.Contains(low, "mt799") && !strings.Contains(low, "mtk") &&
			!strings.Contains(low, "woe") {
			continue
		}
		counts := make([]uint64, cpuCount)
		var sum uint64
		ok := true
		for i := 0; i < cpuCount; i++ {
			n, err := strconv.ParseUint(f[1+i], 10, 64)
			if err != nil {
				ok = false
				break
			}
			counts[i] = n
			sum += n
		}
		if ok && sum > 0 {
			all = append(all, item{sum: sum, rec: IRQSummary{IRQ: irq, Name: name, Counts: counts}})
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].sum > all[j].sum })
	if len(all) > limit {
		all = all[:limit]
	}
	out := make([]IRQSummary, len(all))
	for i := range all {
		out[i] = all[i].rec
	}
	return out
}

func splitTokenValue(tok string) string {
	if idx := strings.LastIndexAny(tok, ":="); idx >= 0 {
		tok = tok[idx+1:]
	}
	return tok
}

func parseTempSensor(b []byte) (ThermalReading, bool) {
	text := string(b)
	tr := ThermalReading{Sensor: "soc"}
	found := false
	for line := range strings.SplitSeq(text, "\n") {
		low := strings.ToLower(line)
		if strings.Contains(low, "temp") {
			for _, tok := range strings.Fields(line) {
				clean := strings.TrimRight(strings.TrimLeft(splitTokenValue(tok), ":="), "cC°,;()")
				if v, err := strconv.ParseFloat(clean, 64); err == nil && v > 0 && v < 150 {
					tr.TempC = v
					found = true
					break
				}
			}
		}
		if strings.Contains(low, "volt") || strings.Contains(low, "mv") {
			for _, tok := range strings.Fields(line) {
				clean := strings.TrimRight(strings.TrimLeft(splitTokenValue(tok), ":="), "mMvV,;()")
				if v, err := strconv.Atoi(clean); err == nil && v >= 500 && v <= 2000 {
					tr.VoltageMV = v
					break
				}
			}
		}
	}
	return tr, found
}

func parseThermalTool(radio string, b []byte) (ThermalReading, bool) {
	tr := ThermalReading{Sensor: radio}
	found := false
	hasCurrentLevel := false
	for line := range strings.SplitSeq(string(b), "\n") {
		low := strings.ToLower(line)
		for _, marker := range []string{"sensor temperature:", "temperature:"} {
			if idx := strings.Index(low, marker); idx >= 0 {
				after := line[idx+len(marker):]
				for _, tok := range strings.Fields(after) {
					clean := strings.TrimRight(tok, "cC°,;")
					if v, err := strconv.ParseFloat(clean, 64); err == nil && v > 0 && v < 150 {
						tr.TempC = v
						found = true
						break
					}
				}
				break
			}
		}
		if idx := strings.Index(low, "current level:"); idx >= 0 {
			after := line[idx+len("current level:"):]
			if fields := strings.Fields(after); len(fields) > 0 {
				clean := strings.TrimRight(fields[0], ",;")
				if n, err := strconv.Atoi(clean); err == nil && n >= 0 {
					tr.Level = n
					hasCurrentLevel = true
				}
			}
			continue
		}
		// Avoid letting per-level config/histogram rows (e.g. "level: 3, entry count: 0, ..."
		// or "level: 3, thres: ...") overwrite "current level:".
		if !hasCurrentLevel && !strings.Contains(low, "entry count") && !strings.Contains(low, "duty cycle") && !strings.Contains(low, "thres") {
			if idx := strings.Index(low, "level:"); idx >= 0 {
				after := line[idx+len("level:"):]
				if fields := strings.Fields(after); len(fields) > 0 {
					clean := strings.TrimRight(fields[0], ",;")
					if n, err := strconv.Atoi(clean); err == nil && n >= 0 {
						tr.Level = n
					}
				}
			}
		}
	}
	return tr, found
}
