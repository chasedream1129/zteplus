// Package wifi provides a unified read-only Wi-Fi driver abstraction over
// MediaTek (iw station dump, e.g. BE5100 MT7992) and Qualcomm (apstats +
// wlanconfig, e.g. BE7200 Pro+ QCN6224) stock ZTE router wireless stacks.
package wifi

import (
	"context"
	"sort"
	"strconv"
	"strings"

	"zteplus/internal/hwprofile"
	"zteplus/internal/util"
)

// CommandRunner executes read-only wireless tools (iw, /sbin/apstats, /sbin/wlanconfig).
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// Station holds normalized per-client Wi-Fi telemetry across radio vendors.
type Station struct {
	MAC          string
	Iface        string
	RxBytes      uint64
	TxBytes      uint64
	RxOK         bool
	TxOK         bool
	DirectRateOK bool
	ClientRxBps  int64
	ClientTxBps  int64
	SignalDBm    int
	LinkMbps     float64
	Mode         string // human-readable standard/width, e.g. "Wi-Fi 7 · 160MHz"
}

// Driver abstracts vendor-specific Wi-Fi radio and station telemetry.
type Driver interface {
	Vendor() string
	Radios(ctx context.Context, onlineByIface map[string]int) []hwprofile.RadioSummary
	Stations(ctx context.Context, ifaces []string, targetMACs map[string][]string) map[string]map[string]*Station
}

// NewDriver constructs the driver matching vendor ("qualcomm", "mediatek", or
// auto-detecting fallback when empty/"generic").
func NewDriver(vendor string, cmd CommandRunner) Driver {
	return NewDriverWithIW(vendor, cmd, hwprofile.ResolveIW(hwprofile.OSReader{}))
}

// NewDriverWithIW reuses the iw executable selected by the capability probe.
func NewDriverWithIW(vendor string, cmd CommandRunner, iwPath string) Driver {
	base := iwDriver{cmd: cmd, iwPath: iwPath}
	switch strings.ToLower(strings.TrimSpace(vendor)) {
	case "qualcomm":
		return &qualcommDriver{base}
	case "mediatek":
		return &mediatekDriver{base}
	case "miwifi":
		return newMiWiFiDriver(cmd)
	default:
		return &autoDriver{base}
	}
}

// IsMiWiFiIface reports whether name is a Xiaomi MiWiFi AP interface (wl0, wl1, ...).
func IsMiWiFiIface(name string) bool {
	if !strings.HasPrefix(name, "wl") || len(name) <= 2 {
		return false
	}
	for _, r := range name[2:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// IsWiFiIface reports whether name is a ZTE wlan AP interface (wlan0..wlan15).
func IsWiFiIface(name string) bool {
	if !strings.HasPrefix(name, "wlan") || len(name) <= 4 {
		return false
	}
	for _, r := range name[4:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ---- MediaTek driver (BE5100 MT7992: iw dev station dump/get) ----

type mediatekDriver struct{ iwDriver }

func (d *mediatekDriver) Vendor() string { return "mediatek" }

func (d *mediatekDriver) Stations(ctx context.Context, ifaces []string, targetMACs map[string][]string) map[string]map[string]*Station {
	out := map[string]map[string]*Station{}
	if d.cmd == nil || d.iwPath == "" {
		return out
	}
	for _, name := range ifaces {
		if !IsWiFiIface(name) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		if raw, _, err := d.cmd.Run(ctx, d.iwPath, "dev", name, "station", "dump"); err == nil {
			out[name] = ParseIwStations(raw, name)
		} else {
			out[name] = map[string]*Station{}
		}
	}
	// SR7100 4B8 can return only the first station in an iw dump. Bound the
	// additional per-MAC calls across radios deterministically within deadline.
	remaining := 8
	keys := make([]string, 0, len(targetMACs))
	for iface := range targetMACs {
		keys = append(keys, iface)
	}
	sort.Strings(keys)
	for _, iface := range keys {
		list := out[iface]
		if list == nil {
			continue
		}
		for _, mac := range targetMACs[iface] {
			if remaining == 0 || ctx.Err() != nil {
				return out
			}
			if st := list[mac]; st != nil && st.RxOK && st.TxOK {
				continue
			}
			remaining--
			if raw, _, err := d.cmd.Run(ctx, d.iwPath, "dev", iface, "station", "get", mac); err == nil {
				if st := ParseIwStations(raw, iface)[mac]; st != nil {
					list[mac] = st
				}
			}
		}
	}
	return out
}

// ---- Qualcomm driver (BE7200 Pro+ QCN6224: apstats + wlanconfig) ----

type qualcommDriver struct{ iwDriver }

func (d *qualcommDriver) Vendor() string { return "qualcomm" }

func (d *qualcommDriver) Stations(ctx context.Context, ifaces []string, _ map[string][]string) map[string]map[string]*Station {
	out := map[string]map[string]*Station{}
	if d.cmd == nil {
		return out
	}
	for _, name := range ifaces {
		if !IsWiFiIface(name) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		merged := map[string]*Station{}
		if raw, _, err := d.cmd.Run(ctx, "/sbin/apstats", "-v", "-i", name, "-R"); err == nil {
			merged = ParseApstats(raw, name)
		}
		if ctx.Err() == nil {
			if raw, _, err := d.cmd.Run(ctx, "/sbin/wlanconfig", name, "list", "sta"); err == nil {
				wsta := ParseWlanconfigSta(raw, name)
				for mac, ws := range wsta {
					cur := merged[mac]
					if cur == nil {
						merged[mac] = ws
						continue
					}
					// Prefer wlanconfig's combined dBm RSSI over per-chain Ack RSSI.
					if ws.SignalDBm < 0 {
						cur.SignalDBm = ws.SignalDBm
					}
					if ws.Mode != "" {
						cur.Mode = ws.Mode
					}
					if cur.LinkMbps <= 0 && ws.LinkMbps > 0 {
						cur.LinkMbps = ws.LinkMbps
					}
				}
			}
		}
		if len(merged) > 0 {
			out[name] = merged
		}
	}
	return out
}

// ---- Auto driver (tries iw first, falls back to Qualcomm apstats+wlanconfig) ----

type autoDriver struct{ iwDriver }

func (d *autoDriver) Vendor() string { return "auto" }

type iwDriver struct {
	cmd    CommandRunner
	iwPath string
}

func (d *iwDriver) Radios(ctx context.Context, onlineByIface map[string]int) []hwprofile.RadioSummary {
	if d.cmd == nil || d.iwPath == "" {
		return nil
	}
	raw, _, err := d.cmd.Run(ctx, d.iwPath, "dev")
	if err != nil {
		return nil
	}
	radios, ifaceBand := ParseIwDev(raw)
	if len(onlineByIface) > 0 {
		bandClients := map[string]int{}
		for iface, n := range onlineByIface {
			if band := ifaceBand[iface]; band != "" {
				bandClients[band] += n
			}
		}
		for i := range radios {
			if !radios[i].MLO {
				radios[i].ClientCount = bandClients[radios[i].Band]
			}
		}
	}
	return radios
}

func (d *autoDriver) Stations(ctx context.Context, ifaces []string, targetMACs map[string][]string) map[string]map[string]*Station {
	out := map[string]map[string]*Station{}
	if d.cmd == nil {
		return out
	}
	if d.iwPath == "" {
		return (&qualcommDriver{d.iwDriver}).Stations(ctx, ifaces, targetMACs)
	}
	var fallbackIfaces []string
	var iwIfaces []string
	iwDumpOK := map[string]bool{}
	for _, name := range ifaces {
		if !IsWiFiIface(name) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		if raw, _, err := d.cmd.Run(ctx, d.iwPath, "dev", name, "station", "dump"); err == nil {
			iwDumpOK[name] = true
			parsed := ParseIwStations(raw, name)
			if len(parsed) > 0 {
				out[name] = parsed
				iwIfaces = append(iwIfaces, name)
				continue
			}
		}
		fallbackIfaces = append(fallbackIfaces, name)
	}
	if len(fallbackIfaces) > 0 && ctx.Err() == nil {
		q := (&qualcommDriver{d.iwDriver}).Stations(ctx, fallbackIfaces, targetMACs)
		qualcommDetected := len(q) > 0
		for _, name := range fallbackIfaces {
			if v := q[name]; len(v) > 0 {
				out[name] = v
			} else if !qualcommDetected && iwDumpOK[name] {
				// Neither iw dump nor Qualcomm tools returned stations: only
				// run iw station get fallback on non-Qualcomm hosts where iw succeeded.
				out[name] = map[string]*Station{}
				iwIfaces = append(iwIfaces, name)
			}
		}
	}
	if len(iwIfaces) > 0 {
		iwSet := map[string]bool{}
		for _, n := range iwIfaces {
			iwSet[n] = true
		}
		keys := make([]string, 0, len(targetMACs))
		for iface := range targetMACs {
			keys = append(keys, iface)
		}
		sort.Strings(keys)
		remaining := 8
		for _, iface := range keys {
			if !iwSet[iface] {
				continue
			}
			list := out[iface]
			for _, mac := range targetMACs[iface] {
				if remaining == 0 || ctx.Err() != nil {
					return out
				}
				if st := list[mac]; st != nil && st.RxOK && st.TxOK {
					continue
				}
				remaining--
				if raw, _, err := d.cmd.Run(ctx, d.iwPath, "dev", iface, "station", "get", mac); err == nil {
					if st := ParseIwStations(raw, iface)[mac]; st != nil {
						list[mac] = st
					}
				}
			}
		}
	}
	return out
}

// ---- Parsers ----

// ParseIwStations parses `iw dev <iface> station dump|get` output.
func ParseIwStations(raw []byte, iface string) map[string]*Station {
	out := map[string]*Station{}
	var cur *Station
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if f[0] == "Station" {
			cur = nil
			if mac, err := util.NormalizeMAC(f[1]); err == nil {
				cur = &Station{MAC: mac, Iface: iface}
				out[mac] = cur
			}
			continue
		}
		if cur == nil {
			continue
		}
		if f[0] == "signal:" {
			cur.SignalDBm, _ = strconv.Atoi(f[1])
			continue
		}
		if len(f) < 3 {
			continue
		}
		switch f[0] + " " + f[1] {
		case "tx bitrate:":
			cur.LinkMbps, _ = strconv.ParseFloat(f[2], 64)
			if mode := formatIwBitrateMode(f[2:]); mode != "" {
				cur.Mode = mode
			}
		case "rx bitrate:":
			if cur.Mode == "" {
				if mode := formatIwBitrateMode(f[2:]); mode != "" {
					cur.Mode = mode
				}
			}
		case "rx bytes:", "tx bytes:":
			n, err := strconv.ParseUint(f[2], 10, 64)
			if f[0] == "rx" {
				cur.RxBytes, cur.RxOK = n, err == nil
			} else {
				cur.TxBytes, cur.TxOK = n, err == nil
			}
		}
	}
	return out
}

// formatIwBitrateMode extracts a concise Wi-Fi generation + channel width label
// (e.g. "Wi-Fi 7 · 160MHz") from `iw station dump` tx/rx bitrate tokens.
func formatIwBitrateMode(tokens []string) string {
	std := ""
	width := ""
	for _, tok := range tokens {
		u := strings.ToUpper(strings.TrimSpace(tok))
		switch {
		case strings.HasPrefix(u, "EHT-MCS") || strings.HasPrefix(u, "EHT-NSS"):
			std = "Wi-Fi 7"
		case strings.HasPrefix(u, "HE-MCS") || strings.HasPrefix(u, "HE-NSS"):
			if std == "" {
				std = "Wi-Fi 6"
			}
		case strings.HasPrefix(u, "VHT-MCS") || strings.HasPrefix(u, "VHT-NSS"):
			if std == "" {
				std = "Wi-Fi 5"
			}
		case u == "MCS":
			if std == "" {
				std = "Wi-Fi 4"
			}
		case u == "320MHZ" || u == "160MHZ" || u == "80+80MHZ" || u == "80MHZ" || u == "40MHZ" || u == "20MHZ":
			width = strings.Replace(u, "MHZ", "MHz", 1)
		}
	}
	switch {
	case std != "" && width != "":
		return std + " · " + width
	case std != "":
		return std
	default:
		return ""
	}
}

// ParseApstats parses Qualcomm `apstats -v -i <iface> -R` per-node stats.
func ParseApstats(raw []byte, iface string) map[string]*Station {
	out := map[string]*Station{}
	var cur *Station
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(trimmed, "Node Level Stats:"); ok {
			cur = nil
			f := strings.Fields(rest)
			if len(f) > 0 {
				if mac, err := util.NormalizeMAC(f[0]); err == nil {
					cur = &Station{MAC: mac, Iface: iface}
					out[mac] = cur
				}
			}
			continue
		}
		if strings.Contains(trimmed, "Level Stats:") {
			cur = nil
			continue
		}
		if cur == nil {
			continue
		}
		if k, v, ok := strings.Cut(trimmed, "="); ok {
			key := strings.TrimSpace(k)
			val := strings.TrimSpace(v)
			switch key {
			case "Tx Data Bytes":
				if n, err := strconv.ParseUint(val, 10, 64); err == nil {
					cur.TxBytes, cur.TxOK = n, true
				}
			case "Rx Data Bytes":
				if n, err := strconv.ParseUint(val, 10, 64); err == nil {
					cur.RxBytes, cur.RxOK = n, true
				}
			case "Last tx rate":
				if kbps, err := strconv.ParseFloat(val, 64); err == nil && kbps > 0 {
					cur.LinkMbps = kbps / 1000.0
				}
			}
			continue
		}
		if strings.HasPrefix(trimmed, "Ack RSSI chain ") {
			f := strings.Fields(trimmed)
			for i := 0; i+1 < len(f); i++ {
				if f[i] == "RSSI" {
					if rssi, err := strconv.Atoi(f[i+1]); err == nil && rssi < 0 && rssi > -120 {
						if cur.SignalDBm == 0 || rssi > cur.SignalDBm {
							cur.SignalDBm = rssi
						}
						break
					}
				}
			}
		}
	}
	return out
}

// ParseWlanconfigSta parses Qualcomm `wlanconfig <iface> list sta` output for
// combined dBm RSSI, negotiated link rate, and Wi-Fi standard/width mode.
func ParseWlanconfigSta(raw []byte, iface string) map[string]*Station {
	out := map[string]*Station{}
	txIdx, rssiIdx := 3, 5
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		if f[0] == "ADDR" {
			for i, col := range f {
				switch col {
				case "TXRATE":
					txIdx = i
				case "RSSI":
					rssiIdx = i
				}
			}
			continue
		}
		mac, err := util.NormalizeMAC(f[0])
		if err != nil {
			continue
		}
		st := &Station{MAC: mac, Iface: iface}
		if txIdx < len(f) {
			txStr := strings.TrimSuffix(strings.ToUpper(f[txIdx]), "M")
			if rate, err := strconv.ParseFloat(txStr, 64); err == nil && rate > 0 {
				st.LinkMbps = rate
			}
		}
		if rssiIdx < len(f) {
			if rssi, err := strconv.Atoi(f[rssiIdx]); err == nil && rssi < 0 && rssi > -120 {
				st.SignalDBm = rssi
			}
		}
		for _, tok := range f[6:] {
			if strings.HasPrefix(tok, "IEEE80211_MODE_") {
				st.Mode = FormatQualcommMode(tok)
				break
			}
		}
		out[mac] = st
	}
	return out
}

// FormatQualcommMode converts QCA IEEE80211_MODE_* tokens into concise labels.
func FormatQualcommMode(tok string) string {
	u := strings.ToUpper(strings.TrimSpace(tok))
	std := ""
	switch {
	case strings.Contains(u, "EHT") || strings.Contains(u, "11BE"):
		std = "Wi-Fi 7"
	case strings.Contains(u, "HE") || strings.Contains(u, "11AX"):
		std = "Wi-Fi 6"
	case strings.Contains(u, "VHT") || strings.Contains(u, "11AC"):
		std = "Wi-Fi 5"
	case strings.Contains(u, "11N") || strings.Contains(u, "HT"):
		std = "Wi-Fi 4"
	}
	width := ""
	if strings.Contains(u, "80_80") {
		width = "80+80MHz"
	} else {
		for _, w := range []string{"320", "160", "80", "40", "20"} {
			if strings.HasSuffix(u, w) || strings.HasSuffix(u, w+"PLUS") || strings.HasSuffix(u, w+"MINUS") || strings.Contains(u, w+"_") {
				width = w + "MHz"
				break
			}
		}
	}
	switch {
	case std != "" && width != "":
		return std + " · " + width
	case std != "":
		return std
	default:
		return ""
	}
}

// ParseIwDevRadios summarizes active primary physical radios (2.4G / 5G / 6G)
// plus MLO capability from `iw dev` output, collapsing multiple virtual VAPs on
// the same band so the UI stays concise.
func ParseIwDevRadios(raw []byte) []hwprofile.RadioSummary {
	radios, _ := ParseIwDev(raw)
	return radios
}

// ParseIwDev parses `iw dev` output and returns both collapsed physical radio
// summaries and a per-interface band map (e.g. "wlan4" -> "5G").
func ParseIwDev(raw []byte) ([]hwprofile.RadioSummary, map[string]string) {
	type rawIface struct {
		name    string
		hasSSID bool
		channel int
		freqMHz int
		width   int
		txPower float64
		isMLD   bool
	}
	var all []rawIface
	var cur *rawIface
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "Interface":
			all = append(all, rawIface{
				name:  f[1],
				isMLD: strings.HasPrefix(f[1], "mld"),
			})
			cur = &all[len(all)-1]
		case "ssid":
			if cur != nil {
				cur.hasSSID = true
			}
		case "channel":
			if cur == nil {
				continue
			}
			cur.channel, _ = strconv.Atoi(f[1])
			if len(f) >= 3 {
				freq := strings.TrimPrefix(f[2], "(")
				cur.freqMHz, _ = strconv.Atoi(freq)
			}
			for i := 0; i+1 < len(f); i++ {
				if f[i] == "width:" {
					wTok := f[i+1]
					if wTok == "80+80" {
						cur.width = 160
					} else {
						cur.width, _ = strconv.Atoi(wTok)
					}
					break
				}
			}
		case "txpower":
			if cur != nil {
				cur.txPower, _ = strconv.ParseFloat(f[1], 64)
			}
		}
	}

	byBand := map[string]hwprofile.RadioSummary{}
	bandHasSSID := map[string]bool{}
	ifaceBand := map[string]string{}
	mloIface := ""
	for _, it := range all {
		if it.isMLD {
			if it.name == "mld0" || it.name == "mld1" || it.name == "mld-wifi0" {
				if mloIface == "" || it.name == "mld0" {
					mloIface = it.name
				}
				ifaceBand[it.name] = "MLO"
			}
			continue
		}
		if !IsWiFiIface(it.name) || it.channel <= 0 {
			continue
		}
		band := bandFromFreq(it.freqMHz, it.channel)
		if band == "" {
			continue
		}
		ifaceBand[it.name] = band
		cand := hwprofile.RadioSummary{
			Iface:      it.name,
			Band:       band,
			Channel:    it.channel,
			WidthMHz:   it.width,
			TxPowerDBm: it.txPower,
		}
		existing, exists := byBand[band]
		// Prefer primary VAP with SSID and lower numeric index (wlan0 over wlan3, wlan4 over wlan10).
		if !exists || (it.hasSSID && !bandHasSSID[band]) || (it.hasSSID == bandHasSSID[band] && wlanLess(it.name, existing.Iface)) {
			byBand[band] = cand
			bandHasSSID[band] = it.hasSSID
		}
	}

	order := []string{"2.4G", "5G", "6G"}
	out := make([]hwprofile.RadioSummary, 0, len(byBand)+1)
	for _, b := range order {
		if r, ok := byBand[b]; ok {
			out = append(out, r)
		}
	}
	if mloIface != "" {
		out = append(out, hwprofile.RadioSummary{
			Iface: mloIface,
			Band:  "MLO",
			MLO:   true,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return bandRank(out[i].Band) < bandRank(out[j].Band)
	})
	return out, ifaceBand
}

func wlanLess(a, b string) bool {
	if strings.HasPrefix(a, "wlan") && strings.HasPrefix(b, "wlan") {
		na, ea := strconv.Atoi(a[4:])
		nb, eb := strconv.Atoi(b[4:])
		if ea == nil && eb == nil && na != nb {
			return na < nb
		}
	}
	return a < b
}

func bandFromFreq(freqMHz, ch int) string {
	switch {
	case freqMHz >= 2400 && freqMHz <= 2500:
		return "2.4G"
	case freqMHz >= 5000 && freqMHz <= 5900:
		return "5G"
	case freqMHz > 5900:
		return "6G"
	case ch >= 1 && ch <= 14:
		return "2.4G"
	case ch >= 36:
		return "5G"
	default:
		return ""
	}
}

func bandRank(band string) int {
	switch band {
	case "2.4G":
		return 1
	case "5G":
		return 2
	case "6G":
		return 3
	case "MLO":
		return 4
	default:
		return 9
	}
}
