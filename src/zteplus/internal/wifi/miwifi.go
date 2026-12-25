package wifi

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"

	"zteplus/internal/hwprofile"
	"zteplus/internal/util"
)

type miwifiDriver struct {
	cmd    CommandRunner
	ifaces []string // optional override for tests
}

func newMiWiFiDriver(cmd CommandRunner) *miwifiDriver {
	return &miwifiDriver{cmd: cmd}
}

func (d *miwifiDriver) Vendor() string { return "miwifi" }

func (d *miwifiDriver) candidateIfaces(extra []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if !IsMiWiFiIface(name) || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, name := range extra {
		add(name)
	}
	if len(d.ifaces) > 0 {
		for _, name := range d.ifaces {
			add(name)
		}
	} else {
		for _, name := range discoverMiWiFiBridgeIfaces("br-lan") {
			add(name)
		}
	}
	if len(out) == 0 {
		out = []string{"wl0", "wl1"}
	}
	sort.Slice(out, func(i, j int) bool { return wlLess(out[i], out[j]) })
	return out
}

func discoverMiWiFiBridgeIfaces(bridge string) []string {
	entries, err := os.ReadDir("/sys/class/net/" + bridge + "/brif")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if IsMiWiFiIface(e.Name()) {
			out = append(out, e.Name())
		}
	}
	sort.Slice(out, func(i, j int) bool { return wlLess(out[i], out[j]) })
	return out
}

func wlLess(a, b string) bool {
	if IsMiWiFiIface(a) && IsMiWiFiIface(b) {
		na, ea := strconv.Atoi(a[2:])
		nb, eb := strconv.Atoi(b[2:])
		if ea == nil && eb == nil && na != nb {
			return na < nb
		}
	}
	return a < b
}

// Radios probes active MiWiFi AP radios via `iwinfo <wl*> info` and collapses
// multiple VAPs on the same band to the primary interface (preferring lower
// numeric index such as wl0 over wl5).
func (d *miwifiDriver) Radios(ctx context.Context, onlineByIface map[string]int) []hwprofile.RadioSummary {
	if d.cmd == nil {
		return nil
	}
	type cand struct {
		summary    hwprofile.RadioSummary
		hasTxPower bool
	}
	byBand := map[string]cand{}
	ifaceBand := map[string]string{}
	for _, name := range d.candidateIfaces(nil) {
		if ctx.Err() != nil {
			break
		}
		raw, _, err := d.cmd.Run(ctx, "iwinfo", name, "info")
		if err != nil || len(raw) == 0 {
			continue
		}
		r, hasTxPower, ok := ParseIwinfoRadio(raw, name)
		if !ok {
			continue
		}
		ifaceBand[name] = r.Band
		cur, exists := byBand[r.Band]
		if !exists || (hasTxPower && !cur.hasTxPower) || (hasTxPower == cur.hasTxPower && wlLess(name, cur.summary.Iface)) {
			byBand[r.Band] = cand{summary: r, hasTxPower: hasTxPower}
		}
	}
	if len(byBand) == 0 {
		return nil
	}
	bandClients := map[string]int{}
	for iface, n := range onlineByIface {
		if band := ifaceBand[iface]; band != "" {
			bandClients[band] += n
		}
	}
	order := []string{"2.4G", "5G", "6G"}
	out := make([]hwprofile.RadioSummary, 0, len(byBand))
	for _, b := range order {
		c, ok := byBand[b]
		if !ok {
			continue
		}
		r := c.summary
		if n := bandClients[b]; n > 0 {
			r.ClientCount = n
		} else if ctx.Err() == nil {
			if raw, _, err := d.cmd.Run(ctx, "iwinfo", r.Iface, "assoclist"); err == nil && len(raw) > 0 {
				r.ClientCount = parseIwinfoStaCount(raw)
			}
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return bandRank(out[i].Band) < bandRank(out[j].Band)
	})
	return out
}

// Stations combines `iwinfo <wl*> assoclist` (RSSI, link rate, PHY standard)
// with `ubus call trafficd hw` (HWNAT/WED-accurate per-MAC bytes and 5 s rates)
// for both wireless and wired LAN devices.
func (d *miwifiDriver) Stations(ctx context.Context, ifaces []string, _ map[string][]string) map[string]map[string]*Station {
	out := map[string]map[string]*Station{}
	if d.cmd == nil {
		return out
	}
	wirelessByMAC := map[string]*Station{}
	for _, name := range d.candidateIfaces(ifaces) {
		if ctx.Err() != nil {
			break
		}
		raw, _, err := d.cmd.Run(ctx, "iwinfo", name, "assoclist")
		if err != nil || len(raw) == 0 {
			continue
		}
		parsed := ParseIwinfoAssoclist(raw, name)
		if len(parsed) == 0 {
			continue
		}
		out[name] = parsed
		for mac, st := range parsed {
			wirelessByMAC[mac] = st
		}
	}
	if ctx.Err() != nil {
		return out
	}
	rawTD, _, err := d.cmd.Run(ctx, "ubus", "call", "trafficd", "hw")
	if err != nil || len(rawTD) == 0 {
		return out
	}
	td := ParseTrafficdHW(rawTD)
	for mac, entry := range td {
		if st := wirelessByMAC[mac]; st != nil {
			// trafficd rx_bytes/rx_rate is client download (= AP TX).
			st.TxBytes = entry.RxBytes
			st.RxBytes = entry.TxBytes
			st.RxOK = true
			st.TxOK = true
			st.DirectRateOK = true
			st.ClientRxBps = int64(entry.RxRate * 8)
			st.ClientTxBps = int64(entry.TxRate * 8)
			continue
		}
		// Keep active wired/bridge clients under the "" bucket when trafficd
		// has observed non-zero WAN-NATed counters or rates.
		if entry.RxBytes == 0 && entry.TxBytes == 0 && entry.RxRate == 0 && entry.TxRate == 0 {
			continue
		}
		if out[""] == nil {
			out[""] = map[string]*Station{}
		}
		out[""][mac] = &Station{
			MAC:          mac,
			Iface:        "",
			TxBytes:      entry.RxBytes,
			RxBytes:      entry.TxBytes,
			RxOK:         true,
			TxOK:         true,
			DirectRateOK: true,
			ClientRxBps:  int64(entry.RxRate * 8),
			ClientTxBps:  int64(entry.TxRate * 8),
		}
	}
	return out
}

// ParseIwinfoRadio parses `iwinfo <wl*> info` output into a RadioSummary.
func ParseIwinfoRadio(raw []byte, iface string) (hwprofile.RadioSummary, bool, bool) {
	var (
		hasESSID   bool
		isMaster   bool
		channel    int
		freqMHz    int
		txPower    float64
		hasTxPower bool
	)
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if idx := strings.Index(trimmed, "ESSID:"); idx >= 0 {
			essid := strings.TrimSpace(trimmed[idx+len("ESSID:"):])
			essid = strings.Trim(essid, `"`)
			if essid != "" && !strings.EqualFold(essid, "unknown") {
				hasESSID = true
			}
		}
		if strings.Contains(trimmed, "Mode: Master") {
			isMaster = true
		}
		if idx := strings.Index(trimmed, "Channel:"); idx >= 0 {
			f := strings.Fields(trimmed[idx+len("Channel:"):])
			if len(f) >= 1 {
				channel, _ = strconv.Atoi(f[0])
			}
			if len(f) >= 2 {
				freqStr := strings.TrimPrefix(f[1], "(")
				if ghz, err := strconv.ParseFloat(freqStr, 64); err == nil && ghz > 0 {
					if ghz < 100 {
						freqMHz = int(math.Round(ghz * 1000))
					} else {
						freqMHz = int(math.Round(ghz))
					}
				}
			}
		}
		if idx := strings.Index(trimmed, "Tx-Power:"); idx >= 0 {
			f := strings.Fields(trimmed[idx+len("Tx-Power:"):])
			if len(f) >= 1 {
				if pwr, err := strconv.ParseFloat(f[0], 64); err == nil && pwr > 0 {
					txPower = pwr
					hasTxPower = true
				}
			}
		}
	}
	if !hasESSID || !isMaster || channel <= 0 {
		return hwprofile.RadioSummary{}, false, false
	}
	band := bandFromFreq(freqMHz, channel)
	if band == "" {
		return hwprofile.RadioSummary{}, false, false
	}
	return hwprofile.RadioSummary{
		Iface:      iface,
		Band:       band,
		Channel:    channel,
		TxPowerDBm: txPower,
	}, hasTxPower, true
}

func parseIwinfoStaCount(raw []byte) int {
	count := 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "stacount:"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && n >= 0 {
				return n
			}
		}
		f := strings.Fields(trimmed)
		if len(f) >= 12 {
			if _, err := util.NormalizeMAC(f[0]); err == nil {
				count++
			}
		}
	}
	return count
}

// ParseIwinfoAssoclist parses MiWiFi `iwinfo <wl*> assoclist` tabular output.
// Columns: CLIENT_MAC PHY SECU RSSI NOISE SNR RX_RATE RX_UC(pkt) RX_UC(kbyte)
// RX_MC(pkt) RX_MC(kbyte) TX_RATE ... MAXRATE.
func ParseIwinfoAssoclist(raw []byte, iface string) map[string]*Station {
	out := map[string]*Station{}
	phyIdx, rssiIdx, rxRateIdx, txRateIdx := 1, 3, 6, 11
	for line := range strings.SplitSeq(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "No station") {
			continue
		}
		if strings.HasPrefix(trimmed, "CLIENT_MAC") && strings.Contains(trimmed, "|") {
			cols := strings.Split(trimmed, "|")
			for i, col := range cols {
				switch strings.TrimSpace(col) {
				case "PHY":
					phyIdx = i
				case "RSSI":
					rssiIdx = i
				case "RX_RATE":
					rxRateIdx = i
				case "TX_RATE":
					txRateIdx = i
				}
			}
			continue
		}
		f := strings.Fields(trimmed)
		if len(f) <= txRateIdx {
			continue
		}
		mac, err := util.NormalizeMAC(f[0])
		if err != nil {
			continue
		}
		st := &Station{MAC: mac, Iface: iface}
		if phyIdx < len(f) {
			st.Mode = formatMiWiFiPHY(f[phyIdx])
		}
		if rssiIdx < len(f) {
			if rssi, err := strconv.Atoi(f[rssiIdx]); err == nil && rssi < 0 && rssi > -120 {
				st.SignalDBm = rssi
			}
		}
		var txRate, rxRate float64
		if txRateIdx < len(f) {
			txRate, _ = strconv.ParseFloat(f[txRateIdx], 64)
		}
		if rxRateIdx < len(f) {
			rxRate, _ = strconv.ParseFloat(f[rxRateIdx], 64)
		}
		if txRate > 0 {
			st.LinkMbps = txRate
		} else if rxRate > 0 {
			st.LinkMbps = rxRate
		}
		out[mac] = st
	}
	return out
}

func formatMiWiFiPHY(phy string) string {
	switch strings.ToLower(strings.TrimSpace(phy)) {
	case "be":
		return "Wi-Fi 7"
	case "ax":
		return "Wi-Fi 6"
	case "ac":
		return "Wi-Fi 5"
	case "n":
		return "Wi-Fi 4"
	case "a", "g", "b":
		return "802.11" + strings.ToLower(strings.TrimSpace(phy))
	default:
		return ""
	}
}

// TrafficdDevice holds HWNAT/WED-aware per-MAC traffic counters from
// `ubus call trafficd hw`. RxBytes/RxRate are client download; TxBytes/TxRate
// are client upload (bytes and bytes/sec respectively).
type TrafficdDevice struct {
	MAC     string
	Iface   string
	Assoc   bool
	RxBytes uint64
	TxBytes uint64
	RxRate  uint64
	TxRate  uint64
}

// ParseTrafficdHW parses `ubus call trafficd hw` JSON output.
func ParseTrafficdHW(raw []byte) map[string]TrafficdDevice {
	var doc map[string]struct {
		HW     string `json:"hw"`
		Ifname string `json:"ifname"`
		Assoc  int    `json:"assoc"`
		IPList []struct {
			RxBytes uint64 `json:"rx_bytes"`
			TxBytes uint64 `json:"tx_bytes"`
			RxRate  uint64 `json:"rx_rate"`
			TxRate  uint64 `json:"tx_rate"`
		} `json:"ip_list"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	out := make(map[string]TrafficdDevice, len(doc))
	for key, v := range doc {
		rawMAC := v.HW
		if rawMAC == "" {
			rawMAC = key
		}
		mac, err := util.NormalizeMAC(rawMAC)
		if err != nil {
			continue
		}
		dev := TrafficdDevice{
			MAC:   mac,
			Iface: strings.TrimSpace(v.Ifname),
			Assoc: v.Assoc != 0,
		}
		for _, ip := range v.IPList {
			dev.RxBytes += ip.RxBytes
			dev.TxBytes += ip.TxBytes
			dev.RxRate += ip.RxRate
			dev.TxRate += ip.TxRate
		}
		out[mac] = dev
	}
	return out
}
