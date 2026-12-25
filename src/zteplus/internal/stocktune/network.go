package stocktune

import (
	"context"
	"encoding/hex"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// NetworkSummary contains observations only. Missing sources are unknown.
// Do not embed raw kernel lines, CSP rows or clock errors here.
type NetworkSummary struct {
	CollectedAt  string        `json:"collected_at"`
	IPv4Default  *bool         `json:"ipv4_default_route,omitempty"`
	IPv6Default  *bool         `json:"ipv6_default_route,omitempty"`
	IPv6         *IPv6Summary  `json:"ipv6,omitempty"`
	StationLinks *StationLinks `json:"station_links,omitempty"`
	DHCP         *DHCPSummary  `json:"dhcp,omitempty"`
	Clock        *ClockSummary `json:"clock,omitempty"`
}

type ClockSummary struct {
	BeforeBuild bool `json:"before_build"`
	Clamped     bool `json:"clamped"`
	SNTPApplied bool `json:"sntp_applied"`
}

type IPv6Summary struct {
	Global       bool   `json:"global"`
	BridgeGlobal bool   `json:"br0_global"`
	BridgeIface  string `json:"bridge_iface,omitempty"`
	ULA          bool   `json:"ula"`
	LinkLocal    bool   `json:"link_local"`
}

type StationLinks struct {
	Sampled int `json:"sampled"`
	Carrier int `json:"carrier"`
}

func (e *Engine) InspectNetwork(ctx context.Context) NetworkSummary {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	n := NetworkSummary{CollectedAt: e.now().UTC().Format(time.RFC3339), IPv4Default: defaultRouteV4(e.fs)}
	if b, err := e.fs.ReadFile("/proc/net/if_inet6"); err == nil {
		n.IPv6 = ipv6Addresses(b)
	}
	if b, err := e.fs.ReadFile("/proc/net/ipv6_route"); err == nil {
		n.IPv6Default = ipv6Default(b)
	}
	// SR7100 exposes station interfaces here. Carrier alone does not establish
	// a Mesh role, backhaul type or the presence/absence of a remote node.
	var links StationLinks
	for _, iface := range []string{"apcli0", "apcli1"} {
		b, err := e.fs.ReadFile("/sys/class/net/" + iface + "/carrier")
		if err != nil {
			continue
		}
		switch strings.TrimSpace(string(b)) {
		case "1":
			links.Carrier++
		case "0":
		default:
			continue
		}
		links.Sampled++
	}
	if links.Sampled > 0 {
		n.StationLinks = &links
	}
	n.DHCP = e.dhcpSummary(ctx)
	return n
}

// InspectLinuxNetwork collects vendor-agnostic read-only network observations
// from Linux /proc and OpenWrt/MiWiFi UCI DHCP config without sendcmd.
func InspectLinuxNetwork(fs FS, now func() time.Time, brIface, lanCIDR string) NetworkSummary {
	if fs == nil {
		fs = OSFS{}
	}
	if now == nil {
		now = time.Now
	}
	br := strings.TrimSpace(brIface)
	if br == "" {
		br = "br0"
	}
	n := NetworkSummary{CollectedAt: now().UTC().Format(time.RFC3339), IPv4Default: defaultRouteV4(fs)}
	if b, err := fs.ReadFile("/proc/net/if_inet6"); err == nil {
		n.IPv6 = ipv6AddressesForBridge(b, br)
	}
	if b, err := fs.ReadFile("/proc/net/ipv6_route"); err == nil {
		n.IPv6Default = ipv6Default(b)
	}
	n.DHCP = uciDHCPSummary(fs, lanCIDR)
	return n
}

func uciDHCPSummary(fs FS, lanCIDR string) *DHCPSummary {
	raw, err := fs.ReadFile("/etc/config/dhcp")
	if err != nil {
		return nil
	}
	inLan := false
	ignore := false
	startVal, limitVal := -1, -1
	for line := range strings.SplitSeq(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasPrefix(trim, "config ") {
			f := strings.Fields(trim)
			inLan = len(f) >= 3 && f[1] == "dhcp" && strings.Trim(f[2], "'\"") == "lan"
			continue
		}
		if !inLan {
			continue
		}
		f := strings.Fields(trim)
		if len(f) < 3 || f[0] != "option" {
			continue
		}
		k := strings.Trim(f[1], "'\"")
		v := strings.Trim(f[2], "'\"")
		switch k {
		case "ignore":
			ignore = v == "1" || strings.EqualFold(v, "true")
		case "start":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 65535 {
				startVal = n
			}
		case "limit":
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 65535 {
				limitVal = n
			}
		}
	}
	if ignore || startVal < 0 || limitVal <= 0 {
		return nil
	}
	summary := &DHCPSummary{Pools: 1, Addresses: uint64(limitVal)}
	prefix, pErr := netip.ParsePrefix(strings.TrimSpace(lanCIDR))
	if pErr == nil && prefix.Addr().Is4() {
		if leases, err := fs.ReadFile("/tmp/dhcp.leases"); err == nil {
			seen := map[netip.Addr]bool{}
			for line := range strings.SplitSeq(string(leases), "\n") {
				f := strings.Fields(line)
				if len(f) < 3 {
					continue
				}
				ip, err := netip.ParseAddr(f[2])
				if err != nil || !ip.Is4() || !prefix.Contains(ip) {
					continue
				}
				seen[ip] = true
			}
			n := len(seen)
			summary.Observed = &n
		}
	}
	return summary
}

func ipv6Addresses(raw []byte) *IPv6Summary {
	return ipv6AddressesForBridge(raw, "br0")
}

func ipv6AddressesForBridge(raw []byte, brIface string) *IPv6Summary {
	br := strings.TrimSpace(brIface)
	if br == "" {
		br = "br0"
	}
	var result IPv6Summary
	if br != "br0" {
		result.BridgeIface = br
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 6 || len(f[0]) != 32 {
			return nil
		}
		var a [16]byte
		if _, err := hex.Decode(a[:], []byte(f[0])); err != nil {
			return nil
		}
		index, e1 := strconv.ParseUint(f[1], 16, 32)
		plen, e2 := strconv.ParseUint(f[2], 16, 8)
		_, e3 := strconv.ParseUint(f[3], 16, 8)
		flags, e4 := strconv.ParseUint(f[4], 16, 32)
		if e1 != nil || index == 0 || e2 != nil || plen > 128 || e3 != nil || e4 != nil {
			return nil
		}
		const dadFailed, deprecated, tentative = 0x08, 0x20, 0x40
		if flags&(dadFailed|deprecated|tentative) != 0 || f[5] == "lo" {
			continue
		}
		ip := netip.AddrFrom16(a)
		switch {
		case a[0]&0xe0 == 0x20:
			result.Global = true
			if f[5] == br {
				result.BridgeGlobal = true
			}
		case !ip.Is4In6() && ip.IsPrivate():
			result.ULA = true
		case !ip.Is4In6() && ip.IsLinkLocalUnicast():
			result.LinkLocal = true
		}
	}
	return &result
}

// /proc/net/ipv6_route includes kernel reject sentinels. Count only a
// device-backed, non-source-specific default. No policy routing inference.
func ipv6Default(raw []byte) *bool {
	found := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 10 {
			return nil
		}
		for i, width := range [...]int{32, 2, 32, 2, 32, 8, 8, 8, 8} {
			if len(f[i]) != width {
				return nil
			}
			var scratch [16]byte
			if _, err := hex.Decode(scratch[:], []byte(f[i])); err != nil {
				return nil
			}
		}
		for _, i := range []int{1, 3} {
			if p, _ := strconv.ParseUint(f[i], 16, 8); p > 128 {
				return nil
			}
		}
		flags, _ := strconv.ParseUint(f[8], 16, 32)
		const zero = "00000000000000000000000000000000"
		const up, reject = 1, 0x200
		if f[0] == zero && f[1] == "00" && f[2] == zero && f[3] == "00" && flags&up != 0 && flags&reject == 0 && f[9] != "lo" {
			found = true
		}
	}
	return &found
}

type BandQuality struct {
	Band        string  `json:"band"`
	Stations    int     `json:"stations"`
	RSSISamples int     `json:"rssi_samples"`
	Weak        int     `json:"weak_rssi"`
	SNRSamples  int     `json:"snr_samples"`
	LowSNR      int     `json:"low_snr"`
	MinTX       float64 `json:"min_tx_mbps,omitempty"`
	MinRX       float64 `json:"min_rx_mbps,omitempty"`
}

// Quality uses the merged station set. Never copy device or interface names.
// Lower bounds are triage hints, not a diagnosis or a throughput test.
func (r WiFiStatusReport) Quality() []BandQuality {
	var out []BandQuality
	byBand := map[string]*BandQuality{}
	seen := map[string]bool{}
	for _, s := range r.Stations {
		id := strings.ToLower(strings.TrimSpace(s.MAC))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		band := s.Band
		switch band {
		case "2.4G", "5G", "6G", "MLO":
		default:
			band = "unknown"
		}
		q := byBand[band]
		if q == nil {
			q = &BandQuality{Band: band}
			byBand[band] = q
		}
		q.Stations++
		if s.RSSIDBm < 0 && s.RSSIDBm >= -126 {
			q.RSSISamples++
			if s.RSSIDBm <= -75 {
				q.Weak++
			}
		}
		if s.SNR > 0 && s.SNR <= 100 {
			q.SNRSamples++
			if s.SNR < 20 {
				q.LowSNR++
			}
		}
		if s.LinkMbps > 0 && !math.IsInf(s.LinkMbps, 0) && (q.MinTX == 0 || s.LinkMbps < q.MinTX) {
			q.MinTX = s.LinkMbps
		}
		if s.RxMbps > 0 && !math.IsInf(s.RxMbps, 0) && (q.MinRX == 0 || s.RxMbps < q.MinRX) {
			q.MinRX = s.RxMbps
		}
	}
	for _, band := range []string{"2.4G", "5G", "6G", "MLO", "unknown"} {
		if q := byBand[band]; q != nil {
			out = append(out, *q)
		}
	}
	return out
}
