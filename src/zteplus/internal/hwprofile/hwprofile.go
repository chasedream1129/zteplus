// Package hwprofile probes stock ZTE router hardware capabilities at startup
// and classifies the device into a resource tier (compact / standard / pro / ultra)
// so a single static zteplus binary adapts automatically across 256 MiB, 512 MiB,
// 1 GiB, and future 2 GiB+ models without per-model builds.
package hwprofile

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"zteplus/internal/util"
)

// Tier classifies router hardware resource capacity.
//   - compact:  256 MiB entry Wi-Fi 7 routers (e.g., BE3600 Pro / SR7011)
//   - standard: 512 MiB mainstream routers (e.g., BE5100 / SR7100)
//   - pro:      1 GiB Pro/flagship routers (e.g., BE7200 Pro+ / SR7410)
//   - ultra:    2 GiB+ routers (reserved for future high-memory models)
type Tier string

const (
	TierCompact  Tier = "compact"
	TierStandard Tier = "standard"
	TierPro      Tier = "pro"
	TierUltra    Tier = "ultra"
)

// Capability tokens reported in Profile.Capabilities and checked by .cpk gates.
const (
	CapProRAM       = "pro_ram"
	Cap25G          = "25g"
	CapUSB          = "usb"
	CapMLO          = "mlo"
	CapWiFiQualcomm = "wifi_qualcomm"
	CapWiFiMediaTek = "wifi_mediatek"
	CapAESCE        = "aes_ce"
)

// TierLimits defines the adaptive resource ceilings for a hardware tier.
type TierLimits struct {
	CoreMemoryLimitMB  int   `json:"core_memory_limit_mb"`
	GoMemoryLimitMB    int   `json:"go_memory_limit_mb"`
	PluginMemoryCapMB  int   `json:"plugin_memory_cap_mb"`
	DNSCacheCeiling    int   `json:"dns_cache_ceiling"`
	DNSCacheMaxBytes   int   `json:"dns_cache_max_bytes"`
	MaxSnapshots       int   `json:"max_snapshots"`
	MaxSnapshotsBytes  int64 `json:"max_snapshots_bytes"`
	AdblockMaxRules    int   `json:"adblock_max_rules"`
	AdblockFlashBudget int64 `json:"adblock_flash_budget_bytes"`
}

// LimitsForTier returns the empirically calibrated resource budget for tier.
// TierStandard matches the verified BE5100 4B8 baseline byte-for-byte.
func LimitsForTier(t Tier) TierLimits {
	switch t {
	case TierUltra:
		return TierLimits{
			CoreMemoryLimitMB:  512,
			GoMemoryLimitMB:    192,
			PluginMemoryCapMB:  192,
			DNSCacheCeiling:    32768,
			DNSCacheMaxBytes:   16 << 20,
			MaxSnapshots:       16,
			MaxSnapshotsBytes:  4 << 20,
			AdblockMaxRules:    2_000_000,
			AdblockFlashBudget: 16 << 20,
		}
	case TierPro:
		return TierLimits{
			CoreMemoryLimitMB:  256,
			GoMemoryLimitMB:    128,
			PluginMemoryCapMB:  96,
			DNSCacheCeiling:    24576,
			DNSCacheMaxBytes:   12 << 20,
			MaxSnapshots:       10,
			MaxSnapshotsBytes:  2 << 20,
			AdblockMaxRules:    1_500_000,
			AdblockFlashBudget: 14 << 20,
		}
	case TierCompact:
		return TierLimits{
			CoreMemoryLimitMB:  64,
			GoMemoryLimitMB:    24,
			PluginMemoryCapMB:  16,
			DNSCacheCeiling:    4096,
			DNSCacheMaxBytes:   2 << 20,
			MaxSnapshots:       3,
			MaxSnapshotsBytes:  384 << 10,
			AdblockMaxRules:    250_000,
			AdblockFlashBudget: 8 << 20,
		}
	default:
		return TierLimits{
			CoreMemoryLimitMB:  128,
			GoMemoryLimitMB:    64,
			PluginMemoryCapMB:  32,
			DNSCacheCeiling:    8192,
			DNSCacheMaxBytes:   4 << 20,
			MaxSnapshots:       5,
			MaxSnapshotsBytes:  512 << 10,
			AdblockMaxRules:    800_000,
			AdblockFlashBudget: 8 << 20,
		}
	}
}

// EthPort describes one physical Ethernet port from /proc/capability/ethernetmac.
type EthPort struct {
	Name         string `json:"name"`
	MaxSpeedMbps int    `json:"max_speed_mbps"`
	Role         string `json:"role"` // "wan" | "lan"
	LinkUp       bool   `json:"link_up"`
}

// RadioSummary describes one active Wi-Fi AP/MLO radio for system info display.
type RadioSummary struct {
	Iface       string  `json:"iface"`
	Band        string  `json:"band"` // "2.4G" | "5G" | "6G" | "MLO"
	Channel     int     `json:"channel,omitempty"`
	WidthMHz    int     `json:"width_mhz,omitempty"`
	TxPowerDBm  float64 `json:"tx_power_dbm,omitempty"`
	ClientCount int     `json:"client_count"`
	MLO         bool    `json:"mlo,omitempty"`
}

// USBInfo describes read-only USB controller & attached storage state.
type USBInfo struct {
	Present          bool   `json:"present"`
	Ports            int    `json:"ports,omitempty"`
	ConnectedDevices int    `json:"connected_devices"`
	SambaEnabled     bool   `json:"samba_enabled,omitempty"`
	NetbiosName      string `json:"netbios_name,omitempty"`
}

// Profile is the probed hardware & capability snapshot for the running router.
type Profile struct {
	Vendor          string         `json:"vendor,omitempty"` // "zte" | "xiaomi" | ""
	BoardType       string         `json:"board_type,omitempty"`
	FirmwareVersion string         `json:"firmware_version,omitempty"`
	CPUName         string         `json:"cpu_name,omitempty"`
	CPUCores        int            `json:"cpu_cores"`
	RAMMB           int            `json:"ram_mb"`
	MemTotalBytes   uint64         `json:"mem_total_bytes,omitempty"`
	FlashMB         int            `json:"flash_mb,omitempty"`
	Tier            Tier           `json:"tier"`
	ConntrackMax    int            `json:"conntrack_max"`
	FFEMaxFlows     int            `json:"ffe_max_flows"`
	OffloadEngine   string         `json:"offload_engine,omitempty"` // e.g. "mtk_hnat" | "mtk_hnat_wed"
	OffloadActive   *bool          `json:"offload_active,omitempty"`
	OffloadFlows    int            `json:"offload_flows,omitempty"`
	WiFiVendor      string         `json:"wifi_vendor"` // "qualcomm" | "mediatek" | "generic"
	HasMLO          bool           `json:"has_mlo"`
	HasAESCE        bool           `json:"has_aes_ce,omitempty"`
	MemoryCgroup    *bool          `json:"memory_cgroup,omitempty"`
	Ports           []EthPort      `json:"ports,omitempty"`
	Radios          []RadioSummary `json:"radios,omitempty"`
	USB             USBInfo        `json:"usb"`
	Capabilities    []string       `json:"capabilities"`
	Limits          TierLimits     `json:"limits"`
}

// IsMiWiFi reports whether the profiled host runs stock Xiaomi MiWiFi firmware.
func (p Profile) IsMiWiFi() bool { return p.Vendor == "xiaomi" }

// EffectiveCoreMemoryMB resolves the effective service cgroup memory cap.
// A configured value of 0 means automatic; the shipped BE5100 default (128)
// also scales automatically on Compact/Pro/Ultra tiers while respecting explicit
// operator overrides within a per-tier safety ceiling (80 MiB compact /
// 192 MiB standard / 384 MiB pro / 768 MiB ultra).
func (p Profile) EffectiveCoreMemoryMB(configured int) int {
	lim := p.effectiveLimits().CoreMemoryLimitMB
	if configured <= 0 || (configured == 128 && lim != 128) {
		return lim
	}
	maxCap := 192
	switch p.Tier {
	case TierCompact:
		maxCap = 80
	case TierPro:
		maxCap = 384
	case TierUltra:
		maxCap = 768
	}
	if configured > maxCap {
		return maxCap
	}
	return configured
}

// EffectivePluginMemoryCapMB resolves the effective .cpk plugin memory pool.
// In addition to auto-scaling 0 and the shipped 32 MiB default on Compact/Pro/
// Ultra tiers, it enforces a per-tier safety ceiling (24 MiB compact /
// 64 MiB standard / 128 MiB pro / 256 MiB ultra) so lower-RAM routers remain
// protected from oversized configs.
func (p Profile) EffectivePluginMemoryCapMB(configured int) int {
	lim := p.effectiveLimits().PluginMemoryCapMB
	if configured <= 0 || (configured == 32 && lim != 32) {
		return lim
	}
	maxCap := 64
	switch p.Tier {
	case TierCompact:
		maxCap = 24
	case TierPro:
		maxCap = 128
	case TierUltra:
		maxCap = 256
	}
	if configured > maxCap {
		return maxCap
	}
	return configured
}

// EffectiveLimits returns the profile's limits, falling back to TierStandard
// when the profile is zero-initialized (e.g. in unit tests).
func (p Profile) EffectiveLimits() TierLimits {
	return p.effectiveLimits()
}

func (p Profile) effectiveLimits() TierLimits {
	def := LimitsForTier(p.Tier)
	if p.Limits == (TierLimits{}) {
		return def
	}
	out := p.Limits
	if out.CoreMemoryLimitMB <= 0 {
		out.CoreMemoryLimitMB = def.CoreMemoryLimitMB
	}
	if out.GoMemoryLimitMB <= 0 {
		out.GoMemoryLimitMB = def.GoMemoryLimitMB
	}
	if out.PluginMemoryCapMB <= 0 {
		out.PluginMemoryCapMB = def.PluginMemoryCapMB
	}
	if out.DNSCacheCeiling <= 0 {
		out.DNSCacheCeiling = def.DNSCacheCeiling
	}
	if out.DNSCacheMaxBytes <= 0 {
		out.DNSCacheMaxBytes = def.DNSCacheMaxBytes
	}
	if out.MaxSnapshots <= 0 {
		out.MaxSnapshots = def.MaxSnapshots
	}
	if out.MaxSnapshotsBytes <= 0 {
		out.MaxSnapshotsBytes = def.MaxSnapshotsBytes
	}
	if out.AdblockMaxRules <= 0 {
		out.AdblockMaxRules = def.AdblockMaxRules
	}
	if out.AdblockFlashBudget <= 0 {
		out.AdblockFlashBudget = def.AdblockFlashBudget
	}
	return out
}

// HasCapability reports whether capability token cap is present.
func (p Profile) HasCapability(cap string) bool {
	want := strings.ToLower(strings.TrimSpace(cap))
	for _, c := range p.Capabilities {
		if strings.ToLower(c) == want {
			return true
		}
	}
	return false
}

// FSReader abstracts the read-only procfs/sysfs filesystem lookups for tests.
type FSReader interface {
	ReadFile(path string) ([]byte, error)
	Stat(path string) (os.FileInfo, error)
	ReadDir(path string) ([]os.DirEntry, error)
}

// CmdRunner abstracts optional read-only command execution (e.g. sendcmd).
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// OSReader implements FSReader against the host OS filesystem.
type OSReader struct{}

func (OSReader) ReadFile(path string) ([]byte, error)       { return os.ReadFile(path) }
func (OSReader) Stat(path string) (os.FileInfo, error)      { return os.Stat(path) }
func (OSReader) ReadDir(path string) ([]os.DirEntry, error) { return os.ReadDir(path) }

// ClassifyTier maps physical RAM (from boardtype) and Linux MemTotal to a tier.
// On ZTE Wi-Fi 7 routers with 1024 MiB DDR, kernel/Wi-Fi/NPU reservations can
// leave ~660 MiB in /proc/meminfo, so boardtype totalram takes precedence when
// available and the MemTotal fallback threshold sits cleanly between 512 MiB
// (~413 MiB MemTotal) and 1024 MiB (~663 MiB MemTotal).
func ClassifyTier(boardRAMMB int, memTotalBytes uint64) Tier {
	if boardRAMMB > 0 {
		switch {
		case boardRAMMB <= 320:
			return TierCompact
		case boardRAMMB >= 1536:
			return TierUltra
		case boardRAMMB >= 768:
			return TierPro
		default:
			return TierStandard
		}
	}
	if memTotalBytes > 0 && memTotalBytes < 300<<20 {
		return TierCompact
	}
	memMiB := int(memTotalBytes >> 20)
	switch {
	case memMiB >= 1280:
		return TierUltra
	case memMiB >= 600:
		return TierPro
	default:
		return TierStandard
	}
}

// Probe performs a fast, fail-safe read-only hardware probe.
func Probe(ctx context.Context, fs FSReader, cmd CmdRunner) Profile {
	if fs == nil {
		fs = OSReader{}
	}
	p := Profile{
		Tier:         TierStandard,
		ConntrackMax: 20000,
		FFEMaxFlows:  40000,
		WiFiVendor:   "generic",
	}

	// 1. /proc/capability/boardtype
	boardRAMMB := 0
	if b, err := fs.ReadFile("/proc/capability/boardtype"); err == nil {
		bt := parseKVColon(b)
		p.Vendor = "zte"
		p.BoardType = bt["type"]
		p.CPUName = bt["cpuname"]
		if n, err := strconv.Atoi(bt["cpuprocess"]); err == nil && n > 0 && n <= 1024 {
			p.CPUCores = n
		}
		if n := parseMegabytes(bt["totalram"]); n > 0 {
			boardRAMMB = n
			p.RAMMB = n
		}
		if n := parseMegabytes(bt["flashsize"]); n > 0 {
			p.FlashMB = n
		}
	}
	if p.CPUCores <= 0 {
		p.CPUCores = probeCPUCores(fs)
	}

	// 2. /proc/meminfo
	if b, err := fs.ReadFile("/proc/meminfo"); err == nil {
		p.MemTotalBytes = parseMemTotal(b)
		if p.RAMMB == 0 && p.MemTotalBytes > 0 {
			p.RAMMB = int(p.MemTotalBytes >> 20)
		}
	}

	// 3. Classify tier & limits.
	// On non-Linux hosts where /proc/capability/boardtype and /proc/meminfo do
	// not exist, stay on TierStandard so dev-mock / offline tests match baseline.
	if boardRAMMB > 0 || p.MemTotalBytes > 0 {
		p.Tier = ClassifyTier(boardRAMMB, p.MemTotalBytes)
		// When boardtype is missing on 1 GiB/2 GiB Wi-Fi 7 routers where kernel/NPU
		// reservations reduce MemTotal (~663 MiB on 1 GiB DDR), ensure RAMMB reflects
		// the tier physical floor so pro_ram .cpk plugins (e.g. min_ram_mb: 768) pass.
		if boardRAMMB == 0 {
			switch p.Tier {
			case TierPro:
				if p.RAMMB < 768 {
					p.RAMMB = 1024
				}
			case TierUltra:
				if p.RAMMB < 1536 {
					p.RAMMB = 2048
				}
			}
		}
	}
	p.Limits = LimitsForTier(p.Tier)

	// 4. Conntrack & FFE ceilings.
	if b, err := fs.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
			p.ConntrackMax = n
		}
	}
	if b, err := fs.ReadFile("/proc/zte/sys/ffe/ffeinfo"); err == nil {
		if n := parseFFEMaxFlows(b); n > 0 {
			p.FFEMaxFlows = n
		}
	}
	if b, err := fs.ReadFile("/proc/cgroups"); err == nil {
		hasMem := hasEnabledCgroupSubsys(b, "memory")
		p.MemoryCgroup = &hasMem
	}

	// 5. Ethernet ports (/proc/capability/ethernetmac, falling back to /sys/class/net/eth*
	//    when the vendor proc file is absent or uses an unrecognized format).
	if b, err := fs.ReadFile("/proc/capability/ethernetmac"); err == nil {
		p.Ports = parseEthernetMac(b)
	}
	if len(p.Ports) == 0 {
		p.Ports = probeSysfsPorts(fs)
	}

	// 6. Wi-Fi vendor, MLO, and ARMv8 AES-CE crypto detection.
	p.WiFiVendor = detectWiFiVendor(fs)
	for _, mld := range []string{"/sys/class/net/mld0", "/sys/class/net/mld1", "/sys/class/net/mld-wifi0"} {
		if _, err := fs.Stat(mld); err == nil {
			p.HasMLO = true
			break
		}
	}
	if b, err := fs.ReadFile("/proc/cpuinfo"); err == nil {
		p.HasAESCE = hasCPUInfoFeature(b, "aes")
	}

	// 7. USB capability (/proc/capability/portinfo).
	if b, err := fs.ReadFile("/proc/capability/portinfo"); err == nil {
		pi := parseKVColon(b)
		if n, err := strconv.Atoi(pi["usb"]); err == nil && n > 0 {
			p.USB.Present = true
			p.USB.Ports = n
		}
	}

	// 8. Refresh dynamic carrier & USB state, then derive capabilities list.
	RefreshDynamic(ctx, &p, fs, cmd)
	p.Capabilities = buildCapabilities(p)
	return p
}

// RefreshDynamic updates mutable runtime indicators (Ethernet link carrier and
// attached USB devices / Samba state) in place without re-reading static info.
func RefreshDynamic(ctx context.Context, p *Profile, fs FSReader, cmd CmdRunner) {
	if p == nil {
		return
	}
	if fs == nil {
		fs = OSReader{}
	}
	for i := range p.Ports {
		dir := filepath.Join("/sys/class/net", p.Ports[i].Name)
		b, err := fs.ReadFile(filepath.Join(dir, "carrier"))
		p.Ports[i].LinkUp = err == nil && strings.TrimSpace(string(b)) == "1"
		if p.Ports[i].LinkUp && p.Ports[i].MaxSpeedMbps == 0 {
			if sb, serr := fs.ReadFile(filepath.Join(dir, "speed")); serr == nil {
				if spd := parseSysfsSpeedMbps(sb); spd > 0 {
					p.Ports[i].MaxSpeedMbps = spd
				}
			}
		}
	}
	if p.USB.Present {
		p.USB.ConnectedDevices = countUSBDevices(fs)
		if cmd != nil {
			if out, _, err := cmd.Run(ctx, "sendcmd", "1", "DB", "p", "SambaCfg"); err == nil {
				enabled, netbios := parseSambaCfg(out)
				p.USB.SambaEnabled = enabled
				p.USB.NetbiosName = netbios
			}
		}
	}
	if p.IsMiWiFi() {
		refreshMiWiFiOffload(p, fs)
	}
}

func refreshMiWiFiOffload(p *Profile, fs FSReader) {
	b, err := fs.ReadFile("/sys/kernel/debug/hnat/hook_toggle")
	if err != nil {
		return
	}
	active := strings.TrimSpace(string(b)) == "1"
	engine := "mtk_hnat"
	if w, err := fs.ReadFile("/sys/kernel/debug/hnat/whnat_interface"); err == nil && strings.TrimSpace(string(w)) != "" {
		engine = "mtk_hnat_wed"
	}
	p.OffloadEngine = engine
	p.OffloadActive = &active
	if active {
		if entries, err := fs.ReadFile("/sys/kernel/debug/hnat/all_entry"); err == nil {
			p.OffloadFlows = bytes.Count(entries, []byte("state=BIND"))
		} else {
			p.OffloadFlows = 0
		}
	} else {
		p.OffloadFlows = 0
	}
}

func hasEnabledCgroupSubsys(raw []byte, name string) bool {
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 4 && f[0] == name {
			return f[3] == "1"
		}
	}
	return false
}

// ResolveIW prefers stock locations and verifies the PATH fallback against
// the same filesystem used for the rest of the hardware probe.
func ResolveIW(fs FSReader) string {
	for _, path := range []string{"/sbin/iw", "/usr/sbin/iw"} {
		if info, err := fs.Stat(path); err == nil && !info.IsDir() {
			return path
		}
	}
	if path, err := exec.LookPath("iw"); err == nil {
		if _, err := fs.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

func detectWiFiVendor(fs FSReader) string {
	_, errApstats := fs.Stat("/sbin/apstats")
	_, errWlanCfg := fs.Stat("/sbin/wlanconfig")
	if errApstats == nil || errWlanCfg == nil {
		return "qualcomm"
	}
	if ResolveIW(fs) != "" {
		return "mediatek"
	}
	for _, mod := range []string{"mt7993", "mtk_hwifi", "mt_wifi"} {
		if _, err := fs.Stat("/sys/module/" + mod); err == nil {
			return "mediatek"
		}
	}
	if b, err := fs.ReadFile("/proc/modules"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			if strings.Contains(f[0], "mt7993") || f[0] == "mtk_hwifi" || f[0] == "mt_wifi" {
				return "mediatek"
			}
		}
	}
	return "generic"
}

// BuildCapabilities derives the sorted capability token list for a Profile.
func BuildCapabilities(p Profile) []string {
	return buildCapabilities(p)
}

func buildCapabilities(p Profile) []string {
	caps := make([]string, 0, 6)
	if p.Tier == TierPro || p.Tier == TierUltra {
		caps = append(caps, CapProRAM)
	}
	for _, port := range p.Ports {
		if port.MaxSpeedMbps >= 2500 {
			caps = append(caps, Cap25G)
			break
		}
	}
	if p.USB.Present {
		caps = append(caps, CapUSB)
	}
	if p.HasMLO {
		caps = append(caps, CapMLO)
	}
	if p.HasAESCE {
		caps = append(caps, CapAESCE)
	}
	switch p.WiFiVendor {
	case "qualcomm":
		caps = append(caps, CapWiFiQualcomm)
	case "mediatek":
		caps = append(caps, CapWiFiMediaTek)
	}
	sort.Strings(caps)
	return caps
}

func parseKVColon(b []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if key != "" {
			out[key] = val
		}
	}
	return out
}

func parseMegabytes(s string) int {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := 1
	switch {
	case strings.HasSuffix(s, "GIB"):
		s = strings.TrimSuffix(s, "GIB")
		mult = 1024
	case strings.HasSuffix(s, "GB"):
		s = strings.TrimSuffix(s, "GB")
		mult = 1024
	case strings.HasSuffix(s, "G"):
		s = strings.TrimSuffix(s, "G")
		mult = 1024
	case strings.HasSuffix(s, "MIB"):
		s = strings.TrimSuffix(s, "MIB")
	case strings.HasSuffix(s, "MB"):
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "M"):
		s = strings.TrimSuffix(s, "M")
	}
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return 0
	}
	return n * mult
}

func parseMemTotal(b []byte) uint64 {
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 {
			if kb, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				return kb * 1024
			}
		}
	}
	return 0
}

func parseFFEMaxFlows(b []byte) int {
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if rest, ok := strings.CutPrefix(line, "max flow:"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(rest)); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func parseEthernetMac(b []byte) []EthPort {
	var ports []EthPort
	wanLPort := 0
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "IfName") {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "wan_lport") {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
				wanLPort = n
			}
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[0], "eth") {
			continue
		}
		mbps := parsePortSpeedMbps(f[1])
		if mbps <= 0 {
			continue
		}
		ports = append(ports, EthPort{
			Name:         f[0],
			MaxSpeedMbps: mbps,
			Role:         "lan",
		})
	}
	for i := range ports {
		if ports[i].Name == "eth"+strconv.Itoa(wanLPort) {
			ports[i].Role = "wan"
		}
	}
	return ports
}

func parsePortSpeedMbps(raw string) int {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, "BPS")
	switch {
	case strings.HasSuffix(s, "G"):
		val, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "G")), 64)
		if err != nil || val <= 0 || val > 100 {
			return 0
		}
		return int(val*1000 + 0.5)
	case strings.HasSuffix(s, "M"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "M"))
	}
	mbps, err := strconv.Atoi(s)
	if err != nil || mbps <= 0 || mbps > 100000 {
		return 0
	}
	return mbps
}

func parseSysfsSpeedMbps(raw []byte) int {
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n <= 0 || n > 100000 {
		return 0
	}
	return n
}

func probeSysfsPorts(fs FSReader) []EthPort {
	entries, err := fs.ReadDir("/sys/class/net")
	if err != nil {
		return nil
	}
	type numberedPort struct {
		idx  int
		name string
	}
	var found []numberedPort
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "eth") || len(name) <= 3 {
			continue
		}
		suffix := name[3:]
		n, err := strconv.Atoi(suffix)
		if err != nil || n < 0 || strconv.Itoa(n) != suffix {
			continue
		}
		found = append(found, numberedPort{idx: n, name: name})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].idx < found[j].idx })
	ports := make([]EthPort, 0, len(found))
	for _, item := range found {
		role := "lan"
		if item.idx == 0 {
			role = "wan"
		}
		var spd int
		if sb, err := fs.ReadFile(filepath.Join("/sys/class/net", item.name, "speed")); err == nil {
			spd = parseSysfsSpeedMbps(sb)
		}
		ports = append(ports, EthPort{
			Name:         item.name,
			MaxSpeedMbps: spd,
			Role:         role,
		})
	}
	return ports
}

// countUSBDevices counts attached non-root-hub USB devices in /sys/bus/usb/devices.
// Root hubs appear as "usb1", "usb2"; interfaces contain ":" (e.g. "1-0:1.0").
// Real plugged devices look like "1-1", "2-1", "1-1.2".
func countUSBDevices(fs FSReader) int {
	entries, err := fs.ReadDir("/sys/bus/usb/devices")
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "usb") || strings.Contains(name, ":") {
			continue
		}
		if strings.Contains(name, "-") {
			count++
		}
	}
	return count
}

func parseSambaCfg(raw []byte) (enabled bool, netbios string) {
	extract := func(s, name string) (string, bool) {
		for _, quote := range []string{`"`, `'`} {
			marker := `name=` + quote + name + quote
			idx := strings.Index(s, marker)
			if idx < 0 {
				continue
			}
			rest := s[idx+len(marker):]
			if end := strings.IndexByte(rest, '>'); end >= 0 {
				rest = rest[:end]
			}
			for _, vq := range []string{`"`, `'`} {
				if _, after, ok := strings.Cut(rest, `val=`+vq); ok {
					if val, _, ok2 := strings.Cut(after, vq); ok2 {
						return val, true
					}
				}
			}
		}
		return "", false
	}
	text := string(raw)
	if v, ok := extract(text, "EnableSmb"); ok {
		enabled = v == "1"
	}
	if v, ok := extract(text, "NetbiosName"); ok {
		netbios = v
	}
	return enabled, netbios
}

// probeCPUCores determines the online logical CPU count via sysfs/procfs
// before falling back to runtime.NumCPU(), avoiding a stale cached value of 1
// when stock pluginmgr launches zteplus pinned to CPU0 on models without
// /proc/capability/boardtype.
func probeCPUCores(fs FSReader) int {
	if b, err := fs.ReadFile("/sys/devices/system/cpu/online"); err == nil {
		if n := util.ParseCPUOnlineList(string(b)); n > 0 {
			return n
		}
	}
	if b, err := fs.ReadFile("/proc/cpuinfo"); err == nil {
		if n := util.ParseProcCPUInfoCount(string(b)); n > 0 {
			return n
		}
	}
	return runtime.NumCPU()
}

func hasCPUInfoFeature(raw []byte, feature string) bool {
	want := strings.ToLower(strings.TrimSpace(feature))
	if want == "" {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok || strings.ToLower(strings.TrimSpace(key)) != "features" {
			continue
		}
		for _, tok := range strings.Fields(strings.ToLower(val)) {
			if tok == want {
				return true
			}
		}
	}
	return false
}
