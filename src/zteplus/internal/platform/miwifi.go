package platform

import (
	"bufio"
	"context"
	"regexp"
	"strconv"
	"strings"

	"zteplus/internal/hwprofile"
)

// PriorityMiWiFi places stock Xiaomi MiWiFi detection cleanly above the generic
// OpenWrt fallback while keeping ZTE stock firmware at highest priority.
const PriorityMiWiFi = 80

// MiWiFiAdapter implements Adapter for stock Xiaomi/Redmi MiWiFi routers
// (for example, AX3000T / RD03 and Redmi AX6000 / RB06) without flashing.
type MiWiFiAdapter struct{}

func init() {
	Register(PriorityMiWiFi, func() Adapter { return MiWiFiAdapter{} })
}

func (MiWiFiAdapter) Name() string              { return "miwifi" }
func (MiWiFiAdapter) DisplayName() string       { return "Xiaomi MiWiFi" }
func (MiWiFiAdapter) SupportsStockTuning() bool { return false }
func (MiWiFiAdapter) DefaultDataDir() string    { return "/data/zteplus" }
func (MiWiFiAdapter) DefaultLANBridge() string  { return "br-lan" }

func (MiWiFiAdapter) Detect(_ context.Context, fs hwprofile.FSReader) bool {
	if fs == nil {
		fs = hwprofile.OSReader{}
	}
	b, err := fs.ReadFile("/usr/share/xiaoqiang/xiaoqiang_version")
	if err != nil {
		return false
	}
	hw, _ := parseXiaomiVersion(b)
	return hw != ""
}

func (MiWiFiAdapter) ProbeHardware(ctx context.Context, fs hwprofile.FSReader, cmd hwprofile.CmdRunner) hwprofile.Profile {
	if fs == nil {
		fs = hwprofile.OSReader{}
	}
	p := hwprofile.Probe(ctx, fs, cmd)
	if b, err := fs.ReadFile("/usr/share/xiaoqiang/xiaoqiang_version"); err == nil {
		if hw, rom := parseXiaomiVersion(b); hw != "" {
			p.Vendor = "xiaomi"
			p.BoardType = hw
			p.FirmwareVersion = rom
		}
	}
	if !p.IsMiWiFi() {
		return p
	}
	p.FFEMaxFlows = 0
	if b, err := fs.ReadFile("/proc/device-tree/model"); err == nil {
		p.CPUName = strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", ""))
	}
	if b, err := fs.ReadFile("/proc/mtd"); err == nil {
		p.FlashMB = parseMiWiFiFlashMB(b)
	}
	if b, err := fs.ReadFile("/etc/config/network"); err == nil {
		if ports := parseMiWiFiPorts(b, probeMiWiFiSwitchSpeeds(ctx, cmd)); len(ports) > 0 {
			p.Ports = ports
		}
	}
	if !p.USB.Present {
		if connected := countGenericUSBDevices(fs); connected > 0 {
			p.USB.Present = true
			p.USB.ConnectedDevices = connected
		}
	}
	hwprofile.RefreshDynamic(ctx, &p, fs, cmd)
	p.Capabilities = hwprofile.BuildCapabilities(p)
	return p
}

var spiWholeFlashRE = regexp.MustCompile(`^spi[0-9]+\.[0-9]+$`)

func parseXiaomiVersion(raw []byte) (hardware, rom string) {
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[0] != "option" {
			continue
		}
		val := strings.Trim(f[2], `'"`)
		switch strings.ToUpper(f[1]) {
		case "HARDWARE":
			hardware = val
		case "ROM":
			rom = val
		}
	}
	return hardware, rom
}

func isWholeFlashMTDLabel(label string) bool {
	norm := strings.ToLower(strings.TrimSpace(label))
	switch norm {
	case "whole flash", "full flash", "all", "spi-nand", "spinand", "spi_nand":
		return true
	default:
		return spiWholeFlashRE.MatchString(norm)
	}
}

func parseMiWiFiFlashMB(raw []byte) int {
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "mtd0:" {
			continue
		}
		firstQ := strings.IndexByte(line, '"')
		lastQ := strings.LastIndexByte(line, '"')
		if firstQ < 0 || lastQ <= firstQ {
			continue
		}
		if !isWholeFlashMTDLabel(line[firstQ+1 : lastQ]) {
			continue
		}
		sz, err := strconv.ParseUint(f[1], 16, 64)
		if err != nil || sz == 0 {
			return 0
		}
		return int(sz >> 20)
	}
	return 0
}

func parseUCIOption(line string) (key, val string, ok bool) {
	trimmed := strings.TrimSpace(line)
	rest, found := strings.CutPrefix(trimmed, "option")
	if !found || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return "", "", false
	}
	rest = strings.TrimSpace(rest)
	i := strings.IndexAny(rest, " \t")
	if i <= 0 {
		return "", "", false
	}
	key = strings.Trim(rest[:i], `'"`)
	val = strings.TrimSpace(rest[i:])
	val = strings.Trim(val, `'"`)
	return key, val, key != ""
}

// probeMiWiFiSwitchSpeeds optionally parses `swconfig dev switch0 show` to
// detect >1G physical switch ports (e.g. 2500baseT); returns nil when swconfig
// is unavailable so 1G MT7531 ports default cleanly to 1000 Mbps without error.
func probeMiWiFiSwitchSpeeds(ctx context.Context, cmd hwprofile.CmdRunner) map[int]int {
	if cmd == nil {
		return nil
	}
	raw, _, err := cmd.Run(ctx, "swconfig", "dev", "switch0", "show")
	if err != nil || len(raw) == 0 {
		return nil
	}
	speeds := map[int]int{}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "link:") {
			continue
		}
		portNum := -1
		mbps := 0
		for _, tok := range strings.Fields(line) {
			if pStr, ok := strings.CutPrefix(tok, "port:"); ok {
				if n, err := strconv.Atoi(pStr); err == nil {
					portNum = n
				}
			} else if sStr, ok := strings.CutPrefix(tok, "speed:"); ok {
				sStr = strings.TrimSuffix(strings.ToLower(sStr), "baset")
				if n, err := strconv.Atoi(sStr); err == nil && n > 0 {
					mbps = n
				}
			}
		}
		if portNum >= 0 && mbps > 0 {
			speeds[portNum] = mbps
		}
	}
	return speeds
}

// parseMiWiFiPorts derives physical WAN/LAN Ethernet ports from MiWiFi's UCI
// /etc/config/network (interface wan/lan + switch_vlan physical untagged ports),
// filtering out internal non-switch pseudo-interfaces such as eth0.6.
func parseMiWiFiPorts(raw []byte, switchSpeeds map[int]int) []hwprofile.EthPort {
	type vlanEntry struct {
		vid      string
		physPort int
		hasPhys  bool
	}
	var (
		sectionType string
		sectionName string
		wanIf       string
		lanIfs      []string
		vlans       []vlanEntry
		curVLAN     *vlanEntry
	)
	flushVLAN := func() {
		if curVLAN != nil && curVLAN.vid != "" && curVLAN.hasPhys {
			vlans = append(vlans, *curVLAN)
		}
		curVLAN = nil
	}

	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "config ") || strings.HasPrefix(line, "config\t") {
			flushVLAN()
			f := strings.Fields(line)
			sectionType, sectionName = "", ""
			if len(f) >= 2 {
				sectionType = strings.Trim(f[1], `'"`)
			}
			if len(f) >= 3 {
				sectionName = strings.Trim(f[2], `'"`)
			}
			if sectionType == "switch_vlan" {
				curVLAN = &vlanEntry{physPort: -1}
			}
			continue
		}
		key, val, ok := parseUCIOption(line)
		if !ok {
			continue
		}
		switch sectionType {
		case "interface":
			if key == "ifname" {
				ifaces := strings.Fields(val)
				if sectionName == "wan" && len(ifaces) > 0 {
					wanIf = ifaces[0]
				} else if sectionName == "lan" {
					lanIfs = append(lanIfs, ifaces...)
				}
			}
		case "switch_vlan":
			if curVLAN == nil {
				continue
			}
			switch key {
			case "vid":
				curVLAN.vid = val
			case "vlan":
				if curVLAN.vid == "" {
					curVLAN.vid = val
				}
			case "ports":
				for _, tok := range strings.Fields(val) {
					if strings.HasSuffix(tok, "t") || strings.HasSuffix(tok, "u") {
						if strings.HasSuffix(tok, "t") {
							continue
						}
						tok = strings.TrimSuffix(tok, "u")
					}
					if n, err := strconv.Atoi(tok); err == nil && n >= 0 {
						curVLAN.physPort = n
						curVLAN.hasPhys = true
						break
					}
				}
			}
		}
	}
	flushVLAN()

	vidPort := make(map[string]int, len(vlans))
	for _, v := range vlans {
		vidPort[v.vid] = v.physPort
	}
	hasSwitchMap := len(vidPort) > 0

	var ports []hwprofile.EthPort
	seen := map[string]bool{}
	addPort := func(iface, role string) {
		iface = strings.TrimSpace(iface)
		if iface == "" || seen[iface] || !strings.HasPrefix(iface, "eth") {
			return
		}
		mbps := 1000
		if hasSwitchMap {
			_, vid, hasDot := strings.Cut(iface, ".")
			if !hasDot {
				return
			}
			pnum, ok := vidPort[vid]
			if !ok {
				return
			}
			if s := switchSpeeds[pnum]; s >= 1000 {
				mbps = s
			}
		}
		seen[iface] = true
		ports = append(ports, hwprofile.EthPort{
			Name:         iface,
			MaxSpeedMbps: mbps,
			Role:         role,
		})
	}

	if wanIf != "" {
		addPort(wanIf, "wan")
	}
	for _, iface := range lanIfs {
		if iface == wanIf {
			continue
		}
		addPort(iface, "lan")
	}
	return ports
}
