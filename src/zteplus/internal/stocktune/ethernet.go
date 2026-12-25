package stocktune

import (
	"strconv"
	"strings"
)

// EthernetLink describes a kernel interface, not a physical socket or WAN role.
// Missing measurements are unknown. Some stock switches expose virtual netdevs.
type EthernetLink struct {
	Interface string  `json:"interface"`
	Carrier   bool    `json:"carrier"`
	SpeedMbps int     `json:"speed_mbps,omitempty"`
	Duplex    string  `json:"duplex,omitempty"`
	RXErrors  *uint64 `json:"rx_errors,omitempty"`
	TXErrors  *uint64 `json:"tx_errors,omitempty"`
	RXDropped *uint64 `json:"rx_dropped,omitempty"`
	TXDropped *uint64 `json:"tx_dropped,omitempty"`
}

func ethernetLinks(fs FS) []EthernetLink {
	return ethernetLinksFor(fs, []string{"eth0", "eth1", "eth2", "eth3", "eth4"})
}

func ethernetLinksFor(fs FS, ifaces []string) []EthernetLink {
	if len(ifaces) == 0 {
		ifaces = []string{"eth0", "eth1", "eth2", "eth3", "eth4"}
	}
	var links []EthernetLink
	seen := map[string]bool{}
	for _, iface := range ifaces {
		iface = strings.TrimSpace(iface)
		if iface == "" || seen[iface] {
			continue
		}
		seen[iface] = true
		dir := "/sys/class/net/" + iface + "/"
		readRaw := func(name string) (string, error) {
			b, err := fs.ReadFile(dir + name)
			if err != nil || len(b) > 32 {
				return "", err
			}
			return strings.TrimSpace(string(b)), nil
		}
		read := func(name string) string {
			v, _ := readRaw(name)
			return v
		}
		carrier, carrierErr := readRaw("carrier")
		downViaOperstate := false
		if carrier != "0" && carrier != "1" {
			// Linux returns EINVAL when reading carrier on an administratively
			// DOWN interface. Keep explicitly down interfaces instead of
			// dropping them, while still ignoring unreadable or invalid values.
			if carrierErr == nil {
				continue
			}
			oper := strings.ToLower(read("operstate"))
			if oper != "down" && oper != "lowerlayerdown" {
				continue
			}
			downViaOperstate = true
		}
		link := EthernetLink{Interface: iface, Carrier: !downViaOperstate && carrier == "1"}
		if link.Carrier {
			// Drivers can report -1 / SPEED_UNKNOWN, or retain the last speed after link-down.
			if speed, err := strconv.ParseUint(read("speed"), 10, 31); err == nil {
				link.SpeedMbps = int(speed)
			}
			if duplex := strings.ToLower(read("duplex")); duplex == "full" || duplex == "half" {
				link.Duplex = duplex
			}
		}
		counter := func(name string) *uint64 {
			v, err := strconv.ParseUint(read("statistics/"+name), 10, 64)
			if err != nil {
				return nil
			}
			return &v
		}
		link.RXErrors = counter("rx_errors")
		link.TXErrors = counter("tx_errors")
		link.RXDropped = counter("rx_dropped")
		link.TXDropped = counter("tx_dropped")
		// Avoid combining two different link states during negotiation.
		if downViaOperstate {
			oper := strings.ToLower(read("operstate"))
			if oper == "down" || oper == "lowerlayerdown" {
				links = append(links, link)
			}
		} else if read("carrier") == carrier {
			links = append(links, link)
		}
	}
	return links
}

// defaultRouteV4 reports only a route-table observation. Never return the
// interface, destination or gateway. Policy tables and stock DNS are separate.
func defaultRouteV4(fs FS) *bool {
	raw, err := fs.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	header, body, ok := strings.Cut(string(raw), "\n")
	columns := strings.Fields(header)
	if !ok || len(columns) < 8 || columns[0] != "Iface" || columns[1] != "Destination" || columns[3] != "Flags" || columns[7] != "Mask" {
		return nil
	}
	found := false
	for line := range strings.SplitSeq(body, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 8 || len(f[1]) != 8 || len(f[7]) != 8 {
			return nil
		}
		dst, e1 := strconv.ParseUint(f[1], 16, 32)
		flags, e2 := strconv.ParseUint(f[3], 16, 32)
		mask, e3 := strconv.ParseUint(f[7], 16, 32)
		if e1 != nil || e2 != nil || e3 != nil {
			return nil
		}
		const up, reject = 0x1, 0x200
		if dst == 0 && mask == 0 && flags&up != 0 && flags&reject == 0 {
			found = true
		}
	}
	return &found
}
