package stewards

import (
	"context"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/wifi"
)

type station struct {
	netCounters
	iface        string
	rxOK, txOK   bool
	directRateOK bool
	clientRxBps  int64
	clientTxBps  int64
	signal       int
	link         float64
	mode         string
}

func stations(raw []byte) map[string]*station {
	return fromWiFiStations(wifi.ParseIwStations(raw, ""))
}

func apstatsStations(raw []byte) map[string]*station {
	return fromWiFiStations(wifi.ParseApstats(raw, ""))
}

func fromWiFiStations(in map[string]*wifi.Station) map[string]*station {
	out := make(map[string]*station, len(in))
	for mac, ws := range in {
		out[mac] = &station{
			netCounters:  netCounters{Rx: ws.RxBytes, Tx: ws.TxBytes},
			iface:        ws.Iface,
			rxOK:         ws.RxOK,
			txOK:         ws.TxOK,
			directRateOK: ws.DirectRateOK,
			clientRxBps:  ws.ClientRxBps,
			clientTxBps:  ws.ClientTxBps,
			signal:       ws.SignalDBm,
			link:         ws.LinkMbps,
			mode:         ws.Mode,
		}
	}
	return out
}

func isLANPort(name string) bool {
	if !strings.HasPrefix(name, "eth") || len(name) <= 3 {
		return false
	}
	n, err := strconv.Atoi(name[3:])
	return err == nil && n >= 1 && n <= 8
}

type linkReading struct {
	netCounters
	iface string
	at    time.Time
}

// LinkMeter is owned by the monitoring goroutine. Invalidate the baseline on
// every missed reading, roaming event, counter reset or shared Ethernet port.
type LinkMeter struct {
	previous   map[string]linkReading
	wifiVendor string
}

// SetWiFiVendor pins the Wi-Fi driver ("qualcomm", "mediatek", or "miwifi");
// empty uses auto-fallback.
func (m *LinkMeter) SetWiFiVendor(vendor string) {
	m.wifiVendor = vendor
}

func (m *LinkMeter) Sample(devices []model.Device, cmd CommandRunner) {
	miWiFi := strings.EqualFold(strings.TrimSpace(m.wifiVendor), "miwifi")
	ports := map[string]int{}
	targetMACs := map[string][]string{}
	for _, d := range devices {
		if d.Online && !d.Internal {
			ports[d.Interface]++
			if wifi.IsWiFiIface(d.Interface) || (miWiFi && wifi.IsMiWiFiIface(d.Interface)) {
				targetMACs[d.Interface] = append(targetMACs[d.Interface], d.MAC)
			}
		}
	}
	var ifaces []string
	for name := range ports {
		if wifi.IsWiFiIface(name) || (miWiFi && wifi.IsMiWiFiIface(name)) {
			ifaces = append(ifaces, name)
		}
	}
	sort.Strings(ifaces)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	drv := wifi.NewDriver(m.wifiVendor, cmd)
	rawWiFi := drv.Stations(ctx, ifaces, targetMACs)
	parsedWiFi := make(map[string]map[string]*station, len(rawWiFi))
	for iface, stMap := range rawWiFi {
		parsedWiFi[iface] = fromWiFiStations(stMap)
	}
	raw, _ := os.ReadFile("/proc/net/dev")
	m.update(devices, ports, parsedWiFi, ParseNetDev(raw), time.Now())
}

func (m *LinkMeter) update(devices []model.Device, ports map[string]int, wifiStats map[string]map[string]*station, nets map[string]netCounters, now time.Time) {
	miWiFi := strings.EqualFold(strings.TrimSpace(m.wifiVendor), "miwifi")
	var byMAC map[string]*station
	if miWiFi {
		byMAC = map[string]*station{}
		ifaces := make([]string, 0, len(wifiStats))
		for iface := range wifiStats {
			ifaces = append(ifaces, iface)
		}
		sort.Strings(ifaces)
		for _, iface := range ifaces {
			for mac, st := range wifiStats[iface] {
				if st == nil {
					continue
				}
				// Prefer associated wireless radio entries over wired "" bucket.
				if prev := byMAC[mac]; prev == nil || (prev.iface == "" && st.iface != "") {
					byMAC[mac] = st
				}
			}
		}
	}
	next := map[string]linkReading{}
	for i := range devices {
		d := &devices[i]
		d.RateSource, d.RxBps, d.TxBps = "", 0, 0
		d.Signal, d.LinkMbps, d.WiFiMode = 0, 0, ""
		if !d.Online || d.Internal {
			continue
		}
		var nc netCounters
		source := "wifi"
		st := wifiStats[d.Interface][d.MAC]
		if st == nil && byMAC != nil {
			st = byMAC[d.MAC]
		}
		if st != nil {
			if miWiFi && st.iface == "" {
				source = "port"
			} else {
				if miWiFi && st.iface != "" {
					d.Interface = st.iface
				}
				d.Signal, d.LinkMbps, d.WiFiMode = st.signal, st.link, st.mode
			}
			if st.directRateOK {
				d.RxBps = st.clientRxBps
				d.TxBps = st.clientTxBps
				d.RateSource = source
				if st.rxOK && st.txOK {
					next[d.MAC] = linkReading{st.netCounters, d.Interface, now}
				}
				continue
			}
			if !st.rxOK || !st.txOK {
				continue
			}
			nc = st.netCounters
		} else if isLANPort(d.Interface) && ports[d.Interface] == 1 {
			n, ok := nets[d.Interface]
			if !ok {
				continue
			}
			nc, source = n, "port"
		} else {
			continue
		}
		next[d.MAC] = linkReading{nc, d.Interface, now}
		prev := m.previous[d.MAC]
		dt := now.Sub(prev.at).Seconds()
		if prev.iface != d.Interface || dt < 1 || dt > 30 || nc.Tx < prev.Tx || nc.Rx < prev.Rx {
			continue
		}
		// AP TX is a client download. These counters also include local transfers.
		d.RxBps = int64(float64(nc.Tx-prev.Tx) * 8 / dt)
		d.TxBps = int64(float64(nc.Rx-prev.Rx) * 8 / dt)
		d.RateSource = source
	}
	m.previous = next
}
