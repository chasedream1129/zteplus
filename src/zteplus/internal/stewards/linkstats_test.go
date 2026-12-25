package stewards

import (
	"context"
	"os"
	"testing"
	"time"
	"zteplus/internal/model"
)

type fakeLinkCmd struct {
	out map[string]string
}

func (f fakeLinkCmd) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	for _, a := range args {
		key += " " + a
	}
	return []byte(f.out[key]), nil, nil
}

func TestFieldLinkMeter(t *testing.T) {
	const mac = "02:00:00:00:00:01"
	wifi := map[string]map[string]*station{"wlan0": stations([]byte("Station " + mac + " (on wlan0)\n rx bytes: 400\n tx bytes: 600\n signal: -55 dBm\n tx bitrate: 1200.9 MBit/s\n"))}
	devs := []model.Device{{MAC: mac, Online: true, Interface: "wlan0"}, {MAC: "02:00:00:00:00:02", Online: true, Interface: "eth1"}}
	var m LinkMeter
	at := time.Now()
	sample := func(n int) {
		m.update(devs, map[string]int{"eth1": n}, wifi, map[string]netCounters{"eth1": wifi["wlan0"][mac].netCounters}, at)
		at = at.Add(2 * time.Second)
	}
	sample(1)
	wifi["wlan0"][mac].Rx += 200
	wifi["wlan0"][mac].Tx += 100
	sample(1)
	for _, d := range devs {
		if d.RxBps != 400 || d.TxBps != 800 || d.RateSource == "" {
			t.Fatal(d)
		}
	}
	if devs[0].Signal != -55 || devs[0].LinkMbps != 1200.9 {
		t.Fatal(devs[0])
	}
	sample(2)
	if devs[1].RateSource != "" {
		t.Fatal("shared port attributed to device")
	}
	wifi["wlan0"][mac].Rx = 1
	sample(1)
	for _, d := range devs {
		if d.RateSource != "" {
			t.Fatal("stale counter")
		}
	}
}

func TestApstatsFallbackAndMultiLANPorts(t *testing.T) {
	const macWifi = "02:00:00:00:00:11"
	const macEth4 = "02:00:00:00:00:14"
	const macEth0 = "02:00:00:00:00:10"

	rawApstats := "Tx Data Bytes = 999999\nRx Data Bytes = 888888\n" +
		"Node Level Stats: " + macWifi + " (under VAP wlan4)\n" +
		"Tx Data Bytes                   = 1000\n" +
		"Rx Data Bytes                   = 2000\n" +
		"Last tx rate                    = 2161800\n" +
		"Ack RSSI chain 1: RSSI -59 \t SNR 37\n" +
		"Ack RSSI chain 2: RSSI -65 \t SNR 31\n"

	parsed := apstatsStations([]byte(rawApstats))
	st := parsed[macWifi]
	if st == nil || !st.rxOK || !st.txOK || st.Tx != 1000 || st.Rx != 2000 {
		t.Fatalf("unexpected apstats station: %+v", st)
	}
	if st.signal != -59 || st.link != 2161.8 {
		t.Fatalf("unexpected signal/link: signal=%d link=%v", st.signal, st.link)
	}

	// Verify multi-LAN port support (eth1..eth4) while excluding eth0 (WAN).
	devs := []model.Device{
		{MAC: macWifi, Online: true, Interface: "wlan4"},
		{MAC: macEth4, Online: true, Interface: "eth4"},
		{MAC: macEth0, Online: true, Interface: "eth0"},
	}
	wifi := map[string]map[string]*station{"wlan4": parsed}
	nets := map[string]netCounters{
		"eth4": {Rx: 500, Tx: 1000},
		"eth0": {Rx: 500, Tx: 1000},
	}
	ports := map[string]int{"wlan4": 1, "eth4": 1, "eth0": 1}
	var m LinkMeter
	t0 := time.Now()
	m.update(devs, ports, wifi, nets, t0)
	parsed[macWifi].Tx += 500
	parsed[macWifi].Rx += 250
	nets["eth4"] = netCounters{Rx: 750, Tx: 1500}
	nets["eth0"] = netCounters{Rx: 750, Tx: 1500}
	m.update(devs, ports, wifi, nets, t0.Add(2*time.Second))

	if devs[0].RateSource != "wifi" || devs[0].RxBps != 2000 || devs[0].TxBps != 1000 || devs[0].Signal != -59 || devs[0].LinkMbps != 2161.8 {
		t.Fatalf("wifi apstats device mismatch: %+v", devs[0])
	}
	if devs[1].RateSource != "port" || devs[1].RxBps != 2000 || devs[1].TxBps != 1000 {
		t.Fatalf("eth4 LAN device mismatch: %+v", devs[1])
	}
	if devs[2].RateSource != "" {
		t.Fatalf("WAN eth0 should not be attributed as LAN port: %+v", devs[2])
	}

	// Verify Sample falls back to Qualcomm apstats + wlanconfig when iw returns empty output.
	cmd := fakeLinkCmd{out: map[string]string{
		"/sbin/iw dev wlan4 station dump": "",
		"/sbin/apstats -v -i wlan4 -R":    rawApstats,
		"/sbin/wlanconfig wlan4 list sta": "ADDR AID CHAN TXRATE RXRATE RSSI MINRSSI MAXRSSI IDLE TXSEQ RXSEQ CAPS XCAPS ACAPS ERP STATE MAXRATE HTCAPS VHTCAPS ASSOCTIME IEs MODE RXNSS TXNSS PSMODE\n" +
			macWifi + " 1 44 2161M 1441M -49 -54 -37 0 0 65535 EPsR EBOI NULL 0 b 2882400 AWPSM gGs 00:00:00 RSN WME IEEE80211_MODE_11BEA_EHT160 2 2 0\n",
	}}
	sampleDevs := []model.Device{{MAC: macWifi, Online: true, Interface: "wlan4"}}
	var m2 LinkMeter
	m2.Sample(sampleDevs, cmd)
	if sampleDevs[0].Signal != -49 || sampleDevs[0].LinkMbps != 2161.8 || sampleDevs[0].WiFiMode != "Wi-Fi 7 · 160MHz" {
		t.Fatalf("Sample Qualcomm fallback did not populate combined RSSI/link/mode: %+v", sampleDevs[0])
	}

	// Ensure DeviceRegistry.SetTraffic preserves Signal, LinkMbps, and WiFiMode.
	arpPath := t.TempDir() + "/arp"
	if err := os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.10 0x1 0x2 "+macWifi+" * br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := NewDeviceRegistry(arpPath, "", nil, func() time.Time { return t0 })
	reg.Refresh()
	reg.SetTraffic(sampleDevs)
	got := reg.List()
	if len(got) != 1 || got[0].Signal != -49 || got[0].LinkMbps != 2161.8 || got[0].WiFiMode != "Wi-Fi 7 · 160MHz" {
		t.Fatalf("DeviceRegistry.SetTraffic dropped wifi telemetry: %+v", got)
	}
}

func TestMiWiFiLinkMeterEnrichesWirelessAndWiredDevices(t *testing.T) {
	const (
		macWiFi  = "02:00:00:00:20:01"
		macWired = "02:00:00:00:20:02"
	)
	cmd := fakeLinkCmd{out: map[string]string{
		"iwinfo wl0 assoclist": "ifname: wl0\nstacount: 1\n" +
			"CLIENT_MAC|PHY|SECU|RSSI|NOISE|SNR|RX_RATE|RX_UC(pkt)|RX_UC(kbyte)|RX_MC(pkt)|RX_MC(kbyte)|TX_RATE|TX_UC(pkt)|TX_UC(kbyte)|TX_MC(pkt)|TX_MC(kbyte)|IDLE(ms)|MBAND|CONN_T(s)|MAXRATE\n" +
			macWiFi + " ax WPA2PSK -36 -95 59 6.0 0 0 0 0 2401.0 0 0 0 0 0 0 100 2401\n",
		"iwinfo wl1 assoclist": "No station connected\n",
		"ubus call trafficd hw": `{
  "02:00:00:00:20:01": {"hw": "02:00:00:00:20:01", "ifname": "wl0", "assoc": 1, "ip_list": [{"rx_bytes": 500000, "tx_bytes": 100000, "rx_rate": 10000, "tx_rate": 2500}]},
  "02:00:00:00:20:02": {"hw": "02:00:00:00:20:02", "ifname": "", "assoc": 1, "ip_list": [{"rx_bytes": 900000, "tx_bytes": 300000, "rx_rate": 50000, "tx_rate": 4000}]}
}`,
	}}

	devs := []model.Device{
		{MAC: macWiFi, Online: true, Interface: "br-lan"},
		{MAC: macWired, Online: true, Interface: "br-lan"},
	}
	var m LinkMeter
	m.SetWiFiVendor("miwifi")
	m.Sample(devs, cmd)

	if devs[0].Interface != "wl0" || devs[0].RateSource != "wifi" || devs[0].RxBps != 80000 || devs[0].TxBps != 20000 || devs[0].Signal != -36 || devs[0].LinkMbps != 2401.0 || devs[0].WiFiMode != "Wi-Fi 6" {
		t.Fatalf("MiWiFi wireless enrichment mismatch: %+v", devs[0])
	}
	if devs[1].Interface != "br-lan" || devs[1].RateSource != "port" || devs[1].RxBps != 400000 || devs[1].TxBps != 32000 || devs[1].Signal != 0 {
		t.Fatalf("MiWiFi wired enrichment mismatch: %+v", devs[1])
	}

	// Verify DeviceRegistry.SetTraffic persists updated wl0 interface from br-lan.
	arpPath := t.TempDir() + "/arp"
	if err := os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n"+
		"192.0.2.11 0x1 0x2 "+macWiFi+" * br-lan\n"+
		"192.0.2.12 0x1 0x2 "+macWired+" * br-lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := NewDeviceRegistry(arpPath, "", nil, time.Now)
	reg.SetLANBridge("br-lan")
	reg.SetLANCIDR("192.0.2.0/24")
	reg.Refresh()
	reg.SetTraffic(devs)
	got := reg.List()
	if len(got) != 2 || got[0].Interface != "wl0" || got[0].WiFiMode != "Wi-Fi 6" || got[1].Interface != "br-lan" || got[1].RateSource != "port" {
		t.Fatalf("DeviceRegistry.SetTraffic MiWiFi mismatch: %+v", got)
	}
}
