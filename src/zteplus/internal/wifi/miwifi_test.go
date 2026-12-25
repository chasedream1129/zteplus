package wifi

import (
	"context"
	"testing"
)

func TestMiWiFiDriverRadiosAndVAPCollapse(t *testing.T) {
	cmd := fakeCmd{out: map[string]string{
		"iwinfo wl0 info": `wl0       ESSID: Lab-5G
          Access Point: 02:00:00:00:01:00
          Mode: Master  Channel: 48 (5.240 GHz)
          Tx-Power: 23 dBm  Link Quality: 10/100
          Signal: 0  Noise: -40
          Bit Rate: 2401.0
          Type: wext  HW Mode(s): 802.11anacax
`,
		"iwinfo wl1 info": `wl1       ESSID: Lab-2G
          Access Point: 02:00:00:00:01:01
          Mode: Master  Channel: 5 (2.432 GHz)
          Tx-Power: 23 dBm  Link Quality: 10/100
          Signal: -56  Noise: -40
          Bit Rate: 286.0
          Type: wext  HW Mode(s): 802.11bgnax
`,
		"iwinfo wl5 info": `wl5       ESSID: MiMesh_Backhaul
          Access Point: 02:00:00:00:01:05
          Mode: Master  Channel: 48 (5.240 GHz)
          Tx-Power: 23 dBm  Link Quality: 10/100
`,
		"iwinfo wl9 info": `wl9       ESSID: MiMesh_Wps
          Mode: Master  Channel: 48 (5.240 GHz)
          Tx-Power: unknown  Link Quality: 10/100
`,
		"iwinfo wl0 assoclist": "ifname: wl0\nstacount: 3\n",
		"iwinfo wl1 assoclist": "No station connected\n",
	}}

	drv := &miwifiDriver{cmd: cmd, ifaces: []string{"wl5", "wl9", "wl1", "wl0"}}
	if drv.Vendor() != "miwifi" {
		t.Fatalf("vendor = %q", drv.Vendor())
	}
	radios := drv.Radios(context.Background(), nil)
	if len(radios) != 2 {
		t.Fatalf("got %d radios (%+v), want 2", len(radios), radios)
	}
	if radios[0].Band != "2.4G" || radios[0].Iface != "wl1" || radios[0].Channel != 5 || radios[0].TxPowerDBm != 23 || radios[0].ClientCount != 0 {
		t.Fatalf("2.4G radio mismatch: %+v", radios[0])
	}
	if radios[1].Band != "5G" || radios[1].Iface != "wl0" || radios[1].Channel != 48 || radios[1].TxPowerDBm != 23 || radios[1].ClientCount != 3 {
		t.Fatalf("5G radio mismatch: %+v", radios[1])
	}

	// onlineByIface overrides assoclist fallback when populated.
	radiosWithOnline := drv.Radios(context.Background(), map[string]int{"wl0": 4, "wl1": 1})
	if radiosWithOnline[0].ClientCount != 1 || radiosWithOnline[1].ClientCount != 4 {
		t.Fatalf("onlineByIface counts not applied: %+v", radiosWithOnline)
	}
}

func TestMiWiFiDriverStationsMergesIwinfoAndTrafficd(t *testing.T) {
	const (
		macAX    = "02:00:00:00:10:01"
		macAC    = "02:00:00:00:10:02"
		macWired = "02:00:00:00:10:03"
		macIdle  = "02:00:00:00:10:04"
	)
	cmd := fakeCmd{out: map[string]string{
		"iwinfo wl0 assoclist": `ifname: wl0
ssid: Lab-5G
channel: 48
stacount: 2
CLIENT_MAC       |PHY|SECU|RSSI|NOISE|SNR|RX_RATE|RX_UC(pkt)|RX_UC(kbyte)|RX_MC(pkt)|RX_MC(kbyte)|TX_RATE|TX_UC(pkt)|TX_UC(kbyte)|TX_MC(pkt)|TX_MC(kbyte)|IDLE(ms)|MBAND|CONN_T(s)|MAXRATE
02:00:00:00:10:01  ax WPA2PSK  -39   -95  56     6.0          0            0          0            0  2161.0          0            0          0            0        0 0 28737 2401
02:00:00:00:10:02  ac WPA2PSK  -48   -95  47   150.0          0            0          0            0     0.0          0            0          0            0        0 0 12000 866
`,
		"iwinfo wl1 assoclist": "No station connected\n",
		"ubus call trafficd hw": `{
  "02:00:00:00:10:01": {
    "hw": "02:00:00:00:10:01",
    "ifname": "wl0",
    "assoc": 1,
    "ip_list": [
      {"ip": "192.0.2.10", "rx_bytes": 2400000, "tx_bytes": 120000, "rx_rate": 50000, "tx_rate": 10000}
    ]
  },
  "02:00:00:00:10:03": {
    "hw": "02:00:00:00:10:03",
    "ifname": "",
    "assoc": 1,
    "ip_list": [
      {"ip": "192.0.2.20", "rx_bytes": 3400000, "tx_bytes": 1900000, "rx_rate": 750000, "tx_rate": 7000}
    ]
  },
  "02:00:00:00:10:04": {
    "hw": "02:00:00:00:10:04",
    "ifname": "",
    "assoc": 0,
    "ip_list": [
      {"ip": "192.0.2.21", "rx_bytes": 0, "tx_bytes": 0, "rx_rate": 0, "tx_rate": 0}
    ]
  }
}`,
	}}

	drv := &miwifiDriver{cmd: cmd, ifaces: []string{"wl0", "wl1"}}
	got := drv.Stations(context.Background(), nil, nil)

	stAX := got["wl0"][macAX]
	if stAX == nil {
		t.Fatalf("missing wireless station %s", macAX)
	}
	// trafficd rx_bytes/rx_rate (client download) maps to AP TxBytes & ClientRxBps.
	if !stAX.RxOK || !stAX.TxOK || stAX.TxBytes != 2400000 || stAX.RxBytes != 120000 {
		t.Fatalf("unexpected byte direction mapping: %+v", stAX)
	}
	if !stAX.DirectRateOK || stAX.ClientRxBps != 400000 || stAX.ClientTxBps != 80000 {
		t.Fatalf("unexpected direct rate mapping: %+v", stAX)
	}
	if stAX.SignalDBm != -39 || stAX.LinkMbps != 2161.0 || stAX.Mode != "Wi-Fi 6" {
		t.Fatalf("unexpected radio telemetry: %+v", stAX)
	}

	// TX_RATE=0 falls back to RX_RATE; missing trafficd entry keeps signal/mode without faking rates.
	stAC := got["wl0"][macAC]
	if stAC == nil || stAC.SignalDBm != -48 || stAC.LinkMbps != 150.0 || stAC.Mode != "Wi-Fi 5" || stAC.DirectRateOK {
		t.Fatalf("unexpected fallback wireless station: %+v", stAC)
	}

	// Active wired client from trafficd lands in "" bucket.
	stWired := got[""][macWired]
	if stWired == nil || stWired.Iface != "" || !stWired.DirectRateOK || stWired.ClientRxBps != 6000000 || stWired.ClientTxBps != 56000 {
		t.Fatalf("unexpected wired trafficd station: %+v", stWired)
	}
	if got[""][macIdle] != nil {
		t.Fatalf("idle zero-byte wired trafficd entry should be omitted: %+v", got[""][macIdle])
	}
}

func TestIsMiWiFiIface(t *testing.T) {
	for _, ok := range []string{"wl0", "wl1", "wl5", "wl13"} {
		if !IsMiWiFiIface(ok) {
			t.Errorf("IsMiWiFiIface(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{"", "wl", "wlan0", "wl0a", "apclix0", "br-lan"} {
		if IsMiWiFiIface(bad) {
			t.Errorf("IsMiWiFiIface(%q) = true, want false", bad)
		}
	}
}
