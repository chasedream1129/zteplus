package stocktune

import (
	"context"
	"encoding/json"
	"fmt"
	iofs "io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

func TestIPv6LocalEvidence(t *testing.T) {
	const global = "20010db8000000000000000000000001 03 40 00 80 br0\n"
	const other = "fd000000000000000000000000000001 04 40 00 80 private\nfe800000000000000000000000000001 04 40 20 80 private\n"
	if v := ipv6Addresses([]byte(global + other)); v == nil || !v.Global || !v.BridgeGlobal || !v.ULA || !v.LinkLocal {
		t.Fatal("missing address classes")
	}
	for _, bad := range []string{"08", "20", "40", "48"} {
		if v := ipv6Addresses([]byte(strings.Replace(global, "80 br0", bad+" br0", 1))); v == nil || v.Global {
			t.Fatal("unusable address accepted")
		}
	}
	if ipv6Addresses([]byte(global+"malformed")) != nil {
		t.Fatal("partial data accepted")
	}
	const zero = "00000000000000000000000000000000"
	route := func(src, flags, iface string) string {
		return zero + " 00 " + src + " " + zero + " 00000400 00000000 00000000 " + flags + " " + iface + "\n"
	}
	good := route(zero+" 00", "00000003", "private")
	reject := route(zero+" 00", "00200200", "lo")
	for _, line := range []string{reject, route(zero+" 00", "00000201", "private"), route(zero+" 00", "00000001", "lo"), route(zero+" 00", "00000002", "private"), route(zero+" 40", "00000001", "private")} {
		if x := ipv6Default([]byte(line)); x == nil || *x {
			t.Fatal("false default")
		}
	}
	if x := ipv6Default([]byte(reject + good)); x == nil || !*x {
		t.Fatal("missing default")
	}
	if ipv6Default([]byte(good+"corrupt")) != nil {
		t.Fatal("invalid route reported")
	}
	fs := &telemetryFS{data: map[string]string{"/proc/net/if_inet6": global + other, "/proc/net/ipv6_route": good, "/sys/class/net/apcli0/carrier": "1", "/sys/class/net/apcli1/carrier": "0"}}
	e := &Engine{fs: fs, now: time.Now}
	n := e.InspectNetwork(context.Background())
	if n.StationLinks == nil || *n.StationLinks != (StationLinks{Sampled: 2, Carrier: 1}) || n.IPv4Default != nil || n.DHCP != nil {
		t.Fatal("link evidence")
	}
	data, _ := json.Marshal(n)
	for _, s := range []string{"private", "20010db8", "apcli", "mesh", "backhaul"} {
		if strings.Contains(string(data), s) {
			t.Fatal("raw data or inferred mesh state")
		}
	}
	fs.data = nil
	n = e.InspectNetwork(context.Background())
	if n.StationLinks != nil || n.IPv6 != nil || n.IPv6Default != nil {
		t.Fatal("missing source reported")
	}
}

type networkReader struct {
	t      *testing.T
	tables map[string]string
	calls  int
}

func (r *networkReader) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name != "sendcmd" || len(args) != 4 || strings.Join(args[:3], " ") != "1 DB p" {
		r.t.Fatal("unexpected command")
	}
	raw, ok := r.tables[args[3]]
	if !ok {
		r.t.Fatal("unexpected table")
	}
	r.calls++
	if raw == "error" {
		return nil, []byte("private"), fmt.Errorf("private")
	}
	return []byte(raw), nil, nil
}

func TestDHCPAggregateOnly(t *testing.T) {
	const pool = `<Row><DM name="MinAddress" val="192.0.2.2"/><DM name="MaxAddress" val="192.0.2.9"/><DM name="FutureSecretKey" val="private"/></Row>`
	const first = `<Tbl name="DHCP4sPool">` + pool + `</Tbl>`
	const row = `<Row><DM name="IpAddr" val="192.0.2.3"/><DM name="HostName" val="private"/></Row>`
	const hosts = `<Tbl name="DHCPSHostInfo" RowCount="3">` + row + row + `<Row><DM name="IpAddr" val="192.0.2.10"/></Row></Tbl>`
	cmd := &networkReader{t: t, tables: map[string]string{"DHCP4sPool": first, "DHCPSHostInfo": hosts}}
	e := &Engine{cmd: cmd, caps: Capabilities{HasSendcmd: true}}
	ctx := context.Background()
	d := e.dhcpSummary(ctx)
	if d == nil || d.Pools != 1 || d.Addresses != 8 || d.Observed == nil || *d.Observed != 1 {
		t.Fatal("bad deduplication or range")
	}
	data, _ := json.Marshal(d)
	for _, s := range []string{"private", "HostName", "FutureSecretKey", "192.0.2", "IpAddr", "free", "lease"} {
		if strings.Contains(string(data), s) {
			t.Fatal("unexpected field")
		}
	}
	cmd.tables["DHCP4sPool"] = strings.Replace(first, pool, pool+strings.ReplaceAll(pool, "192.0.2.", "198.51.100."), 1)
	if d = e.dhcpSummary(ctx); d == nil || d.Pools != 2 || d.Addresses != 16 {
		t.Fatal("disjoint pools")
	}
	for _, bad := range []string{strings.Replace(first, pool, pool+pool, 1), strings.Replace(first, ".2.9", ".2.1", 1), strings.Replace(first, "MinAddress", "Unknown", 1), first + first, first[:len(first)-1], hosts, "error", ""} {
		cmd.tables["DHCP4sPool"] = bad
		if e.dhcpSummary(ctx) != nil {
			t.Fatal("bad pool accepted")
		}
	}
	cmd.tables["DHCP4sPool"] = first
	for _, bad := range []string{"error", strings.Replace(hosts, "3\"", "4\"", 1), strings.Replace(hosts, "IpAddr", "unknown", 1), strings.Replace(hosts, "IpAddr", "IpAddr\" name=\"IpAddr", 1), first, ""} {
		cmd.tables["DHCPSHostInfo"] = bad
		if d = e.dhcpSummary(ctx); d == nil || d.Observed != nil {
			t.Fatal("missing source converted to count")
		}
	}
	cmd.tables["DHCPSHostInfo"] = `<Tbl name="DHCPSHostInfo" RowCount="0"/>`
	if d = e.dhcpSummary(ctx); d == nil || d.Observed == nil || *d.Observed != 0 {
		t.Fatal("valid zero omitted")
	}
	before := cmd.calls
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if e.dhcpSummary(cancelCtx) != nil || cmd.calls != before {
		t.Fatal("ran after cancellation")
	}
	e.caps.CSPTables = map[string]bool{"DHCP4sPool": false}
	if e.dhcpSummary(ctx) != nil || cmd.calls != before {
		t.Fatal("ignored device capabilities")
	}
}

func TestQualitySamples(t *testing.T) {
	r := WiFiStatusReport{Stations: []WiFiStationDetail{
		{MAC: "a", DeviceName: "private", Band: "5G", RSSIDBm: -75, SNR: 19, LinkMbps: 100, RxMbps: 32},
		{MAC: "A", Band: "5G", RSSIDBm: -80, SNR: 1, LinkMbps: 1},
		{MAC: "b", Band: "5G", RSSIDBm: -65, SNR: 20, LinkMbps: 10},
		{MAC: "c", Band: "5G", RSSIDBm: -127, SNR: 0},
		{MAC: "d", Band: "private", RSSIDBm: -10},
		{Band: "5G", RSSIDBm: -99},
	}}
	q := r.Quality()
	if len(q) != 2 || q[0] != (BandQuality{Band: "5G", Stations: 3, RSSISamples: 2, Weak: 1, SNRSamples: 2, LowSNR: 1, MinTX: 10, MinRX: 32}) || q[1].Band != "unknown" {
		t.Fatal("incorrect quality denominator")
	}
	b, _ := json.Marshal(q)
	if strings.Contains(string(b), "private") {
		t.Fatal("leaked untrusted metadata")
	}
}

type dirEntryStub string

func (d dirEntryStub) Name() string                 { return string(d) }
func (d dirEntryStub) IsDir() bool                  { return true }
func (d dirEntryStub) Type() iofs.FileMode          { return iofs.ModeDir }
func (d dirEntryStub) Info() (iofs.FileInfo, error) { return nil, iofs.ErrInvalid }

type miwifiTestFS struct {
	telemetryFS
	dirs map[string][]string
}

func (m *miwifiTestFS) ReadDir(p string) ([]os.DirEntry, error) {
	names, ok := m.dirs[p]
	if !ok {
		return nil, iofs.ErrNotExist
	}
	out := make([]os.DirEntry, 0, len(names))
	for _, n := range names {
		out = append(out, dirEntryStub(n))
	}
	return out, nil
}

func TestInspectLinuxNetworkAndHardwarePerfForMiWiFi(t *testing.T) {
	const globalBrLan = "20010db8000000000000000000000001 05 40 00 80 br-lan\n" +
		"fe800000000000000000000000000001 05 40 20 80 br-lan\n"
	const zero = "00000000000000000000000000000000"
	const v6Route = zero + " 00 " + zero + " 00 " + zero + " 00000400 00000000 00000000 00000003 pppoe-wan\n"
	const v4Route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth0.4\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
	const uciDHCP = "config dhcp 'lan'\n\toption interface 'lan'\n\toption start '5'\n\toption limit '250'\n\nconfig dhcp 'miot'\n\toption start '10'\n\toption limit '50'\n"
	const leases = "1798140000 aa:bb:cc:dd:ee:01 198.51.100.11 phone *\n" +
		"1798140000 aa:bb:cc:dd:ee:02 198.51.100.12 laptop *\n" +
		"1798140000 aa:bb:cc:dd:ee:03 192.0.2.50 iot *\n"

	fs := &miwifiTestFS{
		telemetryFS: telemetryFS{
			data: map[string]string{
				"/proc/net/route":                            v4Route,
				"/proc/net/if_inet6":                         globalBrLan,
				"/proc/net/ipv6_route":                       v6Route,
				"/etc/config/dhcp":                           uciDHCP,
				"/tmp/dhcp.leases":                           leases,
				"/sys/class/net/eth0.4/carrier":              "1\n",
				"/sys/class/net/eth0.4/speed":                "1000\n",
				"/sys/class/net/eth0.4/duplex":               "full\n",
				"/sys/class/net/br-lan/queues/rx-0/rps_cpus": "3\n",
				"/proc/sys/net/netfilter/nf_conntrack_count": "400\n",
				"/proc/sys/net/netfilter/nf_conntrack_max":   "30720\n",
				"/sys/class/thermal/thermal_zone0/temp":      "41200\n",
				"/sys/class/thermal/thermal_zone0/type":      "cpu-thermal\n",
			},
		},
		dirs: map[string][]string{
			"/sys/class/thermal": {"thermal_zone0"},
		},
	}

	netSum := InspectLinuxNetwork(fs, time.Now, "br-lan", "198.51.100.0/24")
	if netSum.IPv4Default == nil || !*netSum.IPv4Default {
		t.Fatalf("expected IPv4Default=true, got %+v", netSum.IPv4Default)
	}
	if netSum.IPv6Default == nil || !*netSum.IPv6Default {
		t.Fatalf("expected IPv6Default=true, got %+v", netSum.IPv6Default)
	}
	if netSum.IPv6 == nil || !netSum.IPv6.Global || !netSum.IPv6.BridgeGlobal || netSum.IPv6.BridgeIface != "br-lan" {
		t.Fatalf("unexpected IPv6 summary: %+v", netSum.IPv6)
	}
	if netSum.DHCP == nil || netSum.DHCP.Pools != 1 || netSum.DHCP.Addresses != 250 || netSum.DHCP.Observed == nil || *netSum.DHCP.Observed != 2 {
		t.Fatalf("expected UCI lan DHCP summary (250 addr, 2 in-CIDR observed), got %+v", netSum.DHCP)
	}
	rawJSON, _ := json.Marshal(netSum)
	for _, leak := range []string{"198.51.100", "phone", "laptop", "aa:bb"} {
		if strings.Contains(string(rawJSON), leak) {
			t.Fatalf("InspectLinuxNetwork leaked %q: %s", leak, rawJSON)
		}
	}

	perf := InspectLinuxHardwarePerf(fs, time.Now, []string{"eth0.4"}, []string{"br-lan"})
	if len(perf.Ethernet) != 1 || perf.Ethernet[0].Interface != "eth0.4" || perf.Ethernet[0].SpeedMbps != 1000 {
		t.Fatalf("unexpected ethernet links: %+v", perf.Ethernet)
	}
	if perf.ConntrackCount != 400 || perf.ConntrackMax != 30720 {
		t.Fatalf("unexpected conntrack: %d/%d", perf.ConntrackCount, perf.ConntrackMax)
	}
	if perf.RPSCPUs["br-lan"] != "3" {
		t.Fatalf("unexpected RPSCPUs: %+v", perf.RPSCPUs)
	}
	if len(perf.Thermals) != 1 || perf.Thermals[0].Sensor != "cpu-thermal" || perf.Thermals[0].TempC < 41 || perf.Thermals[0].TempC > 42 {
		t.Fatalf("unexpected thermals: %+v", perf.Thermals)
	}
}
