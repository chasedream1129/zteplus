package stewards

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
)

// ---- fake procfs ----

type fakeProc struct {
	mu    sync.Mutex
	files map[string]string
}

func (f *fakeProc) ReadFile(path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return []byte(v), nil
}

func (f *fakeProc) set(path, v string) {
	f.mu.Lock()
	f.files[path] = v
	f.mu.Unlock()
}

func TestParseARPAndDHCP(t *testing.T) {
	arp := "IP address HW type Flags HW address Mask Device\n" +
		"192.168.5.10 0x1 0x2 AA:BB:CC:DD:EE:01 * br0\n" +
		"192.168.5.11 0x1 0x0 00:00:00:00:00:00 * br0\n" +
		"192.168.5.12 0x1 0x2 01:00:5e:00:00:01 * br0\n" +
		"172.22.144.1 0x1 0x2 AA:BB:CC:DD:EE:99 * nbif0\n" +
		"10.0.0.1 0x1 0x2 AA:BB:CC:DD:EE:98 * eth0\n"
	devs := ParseARP([]byte(arp))
	if len(devs) != 1 || devs[0].MAC != "aa:bb:cc:dd:ee:01" || devs[0].IP != "192.168.5.10" {
		t.Fatalf("arp=%+v", devs)
	}
	leases := "1790000000 aa:bb:cc:dd:ee:02 192.168.5.20 phone-1 *\n" +
		"1790000000 bad 192.168.5.21 x *\n" +
		"1790000000 aa:bb:cc:dd:ee:03 192.168.5.22 * *\n"
	ld := ParseDHCPLeases([]byte(leases))
	if len(ld) != 2 || ld[0].Hostname != "phone-1" || ld[1].Hostname != "" {
		t.Fatalf("leases=%+v", ld)
	}
}

func TestDeviceRegistryMultiVLANBridgeAndCIDRIsolation(t *testing.T) {
	dir := t.TempDir()
	arpPath := filepath.Join(dir, "arp")
	leasePath := filepath.Join(dir, "leases")
	arp := "IP address HW type Flags HW address Mask Device\n" +
		"198.51.100.11 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n" +
		"192.0.2.50    0x1 0x2 aa:bb:cc:dd:ee:02 * br-iot\n" +
		"203.0.113.1   0x1 0x2 aa:bb:cc:dd:ee:03 * eth0.4\n"
	leases := "1790000000 aa:bb:cc:dd:ee:01 198.51.100.11 main-laptop *\n" +
		"1790000000 aa:bb:cc:dd:ee:02 192.0.2.50 iot-plug *\n" +
		"1790000000 aa:bb:cc:dd:ee:04 198.51.100.12 idle-phone *\n"
	if err := os.WriteFile(arpPath, []byte(arp), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leasePath, []byte(leases), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewDeviceRegistry(arpPath, leasePath, nil, time.Now)
	r.SetLANBridge("br-lan")
	r.SetLANCIDR("198.51.100.0/24")
	got := r.Refresh()
	if len(got) != 2 {
		t.Fatalf("expected 2 main-LAN devices (excluding br-iot and eth0.4), got %+v", got)
	}
	for _, d := range got {
		if d.MAC == "aa:bb:cc:dd:ee:02" || d.MAC == "aa:bb:cc:dd:ee:03" {
			t.Fatalf("foreign VLAN/WAN device leaked into main LAN registry: %+v", d)
		}
	}
}

type fakeSendcmdRunner struct {
	tables map[string]string
}

func (f fakeSendcmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	if name == "sendcmd" && len(args) > 0 {
		if out, ok := f.tables[args[len(args)-1]]; ok {
			return []byte(out), nil, nil
		}
	}
	return nil, nil, os.ErrNotExist
}

func TestDeviceRegistryStrictNonBr0FiltersSendcmdTables(t *testing.T) {
	dir := t.TempDir()
	arpPath := filepath.Join(dir, "arp")
	leasePath := filepath.Join(dir, "leases")
	arp := "IP address HW type Flags HW address Mask Device\n" +
		"198.51.100.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n"
	if err := os.WriteFile(arpPath, []byte(arp), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leasePath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	runner := fakeSendcmdRunner{
		tables: map[string]string{
			"DHCPSHostInfo": "" +
				"<Row No=\"0\"><DM name=\"MacAddr\" val=\"aa:bb:cc:dd:ee:10\"/><DM name=\"IpAddr\" val=\"198.51.100.20\"/><DM name=\"HostName\" val=\"lan-ok\"/><DM name=\"PhyPort\" val=\"LAN1\"/></Row>\n" +
				"<Row No=\"1\"><DM name=\"MacAddr\" val=\"aa:bb:cc:dd:ee:11\"/><DM name=\"IpAddr\" val=\"192.0.2.55\"/><DM name=\"HostName\" val=\"iot-leak\"/><DM name=\"PhyPort\" val=\"br-iot\"/></Row>\n" +
				"<Row No=\"2\"><DM name=\"MacAddr\" val=\"aa:bb:cc:dd:ee:12\"/><DM name=\"IpAddr\" val=\"192.0.2.66\"/><DM name=\"HostName\" val=\"guest-ip-leak\"/><DM name=\"PhyPort\" val=\"WLAN1\"/></Row>\n",
			"AccessDev": "" +
				"<Row No=\"0\"><DM name=\"MACAddress\" val=\"aa:bb:cc:dd:ee:20\"/><DM name=\"IPAddress\" val=\"198.51.100.21\"/><DM name=\"HostName\" val=\"lan-active\"/><DM name=\"Interface\" val=\"br-lan\"/><DM name=\"Active\" val=\"1\"/></Row>\n" +
				"<Row No=\"1\"><DM name=\"MACAddress\" val=\"aa:bb:cc:dd:ee:21\"/><DM name=\"IPAddress\" val=\"192.0.2.77\"/><DM name=\"HostName\" val=\"iot-active\"/><DM name=\"Interface\" val=\"br-iot\"/><DM name=\"Active\" val=\"1\"/></Row>\n" +
				"<Row No=\"2\"><DM name=\"MACAddress\" val=\"aa:bb:cc:dd:ee:22\"/><DM name=\"IPAddress\" val=\"192.0.2.88\"/><DM name=\"HostName\" val=\"vlan-active\"/><DM name=\"Interface\" val=\"LAN2\"/><DM name=\"Active\" val=\"1\"/></Row>\n",
		},
	}

	// Strict non-br0 mode filters foreign VLAN records from both DHCPSHostInfo and AccessDev.
	r := NewDeviceRegistry(arpPath, leasePath, nil, time.Now)
	r.SetLANBridge("br-lan")
	r.SetLANCIDR("198.51.100.0/24")
	r.SetCommandRunner(runner)
	got := r.Refresh()
	byMAC := map[string]model.Device{}
	for _, d := range got {
		byMAC[d.MAC] = d
	}
	for _, allowed := range []string{"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:10", "aa:bb:cc:dd:ee:20"} {
		if _, ok := byMAC[allowed]; !ok {
			t.Fatalf("expected main-LAN device %s to be present, got %+v", allowed, got)
		}
	}
	for _, leaked := range []string{"aa:bb:cc:dd:ee:11", "aa:bb:cc:dd:ee:12", "aa:bb:cc:dd:ee:21", "aa:bb:cc:dd:ee:22"} {
		if d, ok := byMAC[leaked]; ok {
			t.Fatalf("foreign VLAN sendcmd device leaked into strict br-lan registry: %+v", d)
		}
	}

	// Legacy br0 compatibility remains unchanged.
	rLegacy := NewDeviceRegistry(arpPath, leasePath, nil, time.Now)
	rLegacy.SetLANBridge("br0")
	rLegacy.SetLANCIDR("198.51.100.0/24")
	rLegacy.SetCommandRunner(runner)
	legacyGot := rLegacy.Refresh()
	if len(legacyGot) < 7 {
		t.Fatalf("expected legacy br0 mode to retain all sendcmd records, got %d (%+v)", len(legacyGot), legacyGot)
	}
}

func TestDeviceRegistryMergeUpdateAndNewDevice(t *testing.T) {
	dir := t.TempDir()
	arpPath := filepath.Join(dir, "arp")
	leasePath := filepath.Join(dir, "leases")
	_ = os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br0\n"), 0o644)
	_ = os.WriteFile(leasePath, []byte("1 aa:bb:cc:dd:ee:01 192.168.5.10 phone *\n"), 0o644)
	overrides := map[string]config.DeviceOverride{
		"aa:bb:cc:dd:ee:01": {Role: model.RoleAdblockOnly, Alias: "TV", Known: true},
	}
	r := NewDeviceRegistry(arpPath, leasePath, overrides, time.Now)
	list := r.Refresh()
	if len(list) != 1 || list[0].Alias != "TV" || list[0].Role != model.RoleAdblockOnly || !list[0].Known || !list[0].Online {
		t.Fatalf("merge failed: %+v", list)
	}
	_ = os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br0\n192.168.5.99 0x1 0x2 02:bb:cc:dd:ee:99 * br0\n"), 0o644)
	r.Refresh()
	if sum := r.Summary(); sum.Total != 2 || sum.Online != 2 || sum.Unknown != 0 {
		t.Fatalf("new client not counted normally: %+v", sum)
	}
	override, dev, err := r.Update("02:bb:cc:dd:ee:99", config.DeviceOverride{Alias: "Guest", Role: model.RoleDirectClean, Known: true})
	if err != nil || override.Known != true || dev.Role != model.RoleDirectClean {
		t.Fatalf("update: %+v %v", dev, err)
	}
	if len(r.Overrides()) != 2 {
		t.Fatalf("overrides=%v", r.Overrides())
	}
	if r.Summary().Unknown != 0 {
		t.Fatalf("summary=%+v", r.Summary())
	}
}

func TestOfflineDeviceStaysListed(t *testing.T) {
	dir := t.TempDir()
	arpPath := filepath.Join(dir, "arp")
	_ = os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br0\n"), 0o644)
	r := NewDeviceRegistry(arpPath, "", nil, time.Now)
	r.Refresh()
	_ = os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n"), 0o644)
	list := r.Refresh()
	if len(list) != 1 || list[0].Online {
		t.Fatalf("offline device lost: %+v", list)
	}
}

func TestVendorOrchDetection(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "net"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "1234"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "1234", "comm"), []byte("uuplugin\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "1234", "cmdline"), []byte("/usr/sbin/uuplugin\x00--daemon\x00"), 0o644)
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:38DA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"
	_ = os.WriteFile(filepath.Join(root, "net", "tcp"), []byte(tcp), 0o644)
	_ = os.WriteFile(filepath.Join(root, "net", "tcp6"), []byte("  sl  local_address rem_address st\n"), 0o644)
	v := NewVendorOrch(root, []int{14554, 16363})
	st := v.Scan()
	if !st.UU.Detected || !st.UU.Running || len(st.UU.PIDs) != 1 {
		t.Fatalf("uu status=%+v", st.UU)
	}
	if len(st.UU.Ports) != 1 || st.UU.Ports[0] != 14554 {
		t.Fatalf("uu ports=%v", st.UU.Ports)
	}
	if st.Wanchen.Running {
		t.Fatal("wanchen false positive")
	}
	if st.Recommended == "" {
		t.Fatal("coexist recommendation missing")
	}
}

func TestParseNetDevAndMeminfo(t *testing.T) {
	raw := "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"  ppp0: 1000 10 0 0 0 0 0 0 500 5 0 0 0 0 0 0\n" +
		"   br0: 2000 20 0 0 0 0 0 0 1000 5 0 0 0 0 0 0\n"
	m := ParseNetDev([]byte(raw))
	if m["ppp0"].Rx != 1000 || m["ppp0"].Tx != 500 || m["br0"].Tx != 1000 {
		t.Fatalf("netdev=%+v", m)
	}
	mem := "MemTotal:        422912 kB\nMemFree: 1000 kB\nMemAvailable:    250000 kB\n"
	total, avail := ParseMeminfo([]byte(mem))
	if total != 422912*1024 || avail != 250000*1024 {
		t.Fatalf("mem=%d/%d", total, avail)
	}
	cpu, ok := ParseCPUStat([]byte("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 50 0 25 400 25 0 0 0 0 0\n"))
	if !ok || cpu.total != 1000 || cpu.idle != 850 {
		t.Fatalf("cpu=%+v ok=%v", cpu, ok)
	}
}

func TestMonitorTicksAndBuckets(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route":        "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":          netdevLine(1000, 500),
		"/proc/meminfo":          "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
		"/proc/stat":             "cpu 100 0 50 800 50 0 0 0 0 0\n",
		"/proc/net/nf_conntrack": "",
	}}
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	m.SetPCDN(PCDNConfig{Enabled: true, RatioThreshold: 0.8, MinUploadMiB: 1, WindowMinutes: 60})
	s1 := m.Tick()
	if s1.RxBps != 0 {
		t.Fatalf("first tick bps=%d", s1.RxBps)
	}
	proc.set("/proc/net/dev", netdevLine(2000, 1500))
	now = now.Add(2 * time.Second)
	s2 := m.Tick()
	if s2.RxBps != 4000 || s2.TxBps != 4000 {
		t.Fatalf("bps rx=%d tx=%d", s2.RxBps, s2.TxBps)
	}
	if s2.MemTotal != 1000*1024 || s2.MemAvailable != 500*1024 {
		t.Fatalf("mem sample=%+v", s2)
	}
	if m.WAN().Iface != "ppp0" {
		t.Fatalf("wan iface=%s", m.WAN().Iface)
	}
	now = now.Add(61 * time.Second)
	proc.set("/proc/net/dev", netdevLine(4000, 3000))
	m.Tick()
	if h := m.History(); len(h) < 1 {
		t.Fatalf("history=%v", h)
	}
	if len(m.Live(10)) != 3 {
		t.Fatalf("live=%d", len(m.Live(10)))
	}
}

func TestDetectWANPrefersActiveNbifOverEth0UnderPolicyRouting(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	netdev := "Inter-| Receive | Transmit\n" +
		" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n" +
		" eth0: 50000 50 0 0 0 0 0 0 25000 25 0 0 0 0 0 0\n" +
		" nbif0: 80000 80 0 0 0 0 0 0 40000 40 0 0 0 0 0 0\n" +
		" br0: 10000 10 0 0 0 0 0 0 5000 5 0 0 0 0 0 0\n"
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route":              "Iface Destination Gateway Flags\n", // table-90 policy routing: no main default route
		"/proc/net/dev":                netdev,
		"/sys/class/net/eth0/carrier":  "1\n",
		"/sys/class/net/nbif0/carrier": "1\n",
		"/proc/meminfo":                "MemTotal: 1000 kB\nMemAvailable: 500 kB\n",
		"/proc/stat":                   "cpu 100 0 50 800 50 0 0 0 0 0\n",
	}}
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	m.Tick()
	if got := m.WAN().Iface; got != "nbif0" {
		t.Fatalf("expected nbif0 to take precedence over eth0 under policy routing, got %q", got)
	}
	// When ppp0 is also present, ppp0 still wins (BE5100 PPPoE parity).
	proc.set("/proc/net/dev", netdev+" ppp0: 90000 90 0 0 0 0 0 0 45000 45 0 0 0 0 0 0\n")
	m.Tick()
	if got := m.WAN().Iface; got != "ppp0" {
		t.Fatalf("expected ppp0 to win over nbif0 when present, got %q", got)
	}
}

func netdevLine(rx, tx uint64) string {
	return fmt.Sprintf("Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n ppp0: %d 1 0 0 0 0 0 0 %d 1 0 0 0 0 0 0\n", rx, tx)
}

func TestPCDNRatioAlertOnce(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var events []model.Event
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(0, 0),
		"/proc/meminfo":   "MemTotal: 1 kB\nMemAvailable: 1 kB\n",
		"/proc/stat":      "cpu 1 0 0 1 0 0 0 0 0 0\n",
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, func(e model.Event) { events = append(events, e) })
	m.SetPCDN(PCDNConfig{Enabled: true, RatioThreshold: 0.8, MinUploadMiB: 1, WindowMinutes: 60})
	// Two MiB upload, one MiB download in the current window.
	m.mu.Lock()
	m.buckets.Add(model.TrafficBucket{Time: now.Add(-time.Minute), RxBytes: 1 << 20, TxBytes: 2 << 20})
	m.mu.Unlock()
	m.Tick()
	if !m.WAN().PCDNAlert {
		t.Fatalf("PCDN alert not raised: %+v", m.WAN())
	}
	if len(events) != 1 || events[0].Type != model.EventPCDN {
		t.Fatalf("events=%+v", events)
	}
	m.Tick()
	if len(events) != 1 {
		t.Fatal("PCDN alert repeated")
	}
	if m.WAN().Ratio < 1.9 {
		t.Fatalf("ratio=%f", m.WAN().Ratio)
	}
}

func TestDeviceTrafficEstimateSharesConntrack(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	ct := "ipv4 2 tcp 6 100 ESTABLISHED src=192.168.5.10 dst=1.1.1.1 sport=1 dport=2\n" +
		"ipv4 2 tcp 6 100 ESTABLISHED src=192.168.5.10 dst=1.1.1.1 sport=2 dport=2\n" +
		"ipv4 2 tcp 6 100 ESTABLISHED src=192.168.5.11 dst=1.1.1.1 sport=3 dport=2\n"
	n, per := ParseConntrack([]byte(ct))
	if n != 3 || per["192.168.5.10"] != 2 {
		t.Fatalf("conntrack=%d %v", n, per)
	}
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route":        "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":          netdevLine(0, 0),
		"/proc/meminfo":          "",
		"/proc/stat":             "",
		"/proc/net/nf_conntrack": ct,
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
	m.Tick()
	m.mu.Lock()
	m.lastStatus.RxBps = 1000
	m.lastStatus.TxBps = 500
	m.lastStatus.DailyRxBytes = 3000
	m.lastStatus.DailyTxBytes = 1500
	m.mu.Unlock()
	devs := []model.Device{{MAC: "02:aa:aa:aa:aa:01", IP: "192.168.5.10"}, {MAC: "02:aa:aa:aa:aa:02", IP: "192.168.5.11"}}
	est := m.EstimateDevices(devs)
	if est[0].RxBpsEst != 666 || est[1].RxBpsEst != 333 {
		t.Fatalf("estimates=%+v", est)
	}
	if est[0].ConnCount != 2 || est[1].ConnCount != 1 {
		t.Fatalf("conns=%+v", est)
	}
}

type streamingProc struct {
	*fakeProc
	scans int
	table string
}

func (p *streamingProc) Open(path string) (io.ReadCloser, error) {
	if path != "/proc/net/nf_conntrack" {
		return nil, os.ErrNotExist
	}
	p.scans++
	return io.NopCloser(strings.NewReader(p.table)), nil
}

func TestConntrackScansOnDemandAndFallsBack(t *testing.T) {
	const counter = "/proc/sys/net/netfilter/nf_conntrack_count"
	proc := &streamingProc{
		fakeProc: &fakeProc{files: map[string]string{counter: "1234\n"}},
		table:    "ipv4 tcp src=192.0.2.1 dst=192.0.2.2 src=192.0.2.2\n\nipv6 udp\tsrc=2001:db8::1\n",
	}
	m := NewMonitor(proc, "ppp0", nil, nil)
	if s := m.Tick(); s.Conntrack != 1234 || proc.scans != 0 {
		t.Fatalf("tick count=%d scans=%d", s.Conntrack, proc.scans)
	}
	devs := []model.Device{{IP: "192.0.2.1"}, {IP: "192.0.2.2", RxBpsEst: 12}, {IP: "2001:db8::1"}}
	got := m.EstimateDevices(devs)
	if proc.scans != 1 || got[0].ConnCount != 1 || got[1].ConnCount != 0 || got[1].RxBpsEst != 0 || got[2].ConnCount != 1 {
		t.Fatalf("scan=%d estimates=%v", proc.scans, got)
	}
	proc.set(counter, "bad count")
	if s := m.Tick(); s.Conntrack != 2 {
		t.Fatalf("fallback count=%d", s.Conntrack)
	}
	m.EstimateDevices(devs)
	if proc.scans != 2 {
		t.Fatalf("fallback scanned twice, total scans=%d", proc.scans)
	}
	proc.set(counter, "0")
	proc.table = ""
	if s := m.Tick(); s.Conntrack != 0 || m.EstimateDevices(devs)[0].ConnCount != 0 {
		t.Fatal("stale fallback after kernel counter recovered")
	}
}

// ---- notify ----

func TestNotifyWebhookDedupAndPreferences(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		bodies = append(bodies, m)
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer srv.Close()
	cfg := config.NotificationConfig{
		CooldownMinutes: 10,
		Webhook:         config.ChannelConfig{Enabled: true, URL: srv.URL},
		Preferences:     map[string]bool{model.EventCoreCrash: true, model.EventPCDN: false},
	}
	c := NewCenter(cfg, nil, Endpoints{}, func() time.Time { return now })
	e := model.Event{Type: model.EventCoreCrash, Title: "核心退出", Message: "test crash", Time: now}
	if err := c.Notify(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if err := c.Notify(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(bodies) != 1 {
		t.Fatalf("dedup failed: %d", len(bodies))
	}
	if bodies[0]["event"] != model.EventCoreCrash || bodies[0]["title"] != "核心退出" {
		t.Fatalf("body=%+v", bodies[0])
	}
	mu.Unlock()
	now = now.Add(11 * time.Minute)
	if err := c.Notify(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(bodies) != 2 {
		t.Fatalf("cooldown did not expire: %d", len(bodies))
	}
	mu.Unlock()
	if err := c.Notify(context.Background(), model.Event{Type: model.EventPCDN, Title: "x"}); err != nil {
		t.Fatalf("disabled preference returned error: %v", err)
	}
	mu.Lock()
	if len(bodies) != 2 {
		t.Fatal("disabled preference was delivered")
	}
	mu.Unlock()
	if h := c.History(10); len(h) != 2 || !h[0].OK {
		t.Fatalf("history=%+v", h)
	}
}

func TestNotifyTelegramAndMasking(t *testing.T) {
	var path, chat string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		chat, _ = m["chat_id"].(string)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	cfg := config.NotificationConfig{
		CooldownMinutes: 5,
		Telegram:        config.ChannelConfig{Enabled: true, Token: "SECRETTOKEN", ChatID: "42"},
	}
	ep := Endpoints{Telegram: srv.URL + "/"}
	c := NewCenter(cfg, nil, ep, time.Now)
	if err := c.SendTest(context.Background(), "telegram"); err != nil {
		t.Fatal(err)
	}
	if path != "/botSECRETTOKEN/sendMessage" || chat != "42" {
		t.Fatalf("path=%s chat=%s", path, chat)
	}
	chans := c.Channels()
	for _, ch := range chans {
		if ch.ID == "telegram" && strings.Contains(ch.Target, "SECRETTOKEN") {
			t.Fatal("token leaked in masked channel")
		}
	}
	if err := c.SendTest(context.Background(), "webhook"); err == nil {
		t.Fatal("disabled channel test accepted")
	}
}

// ---- sec guard ----

type cmdFake struct {
	mu      sync.Mutex
	tables  map[string]map[string][][]string
	sendcmd map[string]string
	calls   []string
	numeric bool
}

func newCmdFake() *cmdFake {
	return &cmdFake{
		tables:  map[string]map[string][][]string{"filter": {"INPUT": nil, "FORWARD": nil}},
		sendcmd: map[string]string{},
	}
}

func (c *cmdFake) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, name+" "+strings.Join(args, " "))
	if name == "sendcmd" {
		table := args[len(args)-1]
		if v, ok := c.sendcmd[table]; ok {
			return []byte(v), nil, nil
		}
		return nil, []byte("not found"), fmt.Errorf("not found")
	}
	if name != "ip6tables" {
		return nil, nil, fmt.Errorf("unsupported")
	}
	for _, a := range args {
		if a == "-w" || a == "--wait" || a == "-W" || a == "--wait-interval" ||
			strings.HasPrefix(a, "--wait=") || strings.HasPrefix(a, "--wait-interval=") {
			return nil, []byte(fmt.Sprintf("ip6tables v1.4.13: unknown option %q", a)), fmt.Errorf("exit status 2")
		}
	}
	op := args[0]
	chain := ""
	if len(args) > 1 {
		chain = args[1]
	}
	switch op {
	case "-S":
		if len(args) == 1 {
			return []byte(""), nil, nil
		}
		rules, ok := c.tables["filter"][chain]
		if !ok {
			return nil, []byte("no chain"), fmt.Errorf("no chain")
		}
		var b strings.Builder
		if chain != "INPUT" {
			b.WriteString("-N " + chain + "\n")
		}
		for _, r := range rules {
			b.WriteString("-A " + chain + " " + strings.Join(r, " ") + "\n")
		}
		return []byte(b.String()), nil, nil
	case "-N":
		c.tables["filter"][chain] = nil
		return nil, nil, nil
	case "-A":
		c.tables["filter"][chain] = append(c.tables["filter"][chain], append([]string(nil), args[2:]...))
		return nil, nil, nil
	case "-I":
		spec := append([]string(nil), args[2:]...)
		c.tables["filter"][chain] = append([][]string{spec}, c.tables["filter"][chain]...)
		return nil, nil, nil
	case "-D":
		if len(args) == 3 {
			if _, err := strconv.Atoi(args[2]); err == nil {
				c.numeric = true
				return nil, []byte("EMLINK"), fmt.Errorf("EMLINK")
			}
		}
		rules := c.tables["filter"][chain]
		spec := strings.Join(args[2:], " ")
		for i, r := range rules {
			if strings.Join(r, " ") == spec {
				c.tables["filter"][chain] = append(rules[:i], rules[i+1:]...)
				return nil, nil, nil
			}
		}
		return nil, nil, fmt.Errorf("no rule")
	case "-X":
		delete(c.tables["filter"], chain)
		return nil, nil, nil
	}
	return nil, nil, fmt.Errorf("unsupported")
}

func (c *cmdFake) rules(chain string) [][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tables["filter"][chain]
}

func TestSilentUpgradeSwitchParser(t *testing.T) {
	f := newCmdFake()
	f.sendcmd["CloudServer"] = `<Tbl name="CloudServer"><Row No="0"><DM name="AutoUpgrade" val="0"/><DM name="ScheduledUpgrade" val="0"/></Row></Tbl>`
	f.sendcmd["TimeUpgrade"] = `<Tbl name="TimeUpgrade"><Row No="0"><DM name="TimerSwitch" val="0"/></Row></Tbl>`
	f.sendcmd["Upgrade"] = `<Tbl name="Upgrade"><Row No="0"><DM name="UpgradeUserCfgEn" val="0"/></Row></Tbl>`
	sg := NewSecGuard(nil, f, "192.168.5.0/24", time.Now)
	st := sg.Check(context.Background())
	if !st.SilentUpgrade.Known || !st.SilentUpgrade.AllLocked {
		t.Fatalf("switches=%+v", st.SilentUpgrade)
	}
	if !st.SilentUpgrade.ReadOnly {
		t.Fatal("switch read must be read-only")
	}
	if st.SecGuard {
		t.Fatal("dp=nil must report guard absent, not fake success")
	}
	if st.SilentUpgrade.RandomUpgrade != nil {
		t.Fatalf("RandomUpgrade should be nil when absent (BE5100), got %v", *st.SilentUpgrade.RandomUpgrade)
	}
	raw, err := json.Marshal(st.SilentUpgrade)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"random_upgrade"`) {
		t.Fatalf("absent RandomUpgrade must be omitted from JSON, got %s", raw)
	}

	// SR7011 with CloudServer.RandomUpgrade=0 -> locked and serialized.
	f.sendcmd["CloudServer"] = `<Tbl name="CloudServer"><Row No="0"><DM name="AutoUpgrade" val="0"/><DM name="ScheduledUpgrade" val="0"/><DM name="RandomUpgrade" val="0"/></Row></Tbl>`
	stLocked := sg.Check(context.Background())
	if !stLocked.SilentUpgrade.Known || !stLocked.SilentUpgrade.AllLocked {
		t.Fatalf("SR7011 RandomUpgrade=0 should be locked: %+v", stLocked.SilentUpgrade)
	}
	if stLocked.SilentUpgrade.RandomUpgrade == nil || *stLocked.SilentUpgrade.RandomUpgrade != 0 {
		t.Fatalf("SR7011 RandomUpgrade=0 mismatch: %+v", stLocked.SilentUpgrade)
	}
	if rawLocked, err := json.Marshal(stLocked.SilentUpgrade); err != nil || !strings.Contains(string(rawLocked), `"random_upgrade":0`) {
		t.Fatalf("expected random_upgrade:0 in JSON, got %s (err=%v)", rawLocked, err)
	}

	// SR7011 with CloudServer.RandomUpgrade=1 -> NOT locked and serialized.
	f.sendcmd["CloudServer"] = `<Tbl name="CloudServer"><Row No="0"><DM name="AutoUpgrade" val="0"/><DM name="ScheduledUpgrade" val="0"/><DM name="RandomUpgrade" val="1"/></Row></Tbl>`
	stUnlocked := sg.Check(context.Background())
	if !stUnlocked.SilentUpgrade.Known || stUnlocked.SilentUpgrade.AllLocked {
		t.Fatalf("SR7011 RandomUpgrade=1 must report AllLocked=false: %+v", stUnlocked.SilentUpgrade)
	}
	if stUnlocked.SilentUpgrade.RandomUpgrade == nil || *stUnlocked.SilentUpgrade.RandomUpgrade != 1 {
		t.Fatalf("SR7011 RandomUpgrade=1 mismatch: %+v", stUnlocked.SilentUpgrade)
	}
	if rawUnlocked, err := json.Marshal(stUnlocked.SilentUpgrade); err != nil || !strings.Contains(string(rawUnlocked), `"random_upgrade":1`) {
		t.Fatalf("expected random_upgrade:1 in JSON, got %s (err=%v)", rawUnlocked, err)
	}

	// Ignore RandomUpgrade if present only outside CloudServer table.
	f.sendcmd["CloudServer"] = `<Tbl name="CloudServer"><Row No="0"><DM name="AutoUpgrade" val="0"/><DM name="ScheduledUpgrade" val="0"/></Row></Tbl>`
	f.sendcmd["Upgrade"] = `<Tbl name="Upgrade"><Row No="0"><DM name="UpgradeUserCfgEn" val="0"/><DM name="RandomUpgrade" val="1"/></Row></Tbl>`
	stOther := sg.Check(context.Background())
	if stOther.SilentUpgrade.RandomUpgrade != nil || !stOther.SilentUpgrade.AllLocked {
		t.Fatalf("RandomUpgrade outside CloudServer must be ignored: %+v", stOther.SilentUpgrade)
	}
}

// ---- ipv6 ----

func TestIPv6GuardApplyAndRemove(t *testing.T) {
	f := newCmdFake()
	g := NewIPv6Guard(f)
	ctx := context.Background()
	rules := []config.IPv6Rule{
		{ID: "nas", Name: "NAS", Suffix: "::abcd:1234", Ports: []int{443, 22, 22}, Proto: "both", Enabled: true},
		{ID: "off", Suffix: "::1", Ports: []int{80}, Proto: "tcp", Enabled: false},
	}
	if err := g.Apply(ctx, rules); err != nil {
		t.Fatal(err)
	}
	input := f.rules("FORWARD")
	foundJump := false
	for _, r := range input {
		if jumpTo(append([]string{"-A", "FORWARD"}, r...)) == IPv6Chain {
			foundJump = true
		}
	}
	if !foundJump {
		t.Fatalf("FORWARD jump missing: %v", input)
	}
	chain := f.rules(IPv6Chain)
	if len(chain) != 2 { // tcp + udp, disabled rule skipped
		t.Fatalf("chain=%v", chain)
	}
	if !strings.Contains(strings.Join(chain[0], " "), "-d ::abcd:1234/::ffff:ffff:ffff:ffff") {
		t.Fatalf("suffix form wrong: %v", chain[0])
	}
	if !strings.Contains(strings.Join(chain[0], " "), "--dports 22,443") {
		t.Fatalf("ports not sorted/deduped: %v", chain[0])
	}
	if err := g.Apply(ctx, rules[:1]); err != nil {
		t.Fatal(err)
	}
	if f.numeric {
		t.Fatal("numeric delete used")
	}
	if err := g.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.tables["filter"][IPv6Chain]; ok {
		t.Fatal("chain not removed")
	}
}

func TestValidateIPv6RuleRejectsBadInput(t *testing.T) {
	bad := []config.IPv6Rule{
		{ID: "a", Suffix: "2001:db8::1", Ports: []int{80}, Proto: "tcp"},
		{ID: "b", Suffix: "::0", Ports: []int{80}, Proto: "tcp"},
		{ID: "c", Suffix: "::1", Ports: []int{0}, Proto: "tcp"},
		{ID: "d", Suffix: "::1", Ports: []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, Proto: "tcp"},
		{ID: "e", Suffix: "::1", Ports: []int{80}, Proto: "sctp"},
	}
	for _, r := range bad {
		if _, err := ValidateIPv6Rule(r); err == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
}

// ---- WOL / HA ----

type fakeSender struct {
	packets [][]byte
	addrs   []string
}

func (f *fakeSender) Send(p []byte, addr string) error {
	f.packets = append(f.packets, append([]byte(nil), p...))
	f.addrs = append(f.addrs, addr)
	return nil
}

func TestWOLMagicPacketAndWake(t *testing.T) {
	pkt, err := BuildMagicPacket("AA-BB-CC-DD-EE-FF")
	if err != nil {
		t.Fatal(err)
	}
	if len(pkt) != 102 {
		t.Fatalf("len=%d", len(pkt))
	}
	for i := 0; i < 6; i++ {
		if pkt[i] != 0xff {
			t.Fatalf("header byte %d=%x", i, pkt[i])
		}
	}
	want := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	for i := 6; i < 12; i++ {
		if pkt[i] != want[i-6] {
			t.Fatalf("mac byte %d=%x", i, pkt[i])
		}
	}
	if _, err := BuildMagicPacket("not-a-mac"); err == nil {
		t.Fatal("invalid MAC accepted")
	}
	fs := &fakeSender{}
	w := NewWOLPro(fs)
	if err := w.Wake("aa:bb:cc:dd:ee:ff", "", 0); err != nil {
		t.Fatal(err)
	}
	if len(fs.addrs) != 1 || fs.addrs[0] != "255.255.255.255:9" {
		t.Fatalf("addr=%v", fs.addrs)
	}
	d, err := ValidateWOLDevice(config.WOLDevice{ID: "nas", MAC: "aa:bb:cc:dd:ee:ff", Broadcast: "192.168.5.255", Port: 7})
	if err != nil || d.Name != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("device=%+v err=%v", d, err)
	}
	if err := w.WakeDevice(d); err != nil {
		t.Fatal(err)
	}
	if fs.addrs[1] != "192.168.5.255:7" {
		t.Fatalf("addr=%v", fs.addrs)
	}
}

func TestAuthorizeBearer(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	if !AuthorizeBearer(req, "abc") {
		t.Fatal("valid token rejected")
	}
	if AuthorizeBearer(req, "abd") {
		t.Fatal("wrong token accepted")
	}
	if AuthorizeBearer(req, "") {
		t.Fatal("empty configured token accepted")
	}
	req2, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	if AuthorizeBearer(req2, "abc") {
		t.Fatal("missing header accepted")
	}
}

func TestHAActionValidation(t *testing.T) {
	if err := ValidHAAction(HAAction{Action: "wol", MAC: "aa:bb:cc:dd:ee:ff"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidHAAction(HAAction{Action: "proxy_mode", Mode: "bypass"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []HAAction{{Action: "wol"}, {Action: "proxy_mode", Mode: "hybrid"}, {Action: "proxy_mode", Mode: "bogus"}, {Action: "reboot"}} {
		if err := ValidHAAction(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestZTESendcmdParsingVendorAndBaselineTrust(t *testing.T) {
	dir := t.TempDir()
	arpPath := filepath.Join(dir, "arp")
	_ = os.WriteFile(arpPath, []byte(
		"IP address       HW type     Flags       HW address            Mask     Device\n"+
			"192.168.5.100    0x1         0x2         cc:28:aa:19:03:6f     *        br0\n"+
			"192.168.5.128    0x1         0x2         ea:fb:18:c9:7c:7a     *        br0\n"+
			"192.168.5.211    0x1         0x2         e4:fe:43:29:e4:43     *        br0\n"+
			"192.168.5.108    0x1         0x0         42:8f:dd:51:d6:24     *        br0\n"+
			"192.168.5.151    0x1         0x2         6e:11:22:33:44:55     *        br0\n",
	), 0o644)

	cmd := newCmdFake()
	cmd.sendcmd["DHCPSHostInfo"] = `<Tbl name="DHCPSHostInfo" RowCount="3">
<Row No="0">
<DM name="MacAddr" val="ea:fb:18:c9:7c:7a" isSave="0"/>
<DM name="IpAddr" val="192.168.5.128" isSave="0"/>
<DM name="HostName" val="iPad" isSave="0"/>
<DM name="PhyPort" val="wlan4" isSave="0"/>
<DM name="VendorClassID" val="" isSave="0"/>
</Row>
<Row No="1">
<DM name="MacAddr" val="42:8f:dd:51:d6:24" isSave="0"/>
<DM name="IpAddr" val="192.168.5.108" isSave="0"/>
<DM name="HostName" val="iPhone" isSave="0"/>
<DM name="PhyPort" val="wlan4" isSave="0"/>
<DM name="VendorClassID" val="" isSave="0"/>
</Row>
<Row No="2">
<DM name="MacAddr" val="e4:fe:43:29:e4:43" isSave="0"/>
<DM name="IpAddr" val="192.168.5.211" isSave="0"/>
<DM name="HostName" val="lumi-acpartner-mcn02_miap12C4" isSave="0"/>
<DM name="PhyPort" val="wlan0" isSave="0"/>
<DM name="VendorClassID" val="" isSave="0"/>
</Row>
</Tbl>`
	cmd.sendcmd["AccessDev"] = `<Tbl name="AccessDev" RowCount="4">
<Row No="0">
<DM name="MACAddress" val="cc:28:aa:19:03:6f" isSave="0"/>
<DM name="IPAddress" val="192.168.5.100" isSave="0"/>
<DM name="HostName" val="workstation" isSave="0"/>
<DM name="Interface" val="eth1" isSave="0"/>
<DM name="Active" val="1" isSave="0"/>
<DM name="VendorClassID" val="MSFT 5.0" isSave="0"/>
</Row>
<Row No="1">
<DM name="MACAddress" val="6e:11:22:33:44:55" isSave="0"/>
<DM name="IPAddress" val="192.168.5.151" isSave="0"/>
<DM name="HostName" val="" isSave="0"/>
<DM name="Interface" val="vethYASEGI" isSave="0"/>
<DM name="Active" val="1" isSave="0"/>
<DM name="VendorClassID" val="" isSave="0"/>
</Row>
<Row No="2">
<DM name="MACAddress" val="0a:de:ad:be:ef:00" isSave="0"/>
<DM name="IPAddress" val="192.168.99.2" isSave="0"/>
<DM name="HostName" val="" isSave="0"/>
<DM name="Interface" val="vethOLD01" isSave="0"/>
<DM name="Active" val="0" isSave="0"/>
<DM name="VendorClassID" val="" isSave="0"/>
</Row>
</Tbl>`

	r := NewDeviceRegistry(arpPath, "", nil, time.Now)
	r.SetCommandRunner(cmd)
	list := r.Refresh()
	if sum := r.Summary(); sum.Unknown != 0 || sum.Total != 4 || sum.Online != 3 {
		t.Fatalf("unexpected summary (dead veth leaked): %+v list=%+v", sum, list)
	}
	byMAC := map[string]model.Device{}
	for _, d := range list {
		byMAC[d.MAC] = d
	}
	if got := byMAC["cc:28:aa:19:03:6f"]; got.Vendor != "ASUSTek" || got.Interface != "eth1" || got.Hostname != "workstation" || !got.Online {
		t.Fatalf("wired PC=%+v", got)
	}
	if got := byMAC["ea:fb:18:c9:7c:7a"]; got.Vendor != "Apple (随机 MAC)" || got.Hostname != "iPad" || got.Interface != "wlan4" {
		t.Fatalf("iPad=%+v", got)
	}
	if got := byMAC["e4:fe:43:29:e4:43"]; got.Vendor != "Xiaomi" || !got.Online {
		t.Fatalf("Xiaomi IoT=%+v", got)
	}
	if got := byMAC["42:8f:dd:51:d6:24"]; got.Online || got.Hostname != "iPhone" || got.Vendor != "Apple (随机 MAC)" {
		t.Fatalf("sleeping iPhone=%+v", got)
	}
	if got := byMAC["6e:11:22:33:44:55"]; got.Vendor != "路由器容器 (LXC)" || got.Interface != "vethYASEGI" {
		t.Fatalf("live veth=%+v", got)
	}

	// Simulate post-onboarding: a new device joins AND a container restarts with a new veth MAC.
	_ = os.WriteFile(arpPath, []byte(
		"IP address       HW type     Flags       HW address            Mask     Device\n"+
			"192.168.5.199    0x1         0x2         de:ad:be:ef:12:34     *        br0\n"+
			"192.168.5.152    0x1         0x2         7e:11:22:33:44:56     *        br0\n",
	), 0o644)
	cmd.sendcmd["AccessDev"] = `<Tbl name="AccessDev" RowCount="1"><Row No="0"><DM name="MACAddress" val="7e:11:22:33:44:56" isSave="0"/><DM name="IPAddress" val="192.168.5.152" isSave="0"/><DM name="Interface" val="vethNEW" isSave="0"/><DM name="Active" val="1" isSave="0"/></Row></Tbl>`
	r.Refresh()
	if sum := r.Summary(); sum.Unknown != 0 || sum.Total != 5 {
		t.Fatalf("new client or restarted veth counted incorrectly: %+v", sum)
	}
}

func TestMonitorWANDetectionFallbacksAndPromotion(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route":             "Iface Destination Gateway Flags\n",
		"/proc/net/ipv6_route":        "",
		"/sys/class/net/eth0/carrier": "0\n",
		"/proc/net/dev": "Inter-| Receive | Transmit\n" +
			" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n" +
			"  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n" +
			"   br0: 5000 10 0 0 0 0 0 0 2000 5 0 0 0 0 0 0\n",
	}}
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)

	// 1. No default route and eth0 down -> falls back to br0 with real rate tracking.
	s1 := m.Tick()
	if m.WAN().Iface != "br0" || s1.RxTotal != 5000 {
		t.Fatalf("expected br0 fallback, got iface=%s sample=%+v", m.WAN().Iface, s1)
	}
	now = now.Add(2 * time.Second)
	proc.set("/proc/net/dev", "Inter-| Receive | Transmit\n"+
		" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"+
		"  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"+
		"   br0: 7000 12 0 0 0 0 0 0 3000 6 0 0 0 0 0 0\n")
	s2 := m.Tick()
	if s2.RxBps != 8000 || s2.TxBps != 4000 {
		t.Fatalf("expected br0 rate rx=8000 tx=4000, got rx=%d tx=%d", s2.RxBps, s2.TxBps)
	}

	// 2. WAN comes up on eth0 (carrier=1 under ZTE table-90 policy routing) -> promotes eth0 with 0 delta on switch tick.
	now = now.Add(2 * time.Second)
	proc.set("/sys/class/net/eth0/carrier", "1\n")
	proc.set("/proc/net/dev", "Inter-| Receive | Transmit\n"+
		" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"+
		"  eth0: 100 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n"+
		"   br0: 9000 15 0 0 0 0 0 0 4000 8 0 0 0 0 0 0\n")
	s3 := m.Tick()
	if m.WAN().Iface != "eth0" || s3.RxBps != 0 || s3.TxBps != 0 {
		t.Fatalf("expected clean eth0 promotion with no spike, got iface=%s s3=%+v", m.WAN().Iface, s3)
	}

	// 3. IPv6 default route or ppp0 promotes ppp0 cleanly and accumulates rates afterward.
	now = now.Add(2 * time.Second)
	proc.set("/proc/net/ipv6_route", "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000000 00000000 00000003 ppp0\n")
	proc.set("/proc/net/dev", "Inter-| Receive | Transmit\n"+
		" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"+
		"  ppp0: 1000 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0\n"+
		"  eth0: 500 2 0 0 0 0 0 0 250 2 0 0 0 0 0 0\n"+
		"   br0: 10000 16 0 0 0 0 0 0 5000 9 0 0 0 0 0 0\n")
	s4 := m.Tick()
	if m.WAN().Iface != "ppp0" || s4.RxBps != 0 {
		t.Fatalf("expected ppp0 promotion via ipv6_route, got iface=%s s4=%+v", m.WAN().Iface, s4)
	}
	now = now.Add(2 * time.Second)
	proc.set("/proc/net/dev", "Inter-| Receive | Transmit\n"+
		" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"+
		"  ppp0: 3000 7 0 0 0 0 0 0 1500 7 0 0 0 0 0 0\n"+
		"   br0: 12000 18 0 0 0 0 0 0 6000 10 0 0 0 0 0 0\n")
	s5 := m.Tick()
	if s5.RxBps != 8000 || s5.TxBps != 4000 {
		t.Fatalf("expected ppp0 rates rx=8000 tx=4000, got rx=%d tx=%d", s5.RxBps, s5.TxBps)
	}
}

func TestMonitorWANCountersOverrideUnderHWNAT(t *testing.T) {
	now := time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\npppoe-wan 00000000 0100000A 0003\n",
		"/proc/net/dev": "Inter-| Receive | Transmit\n" +
			" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n" +
			"pppoe-wan: 100 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n" +
			"br-lan: 500 5 0 0 0 0 0 0 250 2 0 0 0 0 0 0\n",
	}}
	rd, ok := ParseTrafficdWAN([]byte(`{"rx_bytes":1000000,"tx_bytes":200000,"rx_rate":50000,"tx_rate":10000}`))
	if !ok || rd.RxBytes != 1000000 || rd.TxBytes != 200000 || !rd.HasRate || rd.RxBps != 400000 || rd.TxBps != 80000 {
		t.Fatalf("ParseTrafficdWAN mismatch: %+v ok=%v", rd, ok)
	}
	if _, bad := ParseTrafficdWAN([]byte(`{}`)); bad {
		t.Fatal("empty JSON should fail ParseTrafficdWAN")
	}

	cur := rd
	m := NewMonitor(proc, "", func() time.Time { return now }, nil)
	m.SetLANBridge("br-lan")
	m.SetWANCounters(func() (WANCounterReading, bool) { return cur, true })

	s1 := m.Tick()
	if m.WAN().Iface != "pppoe-wan" || s1.RxTotal != 1000000 || s1.RxBps != 400000 || s1.TxBps != 80000 {
		t.Fatalf("first HWNAT tick mismatch: wan=%+v sample=%+v", m.WAN(), s1)
	}
	now = now.Add(2 * time.Second)
	s2 := m.Tick()
	if s2.RxBps != 400000 || s2.TxBps != 80000 || m.WAN().DailyRxBytes != 0 {
		t.Fatalf("intermediate smooth tick mismatch: wan=%+v sample=%+v", m.WAN(), s2)
	}
	now = now.Add(3 * time.Second)
	cur = WANCounterReading{RxBytes: 1250000, TxBytes: 250000, RxBps: 400000, TxBps: 80000, HasRate: true}
	s3 := m.Tick()
	if s3.RxTotal != 1250000 || m.WAN().DailyRxBytes != 250000 || m.WAN().DailyTxBytes != 50000 {
		t.Fatalf("flush tick daily accumulation mismatch: wan=%+v sample=%+v", m.WAN(), s3)
	}
}

func TestMiWiFiOtapredSilentUpgrade(t *testing.T) {
	dir := t.TempDir()
	otaPath := filepath.Join(dir, "otapred")
	if err := os.WriteFile(otaPath, []byte("config ota 'settings'\n\toption enabled '1'\n\toption auto '1'\n\toption plugin '0'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sg := NewSecGuard(nil, nil, "192.0.2.0/24", time.Now)
	sg.SetMiWiFiOTAPath(otaPath)
	st := sg.Check(context.Background())
	if !st.SilentUpgrade.Known || st.SilentUpgrade.Source != "miwifi_otapred" || st.SilentUpgrade.AutoUpgrade != 1 || st.SilentUpgrade.ScheduledUpgrade != 0 || st.SilentUpgrade.AllLocked {
		t.Fatalf("unlocked otapred mismatch: %+v", st.SilentUpgrade)
	}

	if err := os.WriteFile(otaPath, []byte("config ota 'settings'\n\toption enabled '1'\n\toption auto '0'\n\toption plugin '0'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stLocked := sg.Check(context.Background())
	if !stLocked.SilentUpgrade.Known || !stLocked.SilentUpgrade.AllLocked || stLocked.SilentUpgrade.AutoUpgrade != 0 || stLocked.SilentUpgrade.ScheduledUpgrade != 0 {
		t.Fatalf("locked otapred mismatch: %+v", stLocked.SilentUpgrade)
	}
}
