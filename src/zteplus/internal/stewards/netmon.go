package stewards

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// ProcReader abstracts /proc reads for tests.
type ProcReader interface {
	ReadFile(path string) ([]byte, error)
}

// OSProcReader reads the real procfs.
type OSProcReader struct{}

// ReadFile implements ProcReader.
func (OSProcReader) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// Open permits streaming the potentially multi-MiB conntrack table.
func (OSProcReader) Open(path string) (io.ReadCloser, error) { return os.Open(path) }

// PCDNConfig tunes the upload-ratio anomaly detector.
type PCDNConfig struct {
	Enabled        bool
	RatioThreshold float64
	MinUploadMiB   uint64
	WindowMinutes  int
}

// DefaultPCDNConfig mirrors config.Default(): opt-in, so normal uploads never
// raise a false alarm.
func DefaultPCDNConfig() PCDNConfig {
	return PCDNConfig{Enabled: false, RatioThreshold: 0.80, MinUploadMiB: 512, WindowMinutes: 60}
}

type netCounters struct{ Rx, Tx uint64 }

// WANCounterReading supplies hardware-offload-aware WAN byte counters and
// optional windowed rates (e.g. MiWiFi `ubus call trafficd wan`, which accounts
// for MTK HWNAT/PPE bypassed flows missing from /proc/net/dev).
type WANCounterReading struct {
	RxBytes uint64
	TxBytes uint64
	RxBps   int64
	TxBps   int64
	HasRate bool
}

type cpuTimes struct{ total, idle uint64 }

// Monitor maintains the 24 h 1-minute history plus 120 live 2 s samples.
type Monitor struct {
	mu          sync.Mutex
	r           ProcReader
	pinnedIface string
	wanIface    string
	lanBridge   string
	wanCounters func() (WANCounterReading, bool)
	now         func() time.Time
	alert       func(model.Event)

	lastNet   map[string]netCounters
	lastIface string
	lastAt    time.Time
	haveLast  bool
	lastRx    uint64
	lastTx    uint64

	samples *util.Ring[model.TrafficSample]
	buckets *util.Ring[model.TrafficBucket]

	curMinute  time.Time
	curSeconds float64
	curRx      uint64
	curTx      uint64
	day        time.Time
	dailyRx    uint64
	dailyTx    uint64

	memTotal, memAvail uint64
	lastCPU            cpuTimes
	cpuPct             float64
	conntrack          int
	fallbackPerIP      map[string]int
	ffe                map[string]string

	pcdn       PCDNConfig
	pcdnActive bool
	lastStatus model.WANStatus
}

// NewMonitor creates a monitor.  wanIface may be empty for auto-detection.
func NewMonitor(r ProcReader, wanIface string, now func() time.Time, alert func(model.Event)) *Monitor {
	if r == nil {
		r = OSProcReader{}
	}
	if now == nil {
		now = time.Now
	}
	return &Monitor{
		r: r, pinnedIface: wanIface, wanIface: wanIface, now: now, alert: alert,
		lastNet: map[string]netCounters{},
		samples: util.NewRing[model.TrafficSample](120),
		buckets: util.NewRing[model.TrafficBucket](1440),
		pcdn:    DefaultPCDNConfig(),
		day:     util.DayFloor(now()),
		ffe:     map[string]string{},
	}
}

// SetLANBridge configures the LAN bridge name (e.g. "br-lan" on OpenWrt) so
// WAN auto-detection excludes it from default-route candidates and falls back
// to it cleanly when WAN is offline.
func (m *Monitor) SetLANBridge(iface string) {
	m.mu.Lock()
	m.lanBridge = strings.TrimSpace(iface)
	m.mu.Unlock()
}

// SetWANCounters installs an optional offload-aware WAN counter provider.
// It is invoked outside the monitor mutex on each tick and falls back to
// /proc/net/dev whenever it returns ok=false or WAN is on LAN bridge fallback.
func (m *Monitor) SetWANCounters(fn func() (WANCounterReading, bool)) {
	m.mu.Lock()
	m.wanCounters = fn
	m.mu.Unlock()
}

// ParseTrafficdWAN parses MiWiFi `ubus call trafficd wan` JSON output.
func ParseTrafficdWAN(raw []byte) (WANCounterReading, bool) {
	var doc struct {
		RxBytes *uint64 `json:"rx_bytes"`
		TxBytes *uint64 `json:"tx_bytes"`
		RxRate  *uint64 `json:"rx_rate"`
		TxRate  *uint64 `json:"tx_rate"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.RxBytes == nil || doc.TxBytes == nil {
		return WANCounterReading{}, false
	}
	out := WANCounterReading{
		RxBytes: *doc.RxBytes,
		TxBytes: *doc.TxBytes,
	}
	if doc.RxRate != nil && doc.TxRate != nil {
		out.RxBps = int64(*doc.RxRate * 8)
		out.TxBps = int64(*doc.TxRate * 8)
		out.HasRate = true
	}
	return out, true
}

// SetPCDN updates the anomaly policy.
func (m *Monitor) SetPCDN(c PCDNConfig) {
	m.mu.Lock()
	m.pcdn = c
	m.pcdnActive = false
	m.mu.Unlock()
}

// Tick reads all counters and appends one live sample.
func (m *Monitor) Tick() model.TrafficSample {
	m.mu.Lock()
	wanProvider := m.wanCounters
	m.mu.Unlock()

	var wanOverride WANCounterReading
	var hasWANOverride bool
	if wanProvider != nil {
		wanOverride, hasWANOverride = wanProvider()
	}

	m.mu.Lock()
	now := m.now()
	m.rollDayLocked(now)
	nets := m.readNetDevLocked()
	if m.lastNet == nil {
		m.lastNet = map[string]netCounters{}
	}
	iface := m.pinnedIface
	if iface != "" {
		if _, ok := nets[iface]; !ok {
			// Pinned interface is absent from /proc/net/dev (e.g. PPPoE down):
			// re-detect so live telemetry never locks on 0 bps forever.
			iface = m.detectWANLocked(nets)
		}
	} else {
		// Auto-detect on every tick so a temporary br0 fallback promotes to
		// ppp0/eth0 automatically as soon as WAN comes up.
		iface = m.detectWANLocked(nets)
	}
	if iface == "" {
		iface = "ppp0"
	}
	m.wanIface = iface
	nc := nets[iface]
	useOverride := hasWANOverride && !isExcludedWAN(iface, m.lanBridge)
	if useOverride {
		nc = netCounters{Rx: wanOverride.RxBytes, Tx: wanOverride.TxBytes}
	}
	var rxDelta, txDelta uint64
	var rxBps, txBps int64
	var seconds float64
	prev, havePrev := m.lastNet[iface]
	if m.haveLast && havePrev && m.lastIface == iface {
		dt := now.Sub(m.lastAt).Seconds()
		if dt > 0 {
			seconds = dt
			if nc.Rx >= prev.Rx {
				rxDelta = nc.Rx - prev.Rx
			}
			if nc.Tx >= prev.Tx {
				txDelta = nc.Tx - prev.Tx
			}
			rxBps = int64(float64(rxDelta) * 8 / dt)
			txBps = int64(float64(txDelta) * 8 / dt)
		}
	}
	if useOverride && wanOverride.HasRate {
		rxBps = wanOverride.RxBps
		txBps = wanOverride.TxBps
	}
	m.lastNet[iface] = nc
	m.lastIface = iface
	m.lastAt, m.lastRx, m.lastTx, m.haveLast = now, nc.Rx, nc.Tx, true
	m.addBytesLocked(rxDelta, txDelta, now)
	m.curSeconds += seconds
	m.readMemoryLocked()
	m.readCPULocked()
	m.readConntrackLocked()
	m.readFFELocked()

	sample := model.TrafficSample{
		Time: now, RxBps: rxBps, TxBps: txBps, RxTotal: nc.Rx, TxTotal: nc.Tx,
		MemTotal: m.memTotal, MemAvailable: m.memAvail,
		CPUPercent: m.cpuPct, Conntrack: m.conntrack,
	}
	m.samples.Add(sample)
	status, alertEvt := m.wanStatusLocked(now, rxBps, txBps, nc)
	m.lastStatus = status
	alertFn := m.alert
	m.mu.Unlock()
	if alertEvt != nil && alertFn != nil {
		alertFn(*alertEvt)
	}
	return sample
}

func (m *Monitor) rollDayLocked(now time.Time) {
	day := util.DayFloor(now)
	if !day.Equal(m.day) {
		m.day = day
		m.dailyRx, m.dailyTx = 0, 0
	}
}

func (m *Monitor) addBytesLocked(rx, tx uint64, now time.Time) {
	minute := util.MinuteFloor(now)
	if m.curMinute.IsZero() {
		m.curMinute = minute
	}
	if !minute.Equal(m.curMinute) {
		if m.curSeconds > 0 {
			m.buckets.Add(m.currentBucket())
		}
		m.curSeconds = 0
		m.curMinute = minute
		m.curRx, m.curTx = 0, 0
	}
	m.curRx += rx
	m.curTx += tx
	m.dailyRx += rx
	m.dailyTx += tx
}

func (m *Monitor) currentBucket() model.TrafficBucket {
	return model.TrafficBucket{Time: m.curMinute, RxBytes: m.curRx, TxBytes: m.curTx, SampledSeconds: m.curSeconds}
}

// Flush persists the current partial minute into the ring.
func (m *Monitor) Flush() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.curMinute.IsZero() && (m.curRx > 0 || m.curTx > 0) {
		m.buckets.Add(m.currentBucket())
		m.curSeconds = 0
		m.curRx, m.curTx = 0, 0
	}
}

func (m *Monitor) readNetDevLocked() map[string]netCounters {
	b, err := m.r.ReadFile("/proc/net/dev")
	if err != nil {
		return map[string]netCounters{}
	}
	return ParseNetDev(b)
}

func isExcludedWAN(iface, lanBridge string) bool {
	if iface == "" || iface == "lo" || iface == "br0" || iface == "br-lan" {
		return true
	}
	if lanBridge != "" && iface == lanBridge {
		return true
	}
	return strings.HasPrefix(iface, "tun") || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "vcli")
}

func (m *Monitor) hasCarrierLocked(iface string) bool {
	b, err := m.r.ReadFile("/sys/class/net/" + iface + "/carrier")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}

func (m *Monitor) detectWANLocked(nets map[string]netCounters) string {
	// 1. IPv4 default route in main routing table.
	if b, err := m.r.ReadFile("/proc/net/route"); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		first := true
		for sc.Scan() {
			if first {
				first = false
				continue
			}
			f := strings.Fields(sc.Text())
			if len(f) < 2 {
				continue
			}
			if f[1] == "00000000" && !isExcludedWAN(f[0], m.lanBridge) {
				if len(nets) == 0 {
					return f[0]
				}
				if _, ok := nets[f[0]]; ok {
					return f[0]
				}
			}
		}
	}

	// 2. IPv6 default route (dst ::/0 -> 32 zeroes + prefixlen 00).
	if b, err := m.r.ReadFile("/proc/net/ipv6_route"); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(b)))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 10 {
				continue
			}
			if f[0] == "00000000000000000000000000000000" && f[1] == "00" && !isExcludedWAN(f[9], m.lanBridge) {
				if _, ok := nets[f[9]]; ok {
					return f[9]
				}
			}
		}
	}

	// 3. Active PPPoE or linked physical WAN ports (handles ZTE table-90 policy routing).
	names := make([]string, 0, len(nets))
	for k := range nets {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if strings.HasPrefix(k, "ppp") {
			return k
		}
	}
	// Check active logical WAN interfaces (e.g. nbif0 under ZTE table-90 IPoE
	// policy routing) before eth0 so physical port carrier does not shadow nbif*.
	for _, k := range names {
		if strings.HasPrefix(k, "nbif") {
			nc := nets[k]
			if m.hasCarrierLocked(k) || nc.Rx+nc.Tx > 0 {
				return k
			}
		}
	}
	if nc, ok := nets["eth0"]; ok && (m.hasCarrierLocked("eth0") || nc.Rx+nc.Tx > 0) {
		return "eth0"
	}
	for _, k := range names {
		if strings.HasPrefix(k, "nas") || strings.HasPrefix(k, "wwan") || strings.HasPrefix(k, "rmnet") {
			nc := nets[k]
			if m.hasCarrierLocked(k) || nc.Rx+nc.Tx > 0 {
				return k
			}
		}
	}

	// 4. Bridge fallback when WAN is unplugged or router acts as an AP / secondary gateway.
	if m.lanBridge != "" {
		if _, ok := nets[m.lanBridge]; ok {
			return m.lanBridge
		}
	}
	if _, ok := nets["br0"]; ok {
		return "br0"
	}
	if _, ok := nets["br-lan"]; ok {
		return "br-lan"
	}
	return "ppp0"
}

func (m *Monitor) readMemoryLocked() {
	b, err := m.r.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	total, avail := ParseMeminfo(b)
	m.memTotal, m.memAvail = total, avail
}

func (m *Monitor) readCPULocked() {
	b, err := m.r.ReadFile("/proc/stat")
	if err != nil {
		return
	}
	cur, ok := ParseCPUStat(b)
	if !ok {
		return
	}
	if m.lastCPU.total > 0 && cur.total > m.lastCPU.total {
		dt := cur.total - m.lastCPU.total
		var di uint64
		if cur.idle > m.lastCPU.idle {
			di = cur.idle - m.lastCPU.idle
		}
		if di >= dt {
			m.cpuPct = 0
		} else {
			pct := float64(dt-di) * 100 / float64(dt)
			if pct < 0 {
				pct = 0
			} else if pct > 100 {
				pct = 100
			}
			m.cpuPct = pct
		}
	}
	m.lastCPU = cur
}

func (m *Monitor) readConntrackLocked() {
	// The live chart needs only the kernel's total. Device estimates consume
	// the source distribution on demand, outside the sampling lock.
	b, err := m.r.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
	if err == nil {
		if count, err := strconv.Atoi(string(bytes.TrimSpace(b))); err == nil && count >= 0 {
			m.conntrack = count
			m.fallbackPerIP = nil
			return
		}
	}
	// Older firmware may expose only the table. Retain this scan for the
	// device update on the same tick.
	m.conntrack, m.fallbackPerIP = m.readConntrackTable()
}

func (m *Monitor) readConntrackTable() (int, map[string]int) {
	const path = "/proc/net/nf_conntrack"
	if r, ok := m.r.(interface {
		Open(string) (io.ReadCloser, error)
	}); ok {
		f, err := r.Open(path)
		if err != nil {
			return 0, nil
		}
		defer f.Close()
		return scanConntrack(f)
	}
	b, err := m.r.ReadFile(path)
	if err != nil {
		return 0, nil
	}
	return ParseConntrack(b)
}

func (m *Monitor) readFFELocked() {
	b, err := m.r.ReadFile("/proc/zte/sys/ffe/ffeinfo")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && k != "" {
			m.ffe[k] = strings.TrimSpace(v)
		}
	}
}

func (m *Monitor) wanStatusLocked(now time.Time, rxBps, txBps int64, nc netCounters) (model.WANStatus, *model.Event) {
	up, down := m.windowTotalsLocked(now)
	ratio := util.ClampRatio(up, down)
	minBytes := m.pcdn.MinUploadMiB * 1024 * 1024
	// A window with uploads but zero downloads is pure PCDN seeding; the ratio
	// is mathematically infinite and must still alert.
	active := m.pcdn.Enabled && up >= minBytes && (ratio >= m.pcdn.RatioThreshold || down == 0)
	var alertEvt *model.Event
	if active && !m.pcdnActive {
		m.pcdnActive = true
		if m.alert != nil {
			alertEvt = &model.Event{
				Type: model.EventPCDN, Title: "异常上传预警",
				Message: fmt.Sprintf("最近 %d 分钟上传 %.1f MiB，上下行比 %.2f", m.pcdn.WindowMinutes, float64(up)/(1024*1024), ratio),
				Data:    map[string]string{"ratio": fmt.Sprintf("%.2f", ratio), "upload_mib": fmt.Sprintf("%.0f", float64(up)/(1024*1024))},
				Time:    now,
			}
		}
	} else if m.pcdnActive && ratio < m.pcdn.RatioThreshold*0.6 {
		m.pcdnActive = false
	}
	return model.WANStatus{
		Iface: m.wanIface, RxBps: rxBps, TxBps: txBps,
		RxBytesTotal: nc.Rx, TxBytesTotal: nc.Tx,
		DailyRxBytes: m.dailyRx, DailyTxBytes: m.dailyTx,
		Ratio: ratio, PCDNAlert: m.pcdnActive,
		PCDNWindowMin: m.pcdn.WindowMinutes, PCDNThreshold: m.pcdn.RatioThreshold,
		PCDNMinUploadM: m.pcdn.MinUploadMiB, Conntrack: m.conntrack, UpdatedAt: now,
	}, alertEvt
}

func (m *Monitor) windowTotalsLocked(now time.Time) (up, down uint64) {
	cutoff := now.Add(-time.Duration(m.pcdn.WindowMinutes) * time.Minute)
	m.buckets.ForEach(func(b model.TrafficBucket) {
		if !b.Time.Before(cutoff) {
			up += b.TxBytes
			down += b.RxBytes
		}
	})
	up += m.curTx
	down += m.curRx
	return
}

// WAN returns the latest derived WAN status.
func (m *Monitor) WAN() model.WANStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastStatus
}

// Snapshot returns WAN + the latest live sample.
func (m *Monitor) Snapshot() (model.WANStatus, model.TrafficSample) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ss := m.samples.Tail(1)
	var s model.TrafficSample
	if len(ss) == 1 {
		s = ss[0]
	}
	return m.lastStatus, s
}

// Live returns up to n live 2 s samples.
func (m *Monitor) Live(n int) []model.TrafficSample {
	return m.samples.Tail(n)
}

// History returns the 24 h 1-minute buckets.
func (m *Monitor) History() []model.TrafficBucket {
	m.mu.Lock()
	out := m.buckets.Snapshot()
	if m.curSeconds > 0 {
		out = append(out, m.currentBucket())
	}
	m.mu.Unlock()
	if len(out) > 1440 {
		out = out[len(out)-1440:]
	}
	return out
}

// Memory returns the latest MemTotal/MemAvailable.
func (m *Monitor) Memory() (total, avail uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.memTotal, m.memAvail
}

// FFE returns the last /proc/zte/sys/ffe/ffeinfo snapshot.
func (m *Monitor) FFE() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.ffe))
	for k, v := range m.ffe {
		out[k] = v
	}
	return out
}

// EstimateDevices apportions WAN throughput by conntrack connection share.
// This is explicitly an estimate (the kernel exposes no per-MAC byte counter
// without a forbidden -m comment / per-device accounting chain).
func (m *Monitor) EstimateDevices(devices []model.Device) []model.Device {
	m.mu.Lock()
	perIP := m.fallbackPerIP
	up := m.lastStatus.TxBps
	down := m.lastStatus.RxBps
	dailyRx := m.lastStatus.DailyRxBytes
	dailyTx := m.lastStatus.DailyTxBytes
	m.mu.Unlock()
	if perIP == nil && len(devices) > 0 {
		_, perIP = m.readConntrackTable()
	}
	total := 0
	for _, n := range perIP {
		total += n
	}
	out := make([]model.Device, 0, len(devices))
	for _, d := range devices {
		d.ConnCount = perIP[d.IP]
		d.RxBpsEst, d.TxBpsEst = 0, 0
		d.RxBytesEst, d.TxBytesEst = 0, 0
		if total > 0 && d.ConnCount > 0 {
			share := float64(d.ConnCount) / float64(total)
			d.RxBpsEst = int64(float64(down) * share)
			d.TxBpsEst = int64(float64(up) * share)
			d.RxBytesEst = uint64(float64(dailyRx) * share)
			d.TxBytesEst = uint64(float64(dailyTx) * share)
		}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

// ParseNetDev parses /proc/net/dev.
func ParseNetDev(b []byte) map[string]netCounters {
	out := map[string]netCounters{}
	for line := range bytes.Lines(b) {
		iface, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		var nc netCounters
		index := 0
		for field := range bytes.FieldsSeq(rest) {
			if index == 0 {
				nc.Rx, _ = strconv.ParseUint(string(field), 10, 64)
			} else if index == 8 {
				nc.Tx, _ = strconv.ParseUint(string(field), 10, 64)
				out[string(bytes.TrimSpace(iface))] = nc
				break
			}
			index++
		}
	}
	return out
}

// ParseMeminfo returns MemTotal and MemAvailable in bytes.
func ParseMeminfo(b []byte) (total, avail uint64) {
	for line := range bytes.Lines(b) {
		name, rest, ok := bytes.Cut(line, []byte(":"))
		if !ok || (string(name) != "MemTotal" && string(name) != "MemAvailable") {
			continue
		}
		for field := range bytes.FieldsSeq(rest) {
			n, _ := strconv.ParseUint(string(field), 10, 64)
			if string(name) == "MemTotal" {
				total = n * 1024
			} else {
				avail = n * 1024
			}
			break
		}
		if total != 0 && avail != 0 {
			break
		}
	}
	return
}

// ParseCPUStat returns aggregate non-idle deltas from the first cpu line.
func ParseCPUStat(b []byte) (cpuTimes, bool) {
	for line := range bytes.Lines(b) {
		rest, ok := bytes.CutPrefix(line, []byte("cpu "))
		if !ok {
			continue
		}
		var times cpuTimes
		fields := 0
		for x := range bytes.FieldsSeq(rest) {
			n, _ := strconv.ParseUint(string(x), 10, 64)
			times.total += n
			if fields == 3 || fields == 4 {
				times.idle += n
			}
			fields++
		}
		if fields < 4 {
			return cpuTimes{}, false
		}
		return times, true
	}
	return cpuTimes{}, false
}

// ParseConntrack counts entries and connections by original source address.
func ParseConntrack(b []byte) (int, map[string]int) {
	return scanConntrack(bytes.NewReader(b))
}

func scanConntrack(r io.Reader) (int, map[string]int) {
	// Scanner reuses its buffer. Only allocate a stable key for a new source.
	sources := make(map[string]*int, 32)
	count := 0
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		count++
		for f := range bytes.FieldsSeq(line) {
			if ip, ok := bytes.CutPrefix(f, []byte("src=")); ok {
				counter := sources[string(ip)]
				if counter == nil {
					counter = new(int)
					sources[string(ip)] = counter
				}
				*counter++
				break
			}
		}
	}
	if sc.Err() != nil {
		return 0, nil
	}
	perIP := make(map[string]int, len(sources))
	for ip, counter := range sources {
		perIP[ip] = *counter
	}
	return count, perIP
}
