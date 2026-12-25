// Package app wires every subsystem into a running zteplus daemon and
// implements server.Backend.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/dataplane"
	"zteplus/internal/dnsguard"
	"zteplus/internal/hwprofile"
	"zteplus/internal/model"
	"zteplus/internal/platform"
	"zteplus/internal/rpkghost"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/stocktune"
	"zteplus/internal/timeline"
	"zteplus/internal/util"
	"zteplus/internal/wifi"
)

// Options are the daemon launch parameters.
type Options struct {
	DataDir        string
	ConfigPath     string
	RuntimeDir     string
	PanelDir       string
	Listen         string
	Logger         *log.Logger
	Platform       platform.Adapter
	Hardware       *hwprofile.Profile
	BuiltinBoxPath string
	BuiltinApplets []string

	// Plane overrides the iptables engine.  Production leaves it nil; tests
	// inject a fake so no real kernel is touched.
	Plane Plane
	// PluginDecompressor overrides payload.xz extraction (tests).
	PluginDecompressor Decompressor
	// PluginDir/PluginConfigDir override the on-flash plugin locations.  They
	// exist so unit tests never share the real flash tree.
	PluginDir       string
	PluginConfigDir string
	// BinDir overrides <DataDir>/bin for self-update tests.
	BinDir string
	// UpdateDecompressor overrides self-update .xz extraction (tests).
	UpdateDecompressor Decompressor
	// UpdateHTTPClient/UpdateURLValidator are test hooks for HTTPS fetching.
	// Production leaves them nil and uses the SSRF-guarded feed transport.
	UpdateHTTPClient        *http.Client
	UpdateURLValidator      func(string) error
	UpdateConfirmDelay      time.Duration
	UpdatePreviewTTL        time.Duration
	UpdateSelfExecutable    func() (string, error)
	UpdateHealthCheck       func(context.Context) error
	UpdateCheckInitialDelay time.Duration
	UpdateCheckInterval     time.Duration
	FreeSpace               func(string) (int64, error)
	RuntimeFreeSpace        func(string) (int64, error)

	// NoClockWrite disables the startup clock guard entirely.  Production
	// leaves it false; the live tmpfs smoke test sets it so no experiment can
	// ever move the router clock.
	NoClockWrite bool

	// DNSAutoProbe* are test seams for periodic auto-probing.  Production leaves
	// them nil/zero.
	DNSAutoProbeInitialDelay time.Duration
	DNSAutoProbeTick         time.Duration
	DNSProbeFunc             func(context.Context, []dnsguard.ProbeTarget, dnsguard.ProbeOptions) []dnsguard.ProbeResult

	// ClockSync overrides the forward-only manual clock sync (tests).  It must
	// never move the system clock backward.
	ClockSync func(context.Context) clock.StartupResult
	// Now overrides the wall clock used by the doctor and diagnostics.
	Now func() time.Time
	// Doctor seams keep the one-click doctor 100% offline in unit tests.
	DoctorDial func(context.Context, string, time.Duration) error
	DoctorDNS  func(context.Context) ([]string, error)
	// StockTune overrides the stock system telemetry/tuning engine (tests).
	StockTune *stocktune.Engine
}

// GuardPlane is the subset SecGuard needs.  It is a separate interface so the
// test plane can be a pure fake.
type GuardPlane interface {
	EnsureSecGuard(ctx context.Context) error
	Check(ctx context.Context) dataplane.CheckResult
}

// Plane is the dataplane contract used by the daemon.  *dataplane.Manager
// implements it; tests provide an in-memory fake.
type Plane interface {
	GuardPlane
	VerifyEngine(ctx context.Context) error
	Apply(ctx context.Context, mode model.Mode, policy dataplane.Policy) error
	Bypass(ctx context.Context) error
	Reconcile(ctx context.Context) error
	Snapshot() dataplane.Snapshot
	Mode() model.Mode
}

// App is the production daemon.
type App struct {
	pluginIP       netip.Addr
	events         timeline.Log
	automation     automationState
	opts           Options
	plat           platform.Adapter
	builtinBoxPath string
	builtinApplets []string
	usbProbe       usbProbeCacheEntry
	log            *log.Logger
	store          *config.Store
	dp             Plane
	dns            *dnsguard.Server
	devs           *stewards.DeviceRegistry
	mon            *stewards.Monitor
	links          stewards.LinkMeter
	vendor         *stewards.VendorOrch
	notify         *stewards.Center
	sec            *stewards.SecGuard
	wol            *stewards.WOLPro
	ip6            *stewards.IPv6Guard
	sidestore      *stewards.SideStoreReflector
	pluginHost     pluginHost
	stock          *stocktune.Engine

	hwMu        sync.Mutex
	hwRefreshMu sync.Mutex // prevents concurrent 2s subprocess probes without blocking hwMu readers
	hw          hwprofile.Profile
	hwLimits    hwprofile.TierLimits // immutable after New(); lock-free reads from dns/snapshots
	hwRefreshed time.Time
	wifiDrv     wifi.Driver

	started     time.Time
	clockMu     sync.Mutex
	clockRes    clock.StartupResult
	alerts      *util.Ring[model.Alert]
	alertReady  chan struct{}
	deviceReads chan struct{}

	// modeMu serialises every operation that changes capture/DNS state.
	// Lock hierarchy: snapMu -> feedMu -> pluginHost.mu -> m.mu -> modeMu -> dnsSyncMu -> leaf locks.
	// Code holding dnsSyncMu must never acquire modeMu. Code holding modeMu
	// must never acquire pluginHost.mu or m.mu.
	modeMu       sync.Mutex
	dnsSyncMu    sync.Mutex
	pauseMu      sync.RWMutex
	temporary    map[string]time.Time
	accessDirty  bool // protected by modeMu; true when ZTEPLUS_PAUSED may be out of sync
	ip6Mu        sync.Mutex
	manualMu     sync.Mutex
	safeMode     atomic.Bool
	adblockErrMu sync.RWMutex
	adblockLast  string

	feeds                       [2]feed // slot 1 holds primary adblock feed
	ads                         adStore
	adsMetaMu                   sync.RWMutex
	lastAdBlock                 int
	lastAdAllow                 int
	lastAdDataBytes             int
	adProgress                  string
	extraAds                    [server.MaxAdLists - 1]feed
	restoreToken, restoreDigest string
	restoreExpiry               time.Time
	restorePending              bool
	restorePendingFlag          atomic.Bool
	pendingRecipesGen           uint64     // protected by pendingRecipesMu in backup_recipes.go
	snapMu                      sync.Mutex // serialize snapshot index/file writes and restores
	lastSnapTime                time.Time
	feedMu                      sync.Mutex // serialize validation, aggregate limits and publication
	storageMu                   sync.Mutex
	storageExpires              time.Time
	installedBytes              int64
	health                      healthMonitor

	teleMu     sync.Mutex
	teleSubs   map[chan model.TrafficSample]struct{}
	hostEvents struct {
		mu                 sync.Mutex
		primedDevs         bool
		onlineByMAC        map[string]bool
		primedWAN          bool
		lastWANIface       string
		lastWANUp          bool
		lastPublishedUSBID string
		wanLinkProbe       func(iface string) bool
	}

	binDir   string
	freeFunc func(string) (int64, error)

	// Shared scratch peaks. Never block waiting for this lock: a slow
	// upload can own it before entering the plugin lifecycle lock.
	packageWork        sync.Mutex
	updateOpMu         sync.Mutex
	updateMu           sync.Mutex
	updatePending      *updatePending
	updatePendingFlag  atomic.Bool
	updateLastCheck    *server.UpdateCheck
	updateLastCheckErr string
	updateCheckGen     uint64
	updateCheckCancel  context.CancelFunc
	updateHealthCheck  func(context.Context) error
	updateRestartHook  func()
	updateStopHook     func()

	dpEngineFailed atomic.Bool
	dpEngineErrMu  sync.RWMutex
	dpEngineErr    string

	// dnsAutoOpMu serializes periodic DNS auto-probe cycles (TryLock prevents
	// overlapping runs); dnsAutoMu guards fast in-memory status reads.
	dnsAutoOpMu    sync.Mutex
	dnsAutoMu      sync.Mutex
	dnsAutoState   dnsAutoProbeState
	dnsAutoNext    time.Time
	dnsAutoRunning bool

	authHookMu  sync.RWMutex
	onAuthReset func()

	aiMu           sync.Mutex
	aiAudit        *util.Ring[server.AIAuditEvent]
	aiTotalCalls   int64
	aiWriteCalls   int64
	aiLastUsedAt   string
	aiLastClientIP string

	live      atomic.Bool
	closeOnce sync.Once
}

// New constructs the daemon.  It performs no network or kernel mutation.
func New(opts Options) (*App, error) {
	if opts.Logger == nil {
		opts.Logger = log.New(log.Writer(), "zteplus ", log.LstdFlags)
	}
	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		dataDir = strings.TrimSpace(os.Getenv(config.EnvDataDir))
	}
	var plat platform.Adapter
	if opts.Platform != nil {
		plat = opts.Platform
	} else if opts.Plane != nil {
		// Offline unit tests inject a fake Plane: preserve the BE5100 baseline.
		plat = platform.ZTEAdapter{}
	} else {
		plat = platform.Resolve(context.Background(), nil)
	}
	_, isMiWiFiPlat := plat.(platform.MiWiFiAdapter)
	miWiFi := isMiWiFiPlat || (opts.Hardware != nil && opts.Hardware.IsMiWiFi())
	store, err := (config.FileOptions{DataDir: dataDir, ExplicitPlatform: miWiFi}).Open(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	cfg := store.Get()
	if dataDir != "" {
		dataDir = filepath.Clean(dataDir)
	}
	if opts.RuntimeDir != "" || opts.Listen != "" || opts.PanelDir != "" ||
		opts.PluginDir != "" || opts.PluginConfigDir != "" || dataDir != "" {
		// Launch overrides are persisted so the runtime layout, the API view
		// and the restart path all agree on one source of truth.  Skip the
		// write entirely when the flags already match (no needless flash write).
		changed := opts.RuntimeDir != "" && opts.RuntimeDir != cfg.RuntimeDir ||
			opts.Listen != "" && opts.Listen != cfg.Listen ||
			opts.PanelDir != "" && opts.PanelDir != cfg.PanelDir ||
			opts.PluginDir != "" && opts.PluginDir != cfg.Plugins.Dir ||
			opts.PluginConfigDir != "" && opts.PluginConfigDir != cfg.Plugins.ConfigDir ||
			dataDir != "" && dataDir != cfg.DataDir
		if changed {
			if err := store.Update(func(c *config.Config) error {
				if dataDir != "" {
					c.DataDir = dataDir
				}
				if opts.RuntimeDir != "" {
					c.RuntimeDir = opts.RuntimeDir
				}
				if opts.Listen != "" {
					c.Listen = opts.Listen
				}
				if opts.PanelDir != "" {
					c.PanelDir = opts.PanelDir
				}
				if opts.PluginDir != "" {
					c.Plugins.Dir = opts.PluginDir
				}
				if opts.PluginConfigDir != "" {
					c.Plugins.ConfigDir = opts.PluginConfigDir
				}
				return nil
			}); err != nil {
				return nil, err
			}
			cfg = store.Get()
		}
	}
	binDir := opts.BinDir
	if binDir == "" {
		if cfg.Plugins.Dir != "" {
			binDir = filepath.Join(filepath.Dir(cfg.Plugins.Dir), "bin")
		} else {
			binDir = config.BinDirForDataDir(cfg.EffectiveDataDir())
		}
	}
	for _, d := range []string{
		cfg.RuntimeDir, filepath.Join(cfg.RuntimeDir, "bin"),
		filepath.Join(cfg.RuntimeDir, "logs"), filepath.Join(cfg.RuntimeDir, "rules"),
		filepath.Join(cfg.RuntimeDir, "tmp"), binDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}

	a := &App{
		opts:           opts,
		plat:           plat,
		builtinBoxPath: strings.TrimSpace(opts.BuiltinBoxPath),
		log:            opts.Logger,
		store:          store,
		alerts:         util.NewRing[model.Alert](50),
		aiAudit:        util.NewRing[server.AIAuditEvent](50),
		alertReady:     make(chan struct{}, 1),
		deviceReads:    make(chan struct{}, 1),
		teleSubs:       map[chan model.TrafficSample]struct{}{},
		started:        time.Now(),
		binDir:         binDir,
		freeFunc:       util.FreeSpace,
	}
	if len(opts.BuiltinApplets) > 0 {
		names := slices.Clone(opts.BuiltinApplets)
		sort.Strings(names)
		a.builtinApplets = names
	}
	if opts.FreeSpace != nil {
		a.freeFunc = opts.FreeSpace
	}
	if opts.Hardware != nil {
		a.hw = *opts.Hardware
		a.hw.Ports = slices.Clone(a.hw.Ports)
		a.hw.Radios = slices.Clone(a.hw.Radios)
		a.hw.Capabilities = slices.Clone(a.hw.Capabilities)
		if a.hw.Limits.PluginMemoryCapMB == 0 {
			a.hw.Limits = hwprofile.LimitsForTier(a.hw.Tier)
		}
	} else if opts.Plane != nil {
		// Offline unit tests inject a fake Plane: never probe the developer/CI
		// host's /proc/meminfo so Linux CI runners match the BE5100 baseline.
		a.hw = hwprofile.Profile{
			Tier:         hwprofile.TierStandard,
			ConntrackMax: 20000,
			FFEMaxFlows:  40000,
			WiFiVendor:   "generic",
			Capabilities: []string{},
			Limits:       hwprofile.LimitsForTier(hwprofile.TierStandard),
		}
	} else {
		a.hw = a.plat.ProbeHardware(context.Background(), nil, nil)
	}
	if a.hw.Capabilities == nil {
		a.hw.Capabilities = []string{}
	}
	miWiFi = miWiFi || a.hw.IsMiWiFi()
	wifiDriverVendor := a.hw.WiFiVendor
	if miWiFi {
		wifiDriverVendor = "miwifi"
	}
	a.wifiDrv = wifi.NewDriver(wifiDriverVendor, commandRunner{})
	a.links.SetWiFiVendor(wifiDriverVendor)
	plugCapMB := a.hw.EffectivePluginMemoryCapMB(cfg.Plugins.MemoryCapMB)
	a.hw.Limits.PluginMemoryCapMB = plugCapMB
	a.hwLimits = a.hw.EffectiveLimits()
	a.sweepStaleUpdateStagingFiles(cfg.RuntimeDir)
	if st, exists, err := a.readUpdateState(); err != nil {
		a.pluginHost.bootFailed.Store(true)
		a.pluginWarning("升级状态不可读，插件未启动。请在工具箱检查升级记录。")
	} else if exists {
		a.updatePendingFlag.Store(st.Pending)
		a.pluginHost.waitForConfirm = st.Pending
	}
	if err := a.recoverRestore(); err != nil {
		return nil, err
	}
	bindAddr := cfg.Dataplane.EffectiveBindAddress()
	realDNSPort := cfg.DNS.EffectiveRealDNSPort()
	if opts.Plane != nil {
		a.dp = opts.Plane
	} else {
		a.dp = dataplane.New(dataplane.ExecRunner{}, dataplane.ProcSysctl{}, dataplane.Options{
			PluginRedirectFailed: func(id string) {
				if a.dns != nil {
					a.dns.DetachPluginDNS(id)
				}
			},
			BrIface:                  cfg.Dataplane.BrIface,
			WanIface:                 cfg.Dataplane.WanIface,
			LanCIDR:                  cfg.Dataplane.LanCIDR,
			FwMark:                   cfg.Dataplane.FwMark,
			RouteTable:               cfg.Dataplane.RouteTable,
			RulePref:                 cfg.Dataplane.RulePref,
			DNSRealPort:              realDNSPort,
			ConsolePort:              consolePort(cfg.Listen),
			UUDPorts:                 cfg.Dataplane.UUDPorts,
			AntiDOT:                  cfg.Dataplane.AntiDOT,
			QuicReject:               cfg.Dataplane.QuicReject,
			DefaultRole:              cfg.Dataplane.DefaultRole,
			DisableDefaultStockPorts: miWiFi,
			StateFile:                filepath.Join(cfg.RuntimeDir, "ipforward-owned"),
			Alert: func(msg string) {
				a.raiseAlert(model.Alert{ID: "dataplane-" + strconv.FormatInt(time.Now().UnixNano(), 10), Level: "warn", Code: "dataplane", Message: msg})
			},
		})
	}
	filtering := cfg.Adblock.Enabled
	bootResolver := resolverConfigFor(cfg)
	if bootResolver != nil {
		bootResolver.CacheSize = a.clampDNSCacheSize(bootResolver.CacheSize)
		bootResolver.CacheMaxBytes = a.hwLimits.DNSCacheMaxBytes
	}
	a.pluginIP, _ = netip.ParseAddr(resolveStockRouterIP(cfg.Dataplane.BrIface, bindAddr, cfg.Dataplane.LanCIDR))
	a.dns = dnsguard.New(dnsguard.Config{
		PluginHost: func(id string) netip.Addr {
			if m := a.pluginHost.signed.Load(); m != nil && !a.pluginHost.closing.Load() && m.AdminHost(id) {
				return a.pluginIP
			}
			return netip.Addr{}
		},
		Listen:         "0.0.0.0:" + strconv.Itoa(realDNSPort),
		UpstreamListen: "127.0.0.1:0",
		Upstream:       stockDNS(firstNonEmpty(cfg.Adblock.Upstream, "127.0.0.1:53"), bindAddr),
		BlockMode:      cfg.Adblock.BlockMode,
		Filtering:      &filtering,
		Lists:          cfg.Adblock.Lists,
		Whitelist:      cfg.Adblock.Whitelist,
		Blacklist:      cfg.Adblock.Blacklist,
		RingSize:       cfg.Adblock.RingSize,
		CAFile:         filepath.Join(filepath.Dir(store.Path()), "ca-certificates.crt"),
		Resolver:       bootResolver,
	})
	a.applyDNSHosts(cfg)
	a.devs = stewards.NewDeviceRegistry("/proc/net/arp", "/tmp/dhcp.leases", cfg.Devices, time.Now)
	a.devs.SetLANBridge(cfg.Dataplane.BrIface)
	a.devs.SetLANCIDR(cfg.Dataplane.LanCIDR)
	var stockRunner stewards.CommandRunner
	if !miWiFi {
		stockRunner = commandRunner{}
	}
	a.devs.SetCommandRunner(stockRunner)
	a.mon = stewards.NewMonitor(stewards.OSProcReader{}, cfg.Dataplane.WanIface, time.Now, func(e model.Event) {
		a.notifyEvent(e)
		a.raiseAlert(model.Alert{ID: "pcdn", Level: "warn", Code: "pcdn_ratio", Message: e.Message})
	})
	a.mon.SetLANBridge(cfg.Dataplane.BrIface)
	if miWiFi && opts.Plane == nil {
		a.mon.SetWANCounters(miWiFiWANCounters(commandRunner{}))
	}
	a.mon.SetPCDN(stewards.PCDNConfig{
		Enabled: cfg.PCDN.Enabled, RatioThreshold: cfg.PCDN.RatioThreshold,
		MinUploadMiB: cfg.PCDN.MinUploadMiB, WindowMinutes: cfg.PCDN.WindowMinutes,
	})
	a.vendor = stewards.NewVendorOrch("/proc", cfg.Dataplane.UUDPorts)
	a.notify = stewards.NewCenter(
		cfg.Notifications,
		notifyHTTPClientWithGuard(
			filepath.Join(filepath.Dir(store.Path()), "ca-certificates.crt"),
			bindAddr,
			consolePort(cfg.Listen), 9090, 9099, 8085, 8086,
		),
		stewards.DefaultEndpoints(),
		time.Now,
	)
	a.sec = stewards.NewSecGuard(a.dp, stockRunner, cfg.Dataplane.LanCIDR, time.Now)
	if miWiFi && opts.Plane == nil {
		a.sec.SetMiWiFiOTAPath("/etc/config/otapred")
	}
	a.wol = stewards.NewWOLPro(nil)
	_ = a.wol.SetDefaultBroadcast(cfg.Dataplane.LanCIDR)
	a.ip6 = stewards.NewIPv6Guard(dataplane.ExecRunner{})
	a.sidestore = stewards.NewSideStoreReflector(dataplane.ExecRunner{}, cfg.Dataplane.BrIface)
	a.initPluginHost()
	if opts.StockTune != nil {
		a.stock = opts.StockTune
	} else if !miWiFi && (a.plat == nil || a.plat.SupportsStockTuning()) {
		stOpts := stocktune.Options{
			ConfigDir:       filepath.Dir(store.Path()),
			RouterIP:        resolveStockRouterIP(cfg.Dataplane.BrIface, bindAddr, cfg.Dataplane.LanCIDR),
			LanCIDR:         cfg.Dataplane.LanCIDR,
			Hardware:        a.hw,
			FlashFloorBytes: cfg.Plugins.FlashFloorBytes,
			FreeSpace:       a.freeFunc,
			Cmd:             commandRunner{},
			OnAutoRollback: func(tx stocktune.PendingTx, reason string) {
				a.raiseAlert(model.Alert{
					ID:      fmt.Sprintf("stocktune-rb-%d", time.Now().UnixNano()),
					Level:   "warn",
					Code:    "stock_tuning_auto_rollback",
					Message: fmt.Sprintf("[StockTune] %s：%s", reason, tx.Summary),
					Time:    a.now(),
				})
				a.log.Printf("[StockTune] auto_rollback tx=%s domain=%s reason=%s", tx.ID, tx.Domain, reason)
			},
		}
		if opts.Plane != nil {
			// Offline unit tests inject a fake Plane: never touch host /proc or sendcmd.
			stOpts.SkipProbe = true
		}
		a.stock = stocktune.NewEngine(stOpts)
	}
	return a, nil
}

const errDPEngineFailedMsg = "iptables 引擎校验失败，已禁止写入数据面规则，仅保留控制台诊断"

func (a *App) setDPEngineFailed(err error) {
	if err == nil {
		a.dpEngineErrMu.Lock()
		a.dpEngineErr = ""
		a.dpEngineErrMu.Unlock()
		a.dpEngineFailed.Store(false)
		return
	}
	a.dpEngineErrMu.Lock()
	a.dpEngineErr = err.Error()
	a.dpEngineErrMu.Unlock()
	a.dpEngineFailed.Store(true)
}

func (a *App) dpEngineBlockedErr() error {
	if !a.dpEngineFailed.Load() {
		if checker, ok := a.dp.(interface{ EngineFailed() bool }); !ok || !checker.EngineFailed() {
			return nil
		}
	}
	a.dpEngineErrMu.RLock()
	detail := a.dpEngineErr
	a.dpEngineErrMu.RUnlock()
	if detail != "" {
		return fmt.Errorf("%s: %s", errDPEngineFailedMsg, detail)
	}
	return errors.New(errDPEngineFailedMsg)
}

func (a *App) dpBlocked() bool {
	return a.dpEngineBlockedErr() != nil
}

// Start brings the daemon up in the mandated order.
func (a *App) Start(ctx context.Context) (outcomeErr error) {
	defer func() { a.recordOutcome("system.start", outcomeErr) }()
	a.live.Store(true)
	cfg := a.store.Get()
	a.sweepStaleUpdateStagingFiles(cfg.RuntimeDir)
	// 1. Clock guard first: never start TLS-dependent work on a 1970 clock.
	a.setClockResult(a.clockStartup(ctx))
	// 2. Verify the iptables generation before touching anything.
	if err := a.dp.VerifyEngine(ctx); err != nil {
		a.setDPEngineFailed(err)
		a.log.Printf("dataplane: %v (keeping router in stock bypass mode)", err)
		a.raiseAlert(model.Alert{ID: "iptables", Level: "error", Code: "iptables_unsupported", Message: a.dpEngineBlockedErr().Error()})
	} else {
		a.setDPEngineFailed(nil)
	}
	dpBlocked := a.dpBlocked()
	// 3. SEC_GUARD is always installed when the iptables engine is verified.
	if !dpBlocked {
		if err := a.dp.EnsureSecGuard(ctx); err != nil {
			a.log.Printf("sec-guard: %v", err)
			a.pluginWarning("安全规则初始化失败，插件未启动。请检查设备防火墙状态。")
			a.pluginHost.bootFailed.Store(true)
		}
		// 4. Local DNS listeners (:1054 real-IP resolver and :1055 Smart filter when needed).
		a.modeMu.Lock()
		_ = a.prepareLocalDNSListenersLocked(ctx, cfg, false)
		a.modeMu.Unlock()
	}
	// 5. Discover clients for the first telemetry sample.
	devs := a.discoverDevices()
	// Prime the first telemetry sample immediately so /status reports WAN and
	// estimated device rates without waiting for the background ticker.
	a.mon.Tick()
	a.publishWANEvent(a.mon.WAN())
	a.applyDeviceTraffic(devs, true)
	if !dpBlocked {
		a.syncAccess(ctx, true)

		// Reapply persisted IPv6 suffix allow rules (ip6tables is empty after boot).
		if len(cfg.IPv6) > 0 {
			if err := a.ip6.Apply(ctx, cfg.IPv6); err != nil {
				a.log.Printf("ipv6 guard: %v", err)
			}
		}
	}
	if cfg.SideStore.Enabled && a.sidestore != nil {
		if dpBlocked {
			a.log.Printf("sidestore: skipped start (%v)", a.dpEngineBlockedErr())
		} else if err := a.sidestore.Start(ctx); err != nil {
			a.log.Printf("sidestore: %v", err)
		}
	}
	a.restoreFeeds(cfg)

	// 6. Converge standalone DNS listener & dataplane bypass (flush any legacy chains).
	if !dpBlocked {
		a.modeMu.Lock()
		if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
			a.log.Printf("standalone dns: %v", err)
			a.pluginWarning("本地 DNS 初始化失败，插件未启动。请检查 DNS 监听和网络接管。")
			a.pluginHost.bootFailed.Store(true)
		}
		a.modeMu.Unlock()
		_ = a.sec.CheckCached(ctx, 60*time.Second)
	}

	// 7. Background loops.
	go a.automationLoop(ctx)
	go a.monitorLoop(ctx)
	go a.deviceLoop(ctx)
	go a.feedLoop(ctx)
	go a.reconcileLoop(ctx)
	go a.notifyLoop(ctx)
	// Plugin activation runs separately, after the control socket and HTTP
	// console are up. The core trial never depends on extension health.
	a.maybeStartUpdateConfirm(ctx)
	a.maybeStartUpdateCheck(ctx)
	a.maybeStartDNSAutoProbe(ctx)
	return nil
}

// clockStartup applies the production forward-only guard unless the caller
// explicitly selected the read-only smoke-test mode.
func (a *App) clockStartup(ctx context.Context) clock.StartupResult {
	if a.opts.NoClockWrite {
		now := time.Now()
		return clock.StartupResult{Before: now, After: now, Epoch: clock.BuildEpoch()}
	}
	g := clock.New(nil)
	res := g.CheckStartup(ctx)
	if res.Error != "" {
		a.log.Printf("clock guard: %s", res.Error)
	}
	return res
}

// Close tears everything down in reverse order, always returning to stock.
func (a *App) Close(ctx context.Context) error {
	var first error
	a.closeOnce.Do(func() {
		a.pluginHost.closing.Store(true)
		// Wait briefly for any in-flight control-plane flash update to finish
		// before tearing down or syscall.Exec relaunching.
		waitUpdateOp := func() bool {
			if a.updateOpMu.TryLock() {
				return true
			}
			waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			tk := time.NewTicker(20 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-waitCtx.Done():
					return false
				case <-tk.C:
					if a.updateOpMu.TryLock() {
						return true
					}
				}
			}
		}
		if waitUpdateOp() {
			defer a.updateOpMu.Unlock()
		}
		a.clearPendingUpdate()
		a.updateMu.Lock()
		a.updateCheckGen++
		if a.updateCheckCancel != nil {
			a.updateCheckCancel()
			a.updateCheckCancel = nil
		}
		a.updateMu.Unlock()
		if a.stock != nil {
			a.stock.Close()
		}
		a.pluginHost.mu.Lock()
		if m := a.pluginHost.signed.Load(); m != nil {
			if err := m.StopAll(ctx); err != nil && first == nil {
				first = err
			}
			_ = m.Close()
		}
		a.pluginHost.mu.Unlock()
		if a.sidestore != nil && !a.dpBlocked() {
			_ = a.sidestore.Stop(ctx)
		}
		a.modeMu.Lock()
		if !a.dpBlocked() {
			if p, ok := a.dp.(accessPlane); ok && (a.accessDirty || len(pausedDevices(a.store.Get())) > 0 || len(a.temporary) > 0) {
				_ = p.SyncAccess(ctx, nil)
			}
		}
		a.modeMu.Unlock()
		_ = a.dns.Close()
		a.mon.Flush()
		if !a.dpEngineFailed.Load() {
			if err := a.dp.Bypass(ctx); err != nil && first == nil {
				first = err
			}
		}
	})
	return first
}

// SecGuard exposes the security steward for the daemon's 30 s loop.
func (a *App) SecGuard() *stewards.SecGuard { return a.sec }

// SideStore implements server.Backend.
func (a *App) SideStore() stewards.SideStoreStatus {
	if a.sidestore == nil {
		return stewards.SideStoreStatus{Iface: stewards.SideStoreIface, TargetIP: stewards.SideStorePeerIP}
	}
	st := a.sidestore.Status()
	st.Enabled = a.store.Get().SideStore.Enabled
	return st
}

// SetSideStore implements server.Backend.
func (a *App) SetSideStore(ctx context.Context, enabled bool) (stewards.SideStoreStatus, error) {
	if a.sidestore == nil {
		return stewards.SideStoreStatus{}, errors.New("SideStore 局域网续签未初始化")
	}
	if enabled {
		if err := a.dpEngineBlockedErr(); err != nil {
			return a.SideStore(), err
		}
		if err := a.sidestore.Start(ctx); err != nil {
			return a.SideStore(), err
		}
	} else if !a.dpBlocked() {
		if err := a.sidestore.Stop(ctx); err != nil {
			return a.SideStore(), err
		}
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.SideStore.Enabled = enabled
		return nil
	}); err != nil {
		return a.SideStore(), err
	}
	return a.SideStore(), nil
}

// Dataplane exposes the dataplane manager for diagnostics.
func (a *App) Dataplane() Plane { return a.dp }

// ClockResult exposes the startup clock decision.
func (a *App) ClockResult() clock.StartupResult {
	a.clockMu.Lock()
	defer a.clockMu.Unlock()
	return a.clockRes
}

func (a *App) setClockResult(res clock.StartupResult) {
	a.clockMu.Lock()
	a.clockRes = res
	a.clockMu.Unlock()
}

// Store exposes the config store.
func (a *App) Store() *config.Store { return a.store }

// BuiltinApplets returns a sorted copy of built-in multi-call applets compiled
// into this host binary.
func (a *App) BuiltinApplets() []string {
	if len(a.builtinApplets) == 0 {
		return nil
	}
	out := slices.Clone(a.builtinApplets)
	sort.Strings(out)
	return out
}

// buildResolverConfig turns the persisted DNS block into the :1054 real-IP
// engine contract.  Only domestic upstreams belong on the direct :1054 path;
// stockAddr is the factory resolver used as the last resort when StockFallback is on.
func buildResolverConfig(cfg config.Config, stockAddr string) dnsguard.ResolverConfig {
	d := cfg.DNS
	rc := dnsguard.ResolverConfig{
		Strategy:      d.Strategy,
		StockFallback: d.StockFallback,
		CacheEnabled:  d.CacheEnabled,
		CacheSize:     d.CacheSize,
		MinTTL:        d.MinTTL,
		MaxTTL:        d.MaxTTL,
	}
	for _, u := range d.EnabledUpstreams() {
		if u.Address == "stock" || u.Role != "domestic" {
			continue
		}
		rc.Upstreams = append(rc.Upstreams, dnsguard.ResolverUpstream{
			ID: u.ID, Name: u.Name, Address: u.Address, Role: u.Role,
		})
	}
	if d.StockFallback {
		rc.StockAddress = stockAddr
	}
	return rc
}

// resolverConfigFor builds the boot-time optimiser config.  It returns nil when
// there is no usable upstream at all, keeping the legacy single-upstream path.
func resolverConfigFor(cfg config.Config) *dnsguard.ResolverConfig {
	rc := buildResolverConfig(cfg, stockDNS(firstNonEmpty(cfg.Adblock.Upstream, "127.0.0.1:53"), cfg.Dataplane.EffectiveBindAddress()))
	if len(rc.Upstreams) == 0 && rc.StockAddress == "" {
		return nil
	}
	return &rc
}

// notifyHTTPClient builds the notification transport.  BE5100 installs ship
// <configDir>/ca-certificates.crt; when present it becomes the trust store so
// provider HTTPS works on hosts without a system bundle.  A missing bundle
// leaves RootCAs nil and Go falls back to the system pool.  Keep-alives are
// disabled because notifications are infrequent and idle HTTPS sockets must
// not accumulate on the router.  Redirects are refused and loopback/link-local
// or router-internal management targets are blocked at dial time.
func notifyHTTPClient(caPath string) *http.Client {
	return notifyHTTPClientWithGuard(caPath, "", 9090, 9099, 8085, 8086)
}

func notifyHTTPClientWithGuard(caPath, routerIP string, blockedPorts ...int) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext:       notifyDialer(routerIP, blockedPorts),
	}
	if pool, err := util.LoadCertPool(caPath); err == nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func notifyDialer(routerIP string, blockedPorts []int) func(context.Context, string, string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: -1}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("notify: invalid destination port %q", portStr)
		}
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(host); err == nil {
			ips = []netip.Addr{ip}
		} else {
			ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
		}
		if len(ips) == 0 {
			return nil, errors.New("notify: host resolved to no addresses")
		}
		for _, raw := range ips {
			ip := raw.Unmap()
			if err := checkNotifyDestIP(ip, port, routerIP, blockedPorts); err != nil {
				return nil, err
			}
		}
		var lastErr error
		for _, raw := range ips {
			ip := raw.Unmap()
			c, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), portStr))
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

func checkNotifyDestIP(ip netip.Addr, port int, routerIP string, blockedPorts []int) error {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return errors.New("通知地址不能指向本机回环或链路本地地址")
	}
	if isRouterInternalTarget(ip, port, routerIP, blockedPorts) {
		return errors.New("通知地址不能指向路由器内部管理端口")
	}
	return nil
}

func isRouterInternalTarget(ip netip.Addr, port int, routerIP string, blockedPorts []int) bool {
	portBlocked := false
	for _, bp := range blockedPorts {
		if bp > 0 && port == bp {
			portBlocked = true
			break
		}
	}
	if !portBlocked {
		return false
	}
	if bind, err := netip.ParseAddr(strings.TrimSpace(routerIP)); err == nil && bind.Unmap() == ip {
		return true
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if local, ok := netip.AddrFromSlice(ipNet.IP); ok && local.Unmap() == ip {
					return true
				}
			}
		}
	}
	return false
}

func validateNotifyURL(raw string, cfg config.Config) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return errors.New("通知地址包含非法空白或控制字符")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("通知地址格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return errors.New("通知地址仅支持 http 或 https 协议")
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return errors.New("通知地址缺少主机名")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return errors.New("通知地址不能指向本机回环地址")
	}
	port := 443
	if scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("通知地址端口无效")
		}
		port = n
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		blocked := []int{9090, 9099, 8085, 8086, consolePort(cfg.Listen)}
		if err := checkNotifyDestIP(ip.Unmap(), port, cfg.Dataplane.EffectiveBindAddress(), blocked); err != nil {
			return err
		}
	}
	return nil
}

// consolePort extracts the TCP port from the console listen address.
func consolePort(listen string) int {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 9099
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 9099
	}
	return n
}

func hasActiveLANHosts(cfg config.Config) bool {
	for _, h := range cfg.DNS.Hosts {
		if h.Enabled {
			return true
		}
	}
	return false
}

func hasDNSOptimizer(cfg config.Config) bool {
	return len(cfg.DNS.Upstreams) > 0
}

func (a *App) localDNSNeeded(cfg config.Config) bool {
	return cfg.Adblock.Enabled || hasDNSOptimizer(cfg) || hasActiveLANHosts(cfg) || (a.dns != nil && a.dns.HasPluginDNS())
}

func (a *App) dnsCaptureActive() bool {
	if a.safeMode.Load() || a.dpEngineFailed.Load() {
		return false
	}
	if plane, ok := a.dp.(interface{ DNSCaptureActive() bool }); ok {
		return plane.DNSCaptureActive()
	}
	return false
}

func (a *App) buildDevicePolicy(cfg config.Config, standaloneDNS bool) dataplane.Policy {
	p := dataplane.Policy{
		DefaultRole:      cfg.Dataplane.DefaultRole,
		StandaloneDNS:    standaloneDNS,
		AdblockFiltering: cfg.Adblock.Enabled,
	}
	for mac, d := range cfg.Devices {
		role := d.Role
		if d.UUCoexist {
			role = model.RoleDirectClean
		}
		p.Devices = append(p.Devices, dataplane.DeviceRule{
			MAC:           mac,
			Role:          role,
			AdblockBypass: d.AdblockBypass,
		})
	}
	sort.Slice(p.Devices, func(i, j int) bool { return p.Devices[i].MAC < p.Devices[j].MAC })
	return p
}

// prepareLocalDNSListenersLocked updates filtering mode, starts the local DNS
// listener when needed, and updates dataplane guard flags BEFORE iptables
// convergence so LAN clients never hit an unbound port. Caller holds a.modeMu.
func (a *App) prepareLocalDNSListenersLocked(ctx context.Context, cfg config.Config, forceStartLocal bool) error {
	a.dnsSyncMu.Lock()
	defer a.dnsSyncMu.Unlock()
	return a.prepareLocalDNSListenersDNSSynced(ctx, cfg, forceStartLocal)
}

// prepareLocalDNSListenersDNSSynced runs under both a.modeMu and a.dnsSyncMu.
func (a *App) prepareLocalDNSListenersDNSSynced(ctx context.Context, cfg config.Config, forceStartLocal bool) error {
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	a.dns.SetFiltering(cfg.Adblock.Enabled)
	needLocal := a.localDNSNeeded(cfg)
	live := a.live.Load()

	var startErr error
	if needLocal && !a.dns.Running() && (live || forceStartLocal) && !a.safeMode.Load() {
		if err := a.dns.Start(); err != nil {
			a.log.Printf("dnsguard: cannot bind :%d: %v", cfg.DNS.EffectiveRealDNSPort(), err)
			a.raiseAlert(model.Alert{ID: "dns1054", Level: "warn", Code: "dns_bind_failed", Message: err.Error()})
			startErr = err
		}
	}
	if toggler, canToggle := a.dp.(interface{ SetDNSGuardEnabled(bool) }); canToggle {
		toggler.SetDNSGuardEnabled(needLocal && a.dns.Running())
	}
	return startErr
}

// stopUnusedLocalDNSListenersDNSSynced runs under both a.modeMu and a.dnsSyncMu.
func (a *App) stopUnusedLocalDNSListenersDNSSynced(ctx context.Context, cfg config.Config) {
	if !a.localDNSNeeded(cfg) && a.dns.Running() {
		_ = a.dns.Stop()
		if toggler, ok := a.dp.(interface{ SetDNSGuardEnabled(bool) }); ok {
			toggler.SetDNSGuardEnabled(false)
		}
	}
}

// syncLocalDNSLocked converges local DNS filtering, listener lifecycle, and
// non-proxy dataplane DNS redirection rules for cfg. Caller holds a.modeMu.
func (a *App) syncLocalDNSLocked(ctx context.Context, cfg config.Config) error {
	a.dnsSyncMu.Lock()
	defer a.dnsSyncMu.Unlock()
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	startErr := a.prepareLocalDNSListenersDNSSynced(ctx, cfg, false)
	var dpErr error
	if !a.safeMode.Load() {
		p := a.buildDevicePolicy(cfg, a.localDNSNeeded(cfg) && a.dns.Running())
		dpErr = a.dp.Apply(ctx, model.ModeBypass, p)
	}
	a.stopUnusedLocalDNSListenersDNSSynced(ctx, cfg)
	if dpErr != nil {
		return dpErr
	}
	return startErr
}

// ---- background loops ----

func (a *App) discoverDevices() []model.Device {
	started := time.Now()
	devs := a.devs.Refresh()
	a.dns.ObserveDevices(devs, started)
	a.publishDeviceEvents(devs)
	return devs
}

func (a *App) applyDeviceTraffic(devs []model.Device, discovery bool) {
	a.links.Sample(devs, commandRunner{})
	// Refresh per-IP connection counts at discovery cadence. Only scan the
	// full table between discoveries when an online client needs an estimate.
	for _, d := range devs {
		if d.Online && !d.Internal && (discovery || d.RateSource == "") {
			devs = a.mon.EstimateDevices(devs)
			break
		}
	}
	a.devs.SetTraffic(devs)
}

func (a *App) monitorLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			a.mon.Flush()
			return
		case <-t.C:
			a.publishTelemetry(a.mon.Tick())
		}
	}
}

// Keep firmware and station queries off the WAN sampler. Discovery maintains
// link baselines even with no viewers. Multiple tabs share one pending read.
func (a *App) deviceLoop(ctx context.Context) {
	const discoveryInterval = 20 * time.Second
	const sampleInterval = 5 * time.Second // leave time for the UI's six-second poll
	lastSample := time.Now()
	nextDiscovery := lastSample.Add(discoveryInterval)
	timer := time.NewTimer(discoveryInterval)
	defer timer.Stop()
	pending := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.deviceReads:
			if pending {
				continue
			}
			pending = true
			due := max(0, time.Until(lastSample.Add(sampleInterval)))
			// Avoid taking adjacent readings too close for a valid rate.
			if due+2*time.Second < time.Until(nextDiscovery) {
				timer.Reset(due)
			}
		case <-timer.C:
			if time.Now().Before(nextDiscovery) {
				a.applyDeviceTraffic(a.devs.List(), false)
			} else {
				nextDiscovery = time.Now().Add(discoveryInterval)
				a.applyDeviceTraffic(a.discoverDevices(), true)
			}
			lastSample = time.Now()
			timer.Reset(time.Until(nextDiscovery))
			pending = false
		}
	}
}

func (a *App) reconcileDataplane(ctx context.Context) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if a.dpBlocked() {
		return nil
	}
	a.dnsSyncMu.Lock()
	defer a.dnsSyncMu.Unlock()
	cfg := a.store.Get()
	shouldBypass := false
	if a.safeMode.Load() {
		shouldBypass = a.dp.Snapshot().DNSCapture
	} else if a.dp.Snapshot().DNSCapture &&
		(!a.localDNSNeeded(cfg) || a.dns == nil || !a.dns.Running()) {
		// Standalone DNS capture pointing at a stopped or unneeded local port
		// would blackhole LAN DNS; tear down capture while preserving SEC_GUARD.
		shouldBypass = true
	}
	if shouldBypass {
		if err := a.dp.Bypass(ctx); err != nil {
			return err
		}
		return a.dp.EnsureSecGuard(ctx)
	}
	return a.dp.Reconcile(ctx)
}

func (a *App) reconcileLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Reconcile verifies and repairs the guard. Security() reads
			// firmware upgrade switches on demand for the system page.
			if !a.dpBlocked() {
				if err := a.reconcileDataplane(ctx); err != nil {
					a.raiseAlert(model.Alert{ID: "reconcile", Level: "warn", Code: "dataplane_reconcile", Message: err.Error()})
				}
				a.syncAccess(ctx, false)
				if a.sidestore != nil {
					if err := a.sidestore.Reconcile(ctx); err != nil {
						a.log.Printf("sidestore reconcile: %v", err)
					}
				}
				_ = a.sec.CheckCached(ctx, 60*time.Second)
			}
			a.vendor.Scan()
			a.inspectHealth()
		}
	}
}

func (a *App) notifyLoop(ctx context.Context) {
	// Coalesce bursts while a slow notification channel is delivering.
	seen := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.alertReady:
			next := map[string]bool{}
			for _, al := range a.alerts.Snapshot() {
				next[al.ID] = true
				if seen[al.ID] {
					continue
				}
				_ = a.notify.Notify(ctx, model.Event{
					Type: al.Code, Title: "ZTEPlus 告警", Message: al.Message,
					Data: map[string]string{"code": al.Code}, Time: al.Time,
				})
			}
			seen = next
		}
	}
}

func (a *App) notifyEvent(e model.Event) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := a.notify.Notify(ctx, e); err != nil && !strings.Contains(err.Error(), "no channel enabled") {
			a.log.Printf("notify: %v", err)
		}
	}()
}

func (a *App) raiseAlert(al model.Alert) {
	if al.ID == "" {
		al.ID = fmt.Sprintf("%s-%d", al.Code, time.Now().Unix())
	}
	if al.Time.IsZero() {
		al.Time = time.Now()
	}
	a.alerts.Add(al)
	select {
	case a.alertReady <- struct{}{}:
	default:
	}
	a.log.Printf("alert[%s] %s", al.Code, al.Message)
}

func (a *App) publishTelemetry(s model.TrafficSample) {
	a.publishWANEvent(a.mon.WAN())
	a.teleMu.Lock()
	defer a.teleMu.Unlock()
	for ch := range a.teleSubs {
		select {
		case ch <- s:
		default: // drop rather than block the sampler
		}
	}
}

func (a *App) publishDeviceEvents(devs []model.Device) {
	type devEvt struct {
		kind    string
		payload map[string]any
	}
	var events []devEvt
	seen := make(map[string]bool, len(devs))
	a.hostEvents.mu.Lock()
	if !a.hostEvents.primedDevs {
		a.hostEvents.primedDevs = true
		a.hostEvents.onlineByMAC = make(map[string]bool, len(devs))
		for _, d := range devs {
			if d.Internal || d.MAC == "" {
				continue
			}
			a.hostEvents.onlineByMAC[d.MAC] = d.Online
		}
		a.hostEvents.mu.Unlock()
		return
	}
	if a.hostEvents.onlineByMAC == nil {
		a.hostEvents.onlineByMAC = make(map[string]bool, len(devs))
	}
	for _, d := range devs {
		if d.Internal || d.MAC == "" {
			continue
		}
		seen[d.MAC] = true
		prev, known := a.hostEvents.onlineByMAC[d.MAC]
		if (!known && d.Online) || (known && prev != d.Online) {
			kind := "device_offline"
			if d.Online {
				kind = "device_online"
			}
			events = append(events, devEvt{
				kind: kind,
				payload: map[string]any{
					"mac":      d.MAC,
					"ip":       d.IP,
					"hostname": rpkghost.SanitizeMCPError(d.Hostname),
					"online":   d.Online,
				},
			})
		}
		a.hostEvents.onlineByMAC[d.MAC] = d.Online
	}
	for mac, wasOnline := range a.hostEvents.onlineByMAC {
		if !seen[mac] {
			if wasOnline {
				events = append(events, devEvt{
					kind: "device_offline",
					payload: map[string]any{
						"mac":    mac,
						"online": false,
					},
				})
			}
			delete(a.hostEvents.onlineByMAC, mac)
		}
	}
	a.hostEvents.mu.Unlock()

	if len(events) == 0 {
		return
	}
	m := a.pluginHost.signed.Load()
	if m == nil {
		return
	}
	for _, ev := range events {
		m.PublishHostEvent(ev.kind, ev.payload)
	}
}

func evalWANLinkState(iface, carrier, operstate string, hasFlagUp, hasDefaultRoute, hasGlobalIP bool) bool {
	iface = strings.TrimSpace(iface)
	if iface == "" || iface == "br0" || iface == "lo" || !hasFlagUp {
		return false
	}
	if c := strings.TrimSpace(carrier); c != "" && c != "1" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(operstate)) {
	case "down", "lowerlayerdown", "notpresent", "dormant":
		return false
	}
	return hasDefaultRoute || hasGlobalIP
}

func procRouteHasDefault(data []byte, iface string) bool {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != iface || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&0x1 != 0 {
			return true
		}
	}
	return false
}

func procIPv6RouteHasDefault(data []byte, iface string) bool {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		if fields[9] == iface && fields[0] == "00000000000000000000000000000000" && fields[1] == "00" {
			return true
		}
	}
	return false
}

func defaultWANLinkUp(iface string) bool {
	iface = strings.TrimSpace(iface)
	if iface == "" || iface == "br0" || iface == "lo" {
		return false
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return false
	}
	hasFlagUp := ifi.Flags&net.FlagUp != 0
	var carrier, operstate string
	if raw, err := os.ReadFile("/sys/class/net/" + iface + "/carrier"); err == nil {
		carrier = string(raw)
	}
	if raw, err := os.ReadFile("/sys/class/net/" + iface + "/operstate"); err == nil {
		operstate = string(raw)
	}
	if !evalWANLinkState(iface, carrier, operstate, hasFlagUp, true, false) {
		return false
	}
	hasGlobalIP := false
	if addrs, err := ifi.Addrs(); err == nil {
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && ip.IsGlobalUnicast() {
				hasGlobalIP = true
				break
			}
		}
	}
	hasDefaultRoute := false
	if !hasGlobalIP {
		if raw, err := os.ReadFile("/proc/net/route"); err == nil && procRouteHasDefault(raw, iface) {
			hasDefaultRoute = true
		} else if raw, err := os.ReadFile("/proc/net/ipv6_route"); err == nil && procIPv6RouteHasDefault(raw, iface) {
			hasDefaultRoute = true
		}
	}
	return evalWANLinkState(iface, carrier, operstate, hasFlagUp, hasDefaultRoute, hasGlobalIP)
}

func (a *App) wanLinkUp(wan model.WANStatus) bool {
	iface := strings.TrimSpace(wan.Iface)
	if iface == "" || iface == "br0" || iface == "lo" || wan.UpdatedAt.IsZero() {
		return false
	}
	a.hostEvents.mu.Lock()
	probe := a.hostEvents.wanLinkProbe
	a.hostEvents.mu.Unlock()
	if probe != nil {
		return probe(iface)
	}
	return defaultWANLinkUp(iface)
}

func (a *App) publishWANEvent(wan model.WANStatus) {
	iface := strings.TrimSpace(wan.Iface)
	up := a.wanLinkUp(wan)
	var emit bool
	a.hostEvents.mu.Lock()
	if !a.hostEvents.primedWAN {
		a.hostEvents.primedWAN = true
		a.hostEvents.lastWANIface = iface
		a.hostEvents.lastWANUp = up
	} else if iface != a.hostEvents.lastWANIface || up != a.hostEvents.lastWANUp {
		a.hostEvents.lastWANIface = iface
		a.hostEvents.lastWANUp = up
		emit = true
	}
	a.hostEvents.mu.Unlock()
	if !emit {
		return
	}
	if m := a.pluginHost.signed.Load(); m != nil {
		m.PublishHostEvent("wan_changed", map[string]any{
			"iface": iface,
			"up":    up,
		})
	}
}

// ---- server.Backend ----

// PasswordHash implements server.Backend.
func (a *App) PasswordHash() string { return a.store.Get().Auth.PasswordHash }

// SetPasswordHash implements server.Backend (initial set or password change).
func (a *App) SetPasswordHash(hash string) error {
	return a.store.Update(func(c *config.Config) error {
		c.Auth.PasswordHash = hash
		c.Auth.SetupComplete = true
		c.Auth.SessionEpoch++
		if c.Auth.SessionEpoch < 1 {
			c.Auth.SessionEpoch = 1
		}
		return nil
	})
}

// SetInitialPassword implements server.Backend for first-time setup.  The
// guard lives inside Update so concurrent setup POSTs can never both succeed.
func (a *App) SetInitialPassword(hash string) error {
	return a.store.Update(func(c *config.Config) error {
		if c.Auth.SetupComplete || c.Auth.PasswordHash != "" {
			return config.ErrAlreadySetup
		}
		c.Auth.PasswordHash = hash
		c.Auth.SetupComplete = true
		if c.Auth.SessionEpoch < 1 {
			c.Auth.SessionEpoch = 1
		}
		return nil
	})
}

// SetAuthResetHook registers a callback invoked whenever the console password
// is reset over the local control socket so live HTTP sessions and lockouts are
// dropped immediately.
func (a *App) SetAuthResetHook(fn func()) {
	a.authHookMu.Lock()
	a.onAuthReset = fn
	a.authHookMu.Unlock()
}

// ResetPassword replaces or clears the console password hash (local control
// socket only), bumps SessionEpoch to revoke all persistent cookies, and fires
// the HTTP session invalidation hook.
func (a *App) ResetPassword(hash string, clear bool) error {
	if clear {
		if strings.TrimSpace(hash) != "" {
			return errors.New("clear and password_hash are mutually exclusive")
		}
	} else if !auth.ValidHashFormat(hash) {
		return errors.New("invalid password hash format")
	}
	if err := a.store.Update(func(c *config.Config) error {
		if clear {
			c.Auth.PasswordHash = ""
			c.Auth.SetupComplete = false
		} else {
			c.Auth.PasswordHash = hash
			c.Auth.SetupComplete = true
		}
		c.Auth.SessionEpoch++
		if c.Auth.SessionEpoch < 1 {
			c.Auth.SessionEpoch = 1
		}
		return nil
	}); err != nil {
		return err
	}
	a.authHookMu.RLock()
	hook := a.onAuthReset
	a.authHookMu.RUnlock()
	if hook != nil {
		hook()
	}
	return nil
}

// SessionSecret implements server.Backend.
func (a *App) SessionSecret() string { return a.store.Get().Auth.SessionSecret }

// SessionEpoch implements server.Backend.
func (a *App) SessionEpoch() int64 {
	ep := a.store.Get().Auth.SessionEpoch
	if ep < 1 {
		return 1
	}
	return ep
}

// BumpSessionEpoch implements server.Backend (logout-all).
func (a *App) BumpSessionEpoch() (int64, error) {
	var next int64
	err := a.store.Update(func(c *config.Config) error {
		c.Auth.SessionEpoch++
		if c.Auth.SessionEpoch < 1 {
			c.Auth.SessionEpoch = 1
		}
		next = c.Auth.SessionEpoch
		return nil
	})
	return next, err
}

// HAToken implements server.Backend.
func (a *App) HAToken() string {
	authCfg := a.store.Get().Auth
	if authCfg.HATokenDisabled {
		return ""
	}
	return authCfg.HAToken
}

// HATokenStatus implements server.Backend without exposing the plaintext token.
func (a *App) HATokenStatus() server.HATokenStatus {
	tok := a.HAToken()
	if tok == "" {
		return server.HATokenStatus{Configured: false}
	}
	return server.HATokenStatus{Configured: true, Masked: server.MaskToken(tok)}
}

// RotateHAToken implements server.Backend by generating a fresh 32-byte random
// Home Assistant bearer token, persisting it, and returning it once.
func (a *App) RotateHAToken() (server.HATokenStatus, error) {
	tok, err := util.RandomToken(32)
	if err != nil {
		return server.HATokenStatus{}, err
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Auth.HAToken = tok
		c.Auth.HATokenDisabled = false
		return nil
	}); err != nil {
		return server.HATokenStatus{}, err
	}
	return server.HATokenStatus{
		Configured: true,
		Masked:     server.MaskToken(tok),
		Token:      tok,
	}, nil
}

// DeleteHAToken implements server.Backend by clearing the persisted Home
// Assistant bearer token and marking it disabled so EnsureSecrets will not
// regenerate it on subsequent updates or reboots.
func (a *App) DeleteHAToken() error {
	return a.store.Update(func(c *config.Config) error {
		c.Auth.HAToken = ""
		c.Auth.HATokenDisabled = true
		return nil
	})
}

func (a *App) secGuardSteward() model.StewardStatus {
	st := model.StewardStatus{ID: "sec-guard", Name: "安全护盾", Enabled: true}
	if a.dpEngineFailed.Load() {
		st.State = "inactive"
		st.Summary = "iptables 引擎校验失败，安全护盾未启用"
		return st
	}
	last := a.sec.Last()
	if last.LastCheck.IsZero() {
		st.State = "unknown"
		st.Summary = "尚未完成安全护盾状态检测"
		return st
	}
	checkedAt := last.LastCheck.UTC().Format(time.RFC3339)
	if !last.SecGuard {
		st.State = "inactive"
		st.Summary = fmt.Sprintf("未检测到 ZTEPLUS_SEC_GUARD（上次检测 %s）", checkedAt)
		return st
	}
	if a.now().Sub(last.LastCheck) > 2*time.Minute {
		st.State = "stale"
		st.Summary = fmt.Sprintf("检测结果已过期（上次检测 %s）", checkedAt)
		return st
	}
	st.State = "active"
	if len(last.ProtectedPorts) == 0 {
		st.Summary = fmt.Sprintf("安全护盾已启用（上次检测 %s）", checkedAt)
		return st
	}
	ports := make([]string, len(last.ProtectedPorts))
	for index, port := range last.ProtectedPorts {
		ports[index] = strconv.Itoa(port)
	}
	st.Summary = fmt.Sprintf("封堵 %s 非 LAN 访问（上次检测 %s）", strings.Join(ports, "/"), checkedAt)
	return st
}

// Status implements server.Backend.
func (a *App) Status() model.Status {
	cfg := a.store.Get()
	safe := a.safeMode.Load()
	recoveryState := "bypass"
	if safe {
		recoveryState = "safe_mode"
	}
	st := model.Status{
		CPU:  cpuStatus(),
		Time: time.Now(), Version: model.Version, Build: buildStamp,
		UptimeS:       int64(time.Since(a.started).Seconds()),
		Mode:          model.ModeBypass,
		SafeMode:      safe,
		UpdatePending: a.UpdatePending(),
		Core:          model.CoreStatus{Running: false, State: "disabled"},
		Recovery: model.RecoveryStatus{
			State:    recoveryState,
			SafeMode: safe,
		},
		WAN:     a.mon.WAN(),
		Adblock: a.adblockStatus(cfg),
		Devices: a.devs.Summary(),
		Plugins: a.pluginSummary(),
		Storage: a.storageStatus(cfg),
		Stewards: []model.StewardStatus{
			a.secGuardSteward(),
			{ID: "net-monitor", Name: "流量监控", Enabled: true, State: "active", Summary: "2s 实时 + 24h 曲线"},
			{ID: "device-policy", Name: "设备策略", Enabled: true, State: "active"},
			{ID: "vendor-orch", Name: "UU/玩辰共存", Enabled: true, State: a.vendor.Last().UU.State},
			{ID: "notify-center", Name: "通知中心", Enabled: true, State: "ready"},
			{ID: "home-ha-bridge", Name: "Home Assistant", Enabled: true, State: "ready"},
			{ID: "ipv6-guard", Name: "IPv6 端口放行", Enabled: true, State: "ready"},
			{ID: "wol-pro", Name: "网络唤醒", Enabled: true, State: "ready"},
		},
		Alerts:     a.alerts.Tail(10),
		Onboarding: a.OnboardingStatus(),
		Clock:      a.clockStatus(),
		IPv4Proxy:  false,
		IPv6Direct: true,
		Model:      a.displayModelName(cfg),
		Kernel:     kernelVersion(),
	}
	st.DNSCapture = a.dnsCaptureActive()
	return st
}

func (a *App) storageStatus(cfg config.Config) model.StorageStatus {
	st := model.StorageStatus{PluginFloorBytes: cfg.Plugins.FlashFloorBytes}
	if free, err := util.FreeSpace(cfg.Plugins.Dir); err == nil {
		st.PluginFreeBytes = free
		st.PluginInstallableBytes = max(0, free-cfg.Plugins.InstallFloor())
	}
	if total, err := util.TotalSpace(cfg.Plugins.Dir); err == nil {
		st.PluginTotalBytes = total
	}
	if free, err := util.FreeSpace(cfg.RuntimeDir); err == nil {
		st.RuntimeFreeBytes = free
	}
	a.storageMu.Lock()
	defer a.storageMu.Unlock()
	if time.Now().Before(a.storageExpires) {
		st.PluginInstalledBytes = a.installedBytes
		return st
	}
	installed := util.DirSizeBytes(filepath.Join(cfg.Plugins.Dir, "rpkg-v1"))
	st.PluginInstalledBytes = installed
	a.installedBytes, a.storageExpires = installed, time.Now().Add(time.Minute)
	return st
}

func (a *App) invalidateStorage() {
	a.storageMu.Lock()
	a.storageExpires = time.Time{}
	a.storageMu.Unlock()
}

// Hardware implements server.Backend and returns the probed hardware profile
// with live Ethernet carrier, USB, and Wi-Fi radio summaries cached for 5 s.
// Subprocess probes run outside hwMu behind hwRefreshMu.TryLock so concurrent
// readers never stall behind slow sendcmd/iw invocations.
func (a *App) Hardware() hwprofile.Profile {
	a.hwMu.Lock()
	needRefresh := a.opts.Plane == nil && (a.hwRefreshed.IsZero() || a.now().Sub(a.hwRefreshed) >= 5*time.Second)
	var probeCopy hwprofile.Profile
	if needRefresh {
		probeCopy = a.hw
		probeCopy.Ports = slices.Clone(a.hw.Ports)
		probeCopy.Radios = slices.Clone(a.hw.Radios)
		probeCopy.Capabilities = slices.Clone(a.hw.Capabilities)
	}
	a.hwMu.Unlock()

	if needRefresh && a.hwRefreshMu.TryLock() {
		defer a.hwRefreshMu.Unlock()
		a.hwMu.Lock()
		stillStale := a.opts.Plane == nil && (a.hwRefreshed.IsZero() || a.now().Sub(a.hwRefreshed) >= 5*time.Second)
		if stillStale {
			probeCopy = a.hw
			probeCopy.Ports = slices.Clone(a.hw.Ports)
			probeCopy.Radios = slices.Clone(a.hw.Radios)
			probeCopy.Capabilities = slices.Clone(a.hw.Capabilities)
		}
		a.hwMu.Unlock()
		if stillStale {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			hwprofile.RefreshDynamic(ctx, &probeCopy, nil, commandRunner{})
			if a.wifiDrv != nil {
				onlineByIface := map[string]int{}
				if a.devs != nil {
					for _, d := range a.devs.List() {
						if d.Online && !d.Internal && d.Interface != "" {
							onlineByIface[d.Interface]++
						}
					}
				}
				if radios := a.wifiDrv.Radios(ctx, onlineByIface); len(radios) > 0 {
					probeCopy.Radios = radios
				}
			}
			a.hwMu.Lock()
			a.hw.Ports = probeCopy.Ports
			a.hw.USB = probeCopy.USB
			a.hw.OffloadEngine = probeCopy.OffloadEngine
			a.hw.OffloadActive = probeCopy.OffloadActive
			a.hw.OffloadFlows = probeCopy.OffloadFlows
			if len(probeCopy.Radios) > 0 {
				a.hw.Radios = probeCopy.Radios
			}
			a.hwRefreshed = a.now()
			a.hwMu.Unlock()
		}
	}

	a.hwMu.Lock()
	out := a.hw
	out.Ports = slices.Clone(a.hw.Ports)
	out.Radios = slices.Clone(a.hw.Radios)
	out.Capabilities = slices.Clone(a.hw.Capabilities)
	a.hwMu.Unlock()
	return out
}

func (a *App) clampDNSCacheSize(size int) int {
	if c := a.hwLimits.DNSCacheCeiling; c > 0 && size > c {
		return c
	}
	return size
}

func (a *App) displayModelName(cfg config.Config) string {
	name := strings.TrimSpace(cfg.ModelName)
	a.hwMu.Lock()
	board := strings.TrimSpace(a.hw.BoardType)
	a.hwMu.Unlock()
	if board != "" {
		upBoard := strings.ToUpper(board)
		isDefaultBE5100 := name == "" || name == "BE5100 / ZXSLC SR7100"
		if isDefaultBE5100 && !strings.Contains(upBoard, "SR7100") {
			switch {
			case strings.Contains(upBoard, "SR7410"):
				return "BE7200 Pro+ / ZXSLC SR7410"
			case upBoard == "SR7420":
				return "BE7200 Max / ZXSLC SR7420"
			case strings.Contains(upBoard, "SR7310"):
				return "BE6800 Pro+ / ZXSLC SR7310"
			case strings.Contains(upBoard, "E3710P") || strings.Contains(upBoard, "SR7110"):
				return "BE5100 Pro+ / ZXSLC SR7110"
			case strings.Contains(upBoard, "SR7011"):
				return "BE3600 Pro / ZXSLC SR7011"
			case strings.Contains(upBoard, "SR7010"):
				return "BE3600 / ZXSLC SR7010"
			case upBoard == "RD03":
				return "Xiaomi AX3000T (RD03)"
			case upBoard == "RB06":
				return "Redmi AX6000 (RB06)"
			}
			return board
		}
	}
	return name
}

// resolveStockRouterIP derives the concrete router LAN gateway IPv4 for
// stocktune redline enforcement. It rejects wildcard (0.0.0.0/*) and loopback
// bind addresses, falling back to brIface's IPv4 address inside lanCIDR, and
// returning "" (fail-closed) if no valid LAN gateway IPv4 can be determined.
func resolveStockRouterIP(brIface, bindAddr, lanCIDR string) string {
	pfx, pfxErr := netip.ParsePrefix(strings.TrimSpace(lanCIDR))
	validLANIP := func(addr netip.Addr) bool {
		if !addr.Is4() || addr.IsUnspecified() || addr.IsLoopback() {
			return false
		}
		if pfxErr == nil && pfx.Addr().Is4() {
			return pfx.Contains(addr)
		}
		return true
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(bindAddr)); err == nil && validLANIP(addr) {
		return addr.String()
	}
	ifaceName := strings.TrimSpace(brIface)
	if ifaceName == "" {
		ifaceName = "br0"
	}
	if ifc, err := net.InterfaceByName(ifaceName); err == nil {
		if addrs, err := ifc.Addrs(); err == nil {
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip4 := ip.To4(); ip4 != nil {
					if addr, ok := netip.AddrFromSlice(ip4); ok && validLANIP(addr) {
						return addr.String()
					}
				}
			}
		}
	}
	return ""
}

// History implements server.Backend.
func (a *App) History() []model.TrafficBucket { return a.mon.History() }

// Live implements server.Backend.
func (a *App) Live(n int) []model.TrafficSample { return a.mon.Live(n) }

// SubscribeTelemetry implements server.Backend.
func (a *App) SubscribeTelemetry() (<-chan model.TrafficSample, func()) {
	ch := make(chan model.TrafficSample, 8)
	a.teleMu.Lock()
	a.teleSubs[ch] = struct{}{}
	a.teleMu.Unlock()
	return ch, func() {
		a.teleMu.Lock()
		if _, ok := a.teleSubs[ch]; ok {
			delete(a.teleSubs, ch)
			close(ch)
		}
		a.teleMu.Unlock()
	}
}

// Devices implements server.Backend.
func (a *App) Devices() []model.Device {
	select {
	case a.deviceReads <- struct{}{}:
	default:
	}
	devices := a.devs.List()
	v4, v6 := a.accessStatus()
	a.pauseMu.RLock()
	defer a.pauseMu.RUnlock()
	for i := range devices {
		if until, ok := a.temporary[devices[i].MAC]; ok {
			devices[i].Paused = true
			devices[i].PauseUntil = until.Unix()
		}
		if devices[i].Paused {
			devices[i].AccessV4, devices[i].AccessV6 = v4, v6
		}
	}
	return devices
}

func (a *App) accessStatus() (string, string) {
	if p, ok := a.dp.(interface{ AccessStatus() (string, string) }); ok && !a.dpBlocked() {
		return p.AccessStatus()
	}
	return "unknown", "unknown"
}

type accessPlane interface {
	SyncAccess(context.Context, []string) error
}

func pausedDevices(cfg config.Config) []string {
	var paused []string
	for mac, dev := range cfg.Devices {
		if dev.Paused {
			paused = append(paused, mac)
		}
	}
	return paused
}

// effectivePausedLocked computes the deduplicated, sorted list of MACs that
// should currently be blocked in ZTEPLUS_PAUSED (permanent config pauses plus
// unexpired temporary pauses).  Caller holds a.modeMu.
func (a *App) effectivePausedLocked(cfg config.Config, now time.Time) []string {
	seen := make(map[string]bool)
	for _, mac := range pausedDevices(cfg) {
		seen[mac] = true
	}
	a.pauseMu.RLock()
	for mac, until := range a.temporary {
		if now.Before(until) {
			seen[mac] = true
		}
	}
	a.pauseMu.RUnlock()
	if len(seen) == 0 {
		return nil
	}
	paused := make([]string, 0, len(seen))
	for mac := range seen {
		paused = append(paused, mac)
	}
	sort.Strings(paused)
	return paused
}

// pruneExpiredTemporaryLocked drops expired temporary pauses once the firewall
// has been synced cleanly.  Caller holds a.modeMu.
func (a *App) pruneExpiredTemporaryLocked(now time.Time) {
	a.pauseMu.Lock()
	for mac, until := range a.temporary {
		if !now.Before(until) {
			delete(a.temporary, mac)
		}
	}
	a.pauseMu.Unlock()
}

// All writes to temporary also hold modeMu. A failed expiry or failed restore
// sync is retried by the next reconcile tick, including when the last paused
// device was cleared.
func (a *App) syncAccess(ctx context.Context, startup bool) {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if a.dpBlocked() {
		return
	}
	now := time.Now()
	paused := a.effectivePausedLocked(a.store.Get(), now)
	a.pauseMu.RLock()
	hasTemp := len(a.temporary) > 0
	a.pauseMu.RUnlock()
	if p, ok := a.dp.(accessPlane); ok && (startup || a.accessDirty || len(paused) > 0 || hasTemp) && ctx.Err() == nil {
		if err := p.SyncAccess(ctx, paused); err != nil {
			a.accessDirty = true
			a.raiseAlert(model.Alert{ID: "access", Level: "error", Code: "access_failed", Message: "设备上网限制恢复失败，请检查设备策略"})
			return
		}
		_, v6 := a.accessStatus()
		a.accessDirty = v6 == "failed"
		a.pruneExpiredTemporaryLocked(now)
	}
}

func deviceOverride(cur model.Device) config.DeviceOverride {
	return config.DeviceOverride{
		Alias: cur.Alias, Role: cur.Role, AdblockBypass: cur.AdblockBypass,
		Known: cur.Known, UUCoexist: cur.UUCoexist,
		SmartHome: cur.SmartHome, Paused: cur.Paused,
	}
}

func (a *App) LabelDevices(req server.DeviceLabels) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	changes := make(map[string]config.DeviceOverride, len(req.MACs))
	for _, mac := range req.MACs {
		dev, ok := a.devs.Get(mac)
		if !ok || dev.Internal {
			return errors.New("设备列表已变化，请刷新后重试")
		}
		ov := deviceOverride(dev)
		if req.SmartHome != nil {
			ov.SmartHome = *req.SmartHome
		}
		if req.Known != nil {
			ov.Known = *req.Known
		}
		if err := stewards.ValidateDevicePatch(ov); err != nil {
			return err
		}
		if ov != deviceOverride(dev) {
			changes[dev.MAC] = ov
		}
	}
	if len(changes) == 0 {
		return nil
	}
	if err := a.store.Update(func(c *config.Config) error {
		if c.Devices == nil {
			c.Devices = make(map[string]config.DeviceOverride)
		}
		for mac, ov := range changes {
			c.Devices[mac] = ov
		}
		return nil
	}); err != nil {
		return err
	}
	for mac, ov := range changes {
		if _, _, err := a.devs.Update(mac, ov); err != nil {
			return err
		}
	}
	return nil
}

// UpdateDevice implements server.Backend.  Persisting a device override must
// never disturb crash fallback or safe mode, so capture is only re-applied
// while the supervisor is genuinely "running".
func (a *App) UpdateDevice(mac string, patch server.DevicePatch) (model.Device, error) {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	cur, ok := a.devs.Get(mac)
	if patch.Paused != nil && (!ok || cur.Internal) {
		return model.Device{}, errors.New("只能控制设备列表中的终端")
	}
	if !ok {
		cur = model.Device{MAC: mac, Role: model.RoleSmart}
	}
	ov := deviceOverride(cur)
	var until time.Time
	if patch.PauseMinutes != 0 {
		if patch.Paused == nil || !*patch.Paused || patch.PauseMinutes < 1 || patch.PauseMinutes > 1440 {
			return model.Device{}, errors.New("临时暂停时长需在 1 至 1440 分钟之间")
		}
		until = time.Now().Add(time.Duration(patch.PauseMinutes) * time.Minute)
	}
	if patch.SmartHome != nil {
		ov.SmartHome = *patch.SmartHome
	}
	if patch.Paused != nil {
		ov.Paused = *patch.Paused && until.IsZero()
	}
	if patch.Alias != nil {
		ov.Alias = strings.TrimSpace(*patch.Alias)
	}
	if patch.Role != nil {
		ov.Role = *patch.Role
	}
	if patch.AdblockBypass != nil {
		ov.AdblockBypass = *patch.AdblockBypass
	}
	if patch.Known != nil {
		ov.Known = *patch.Known
	}
	if patch.UUCoexist != nil {
		ov.UUCoexist = *patch.UUCoexist
	}
	if err := stewards.ValidateDevicePatch(ov); err != nil {
		return model.Device{}, err
	}
	norm, err := util.NormalizeMAC(mac)
	if err != nil {
		return model.Device{}, err
	}
	policyChanged := cur.Role != ov.Role || cur.AdblockBypass != ov.AdblockBypass || cur.UUCoexist != ov.UUCoexist
	if patch.Paused != nil && policyChanged {
		return model.Device{}, errors.New("请单独调整上网权限")
	}
	var rollback func() error
	var accessSyncNow time.Time
	if patch.Paused != nil {
		if err := a.dpEngineBlockedErr(); err != nil {
			return model.Device{}, err
		}
		p, ok := a.dp.(accessPlane)
		if !ok {
			return model.Device{}, errors.New("当前系统不支持暂停上网")
		}
		cfg := a.store.Get()
		accessSyncNow = time.Now()
		before := a.effectivePausedLocked(cfg, accessSyncNow)
		var after []string
		for _, mac := range before {
			if mac != norm {
				after = append(after, mac)
			}
		}
		if *patch.Paused {
			after = append(after, norm)
		}
		rollback = func() error {
			rbErr := p.SyncAccess(context.Background(), before)
			if rbErr != nil {
				a.accessDirty = true
			}
			return rbErr
		}
		if err := p.SyncAccess(context.Background(), after); err != nil {
			a.accessDirty = true
			return model.Device{}, errors.Join(err, rollback())
		}
	}
	curBefore := cur
	beforeDevice, existed := a.store.Get().Devices[norm]
	if ov != deviceOverride(cur) || !ok {
		if err := a.store.Update(func(c *config.Config) error {
			if c.Devices == nil {
				c.Devices = map[string]config.DeviceOverride{}
			}
			c.Devices[norm] = ov
			return nil
		}); err != nil {
			if rollback != nil {
				err = errors.Join(err, rollback())
			}
			return model.Device{}, err
		}
		_, cur, err = a.devs.Update(norm, ov)
		if err != nil {
			return model.Device{}, err
		}
	}
	if patch.Paused != nil {
		a.pauseMu.Lock()
		if a.temporary == nil {
			a.temporary = make(map[string]time.Time)
		}
		for m, exp := range a.temporary {
			if m != norm && !accessSyncNow.Before(exp) {
				delete(a.temporary, m)
			}
		}
		if until.IsZero() {
			delete(a.temporary, norm)
		} else {
			a.temporary[norm] = until
		}
		a.pauseMu.Unlock()
		_, v6 := a.accessStatus()
		a.accessDirty = v6 == "failed"
	}
	dev := cur
	if expiry, ok := a.temporary[norm]; ok {
		dev.Paused = true
		dev.PauseUntil = expiry.Unix()
	}
	if patch.Paused != nil || dev.Paused {
		dev.AccessV4, dev.AccessV6 = a.accessStatus()
	}
	if !policyChanged || a.dpEngineFailed.Load() {
		return dev, nil
	}
	cfg := a.store.Get()
	localDNSActive := a.localDNSNeeded(cfg) && a.dns != nil && a.dns.Running()
	hasPluginRedirect := false
	if m := a.pluginHost.signed.Load(); m != nil {
		for _, h := range m.Summary().ActiveHooks {
			if h.Redirect {
				hasPluginRedirect = true
				break
			}
		}
	}
	a.dnsSyncMu.Lock()
	if !a.safeMode.Load() && (localDNSActive || hasPluginRedirect) {
		p := a.buildDevicePolicy(cfg, localDNSActive)
		if err := a.dp.Apply(context.Background(), model.ModeBypass, p); err != nil {
			revertErr := a.store.Update(func(c *config.Config) error {
				if existed {
					c.Devices[norm] = beforeDevice
				} else {
					delete(c.Devices, norm)
				}
				return nil
			})
			if revertErr == nil {
				_, _, _ = a.devs.Update(norm, deviceOverride(curBefore))
				revertErr = a.dp.Apply(context.Background(), model.ModeBypass, a.buildDevicePolicy(a.store.Get(), localDNSActive))
			}
			a.dnsSyncMu.Unlock()
			return dev, errors.Join(errors.New("应用设备 DNS 策略失败"), err, revertErr)
		}
	}
	a.dnsSyncMu.Unlock()
	return dev, nil
}

func (a *App) setAdblockLastErr(msg string) {
	a.adblockErrMu.Lock()
	a.adblockLast = msg
	a.adblockErrMu.Unlock()
}

func (a *App) getAdblockLastErr() string {
	a.adblockErrMu.RLock()
	msg := a.adblockLast
	a.adblockErrMu.RUnlock()
	return msg
}

// Adblock implements server.Backend.
func (a *App) Adblock() model.AdblockStatus { return a.adblockStatus(a.store.Get()) }

// adblockStatus merges the resolver counters with the dataplane adblock policy
// so every status view reports the same anti-DOT / QUIC settings.
func (a *App) adblockStatus(cfg config.Config) model.AdblockStatus {
	st := a.dns.Status(cfg.Adblock.Enabled)
	st.SmartRunning = false
	st.RealRunning = cfg.Adblock.Enabled && a.dns.Running()
	st.CaptureActive = !a.safeMode.Load() && cfg.Adblock.Enabled && a.dnsCaptureActive() && st.RealRunning
	st.AntiDOT = cfg.Dataplane.AntiDOT
	st.QuicReject = cfg.Dataplane.QuicReject
	if errMsg := a.getAdblockLastErr(); errMsg != "" {
		st.LastError = errMsg
	}
	return st
}

// SetAdblockEnabled implements server.Backend, toggling DNS-based adblocking at
// runtime and rolling back config/listeners/dataplane if application fails.
func (a *App) SetAdblockEnabled(ctx context.Context, enabled bool) (model.AdblockStatus, error) {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	if enabled {
		if err := a.dpEngineBlockedErr(); err != nil {
			a.setAdblockLastErr(err.Error())
			return a.adblockStatus(a.store.Get()), err
		}
	}
	oldCfg := a.store.Get()
	old := oldCfg.Adblock.Enabled
	if err := a.store.Update(func(c *config.Config) error {
		c.Adblock.Enabled = enabled
		return nil
	}); err != nil {
		a.setAdblockLastErr(err.Error())
		return a.adblockStatus(oldCfg), err
	}
	cfg := a.store.Get()
	rollback := func(cause error) (model.AdblockStatus, error) {
		rbBase := ctx
		if rbBase == nil {
			rbBase = context.Background()
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(rbBase), 5*time.Second)
		defer cancel()
		rbCfgErr := a.store.Update(func(c *config.Config) error {
			c.Adblock.Enabled = old
			return nil
		})
		a.dns.SetFiltering(old)
		rbSyncErr := a.syncLocalDNSLocked(rbCtx, oldCfg)
		a.setAdblockLastErr(cause.Error())
		return a.adblockStatus(a.store.Get()), errors.Join(cause, rbCfgErr, rbSyncErr)
	}
	if enabled {
		if err := a.prepareLocalDNSListenersLocked(ctx, cfg, true); err != nil {
			return rollback(err)
		}
		a.dns.Resume()
	}
	if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
		a.log.Printf("dataplane: reapply after adblock toggle failed: %v", err)
		return rollback(err)
	}
	a.setAdblockLastErr("")
	return a.adblockStatus(cfg), nil
}

// PauseAdblock implements server.Backend.
func (a *App) PauseAdblock(minutes int) (time.Time, error) {
	if minutes <= 0 {
		minutes = 5
	}
	until := a.dns.Pause(time.Duration(minutes) * time.Minute)
	return until, nil
}

// ResumeAdblock implements server.Backend.
func (a *App) ResumeAdblock() error {
	a.dns.Resume()
	return nil
}

// AdblockLogs implements server.Backend.
func (a *App) AdblockLogs(n int) []dnsguard.LogEntry { return a.dns.Entries(n) }

// ClearAdblockLogs implements server.Backend.
func (a *App) ClearAdblockLogs() { a.dns.ClearLogs() }

func (a *App) ManualRules() ([]string, []string) {
	a.manualMu.Lock()
	defer a.manualMu.Unlock()
	return a.dns.WhitelistDomains(), a.dns.BlacklistDomains()
}

// Serialize list moves and publish to DNS only after the flash write succeeds.
func (a *App) updateManual(domain string, apply func(string) error, edit func(*config.Config, string)) error {
	norm, err := dnsguard.NormalizeDomain(domain)
	if err != nil {
		return err
	}
	a.manualMu.Lock()
	defer a.manualMu.Unlock()
	if err := a.store.Update(func(c *config.Config) error {
		edit(c, norm)
		return nil
	}); err != nil {
		return err
	}
	return apply(norm)
}

// AddWhitelist implements server.Backend.
func (a *App) AddWhitelist(domain string) error {
	return a.updateManual(domain, a.dns.AddWhitelist, func(c *config.Config, norm string) {
		c.Adblock.Whitelist = appendUnique(c.Adblock.Whitelist, norm)
		c.Adblock.Blacklist = removeString(c.Adblock.Blacklist, norm)
	})
}

// RemoveWhitelist implements server.Backend.
func (a *App) RemoveWhitelist(domain string) error {
	return a.updateManual(domain, a.dns.RemoveWhitelist, func(c *config.Config, norm string) {
		c.Adblock.Whitelist = removeString(c.Adblock.Whitelist, norm)
	})
}

// AddBlacklist implements server.Backend.
func (a *App) AddBlacklist(domain string) error {
	return a.updateManual(domain, a.dns.AddBlacklist, func(c *config.Config, norm string) {
		c.Adblock.Blacklist = appendUnique(c.Adblock.Blacklist, norm)
		c.Adblock.Whitelist = removeString(c.Adblock.Whitelist, norm)
	})
}

// RemoveBlacklist implements server.Backend.
func (a *App) RemoveBlacklist(domain string) error {
	return a.updateManual(domain, a.dns.RemoveBlacklist, func(c *config.Config, norm string) {
		c.Adblock.Blacklist = removeString(c.Adblock.Blacklist, norm)
	})
}

// Notifications implements server.Backend.
func (a *App) Notifications() server.NotificationView {
	cfg := a.store.Get()
	return server.NotificationView{
		CooldownMinutes: cfg.Notifications.CooldownMinutes,
		Preferences:     cfg.Notifications.Preferences,
		Channels:        a.notify.Channels(),
		History:         a.notify.History(50),
	}
}

// UpdateNotifications implements server.Backend.
func (a *App) UpdateNotifications(p server.NotificationPatch) error {
	cfg := a.store.Get()
	next := cfg.Notifications
	if p.CooldownMinutes != nil {
		if *p.CooldownMinutes < 0 || *p.CooldownMinutes > 1440 {
			return errors.New("通知冷却时间需在 0 至 1440 分钟之间")
		}
		next.CooldownMinutes = *p.CooldownMinutes
	}
	if p.Preferences != nil {
		if next.Preferences == nil {
			next.Preferences = map[string]bool{}
		}
		for k, v := range p.Preferences {
			next.Preferences[k] = v
		}
	}
	for name, ch := range p.Channels {
		meta := p.ChannelMeta[name]
		ch.URL = strings.TrimSpace(ch.URL)
		if ch.URL != "" {
			if err := validateNotifyURL(ch.URL, cfg); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		switch name {
		case "pushplus":
			next.PushPlus = mergeChannelSecret(next.PushPlus, ch, meta)
		case "serverchan":
			next.ServerChan = mergeChannelSecret(next.ServerChan, ch, meta)
		case "wecom":
			next.WeCom = mergeChannelSecret(next.WeCom, ch, meta)
		case "bark":
			next.Bark = mergeChannelSecret(next.Bark, ch, meta)
			// Bark accepts either a device key or a full URL; switching to one
			// clears the other so a stale credential can never win.
			if ch.Token != "" && ch.URL == "" {
				next.Bark.URL = ""
			}
			if ch.URL != "" && ch.Token == "" {
				next.Bark.Token = ""
			}
		case "telegram":
			next.Telegram = mergeChannelSecret(next.Telegram, ch, meta)
		case "webhook":
			next.Webhook = mergeChannelSecret(next.Webhook, ch, meta)
		default:
			return fmt.Errorf("未知的通知渠道 %q", name)
		}
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.Notifications = next
		return nil
	}); err != nil {
		return err
	}
	a.notify.Update(next)
	return nil
}

// mergeChannelSecret applies one PATCH channel over the stored value.  The GET
// view only returns a masked target, so an omitted or empty credential (Token,
// URL) keeps what is already stored.  Optional non-secret metadata (ChatID,
// Topic, Group) can be explicitly cleared when present as "" in the PATCH JSON.
func mergeChannelSecret(old, patch config.ChannelConfig, meta server.ChannelMetaPresence) config.ChannelConfig {
	next := old
	next.Enabled = patch.Enabled
	if patch.Token != "" {
		next.Token = patch.Token
	}
	if patch.URL != "" {
		next.URL = patch.URL
	}
	if patch.ChatID != "" {
		next.ChatID = strings.TrimSpace(patch.ChatID)
	}
	if meta.HasTopic || patch.Topic != "" {
		next.Topic = strings.TrimSpace(patch.Topic)
	}
	if meta.HasGroup || patch.Group != "" {
		next.Group = strings.TrimSpace(patch.Group)
	}
	return next
}

// TestNotification implements server.Backend.
func (a *App) TestNotification(ctx context.Context, channel string) error {
	return a.notify.SendTest(ctx, channel)
}

// Security implements server.Backend.  The /system page polls health every
// 15 s, so reuse a 30 s snapshot instead of forking iptables + three sendcmd
// probes on every poll.
func (a *App) Security() stewards.SecurityStatus {
	return a.sec.CheckCached(context.Background(), 30*time.Second)
}

// Vendors implements server.Backend.
func (a *App) Vendors() stewards.VendorStatus {
	// reconcileLoop refreshes this snapshot every 30 seconds.
	if st := a.vendor.Last(); st.UU.State != "" {
		return st
	}
	return a.vendor.Scan()
}

// HAState implements server.Backend.
func (a *App) HAState() stewards.HAState {
	cfg := a.store.Get()
	devs := a.Devices()
	st := stewards.HAState{
		ProxyMode: model.ModeBypass,
		Adblock:   a.adblockStatus(cfg),
		SafeMode:  a.safeMode.Load(),
		Core:      model.CoreStatus{Running: false, State: "disabled"},
		WAN:       a.mon.WAN(),
	}
	for _, d := range devs {
		if d.Online {
			st.Presence.MACs = append(st.Presence.MACs, d.MAC)
		}
	}
	st.Presence.Online = len(st.Presence.MACs) > 0
	st.Devices = devs
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return st
}

// HAAction implements server.Backend.
func (a *App) HAAction(ctx context.Context, act stewards.HAAction) error {
	if err := stewards.ValidHAAction(act); err != nil {
		return err
	}
	switch act.Action {
	case "wol":
		_, err := util.NormalizeMAC(act.MAC)
		if err != nil {
			return err
		}
		return a.wol.Wake(act.MAC, "", 9)
	case "proxy_mode":
		if model.Mode(act.Mode) != model.ModeBypass {
			return errors.New("当前公开版本仅支持 bypass 模式")
		}
		return nil
	case "adblock_pause":
		m := act.Minutes
		if m <= 0 {
			m = 5
		}
		_, err := a.PauseAdblock(m)
		return err
	case "adblock_resume":
		return a.ResumeAdblock()
	case "adblock_toggle":
		if paused, _, _ := a.dns.Paused(); paused {
			return a.ResumeAdblock()
		}
		_, err := a.PauseAdblock(5)
		return err
	case "state":
		return nil
	}
	return errors.New("unsupported action")
}

// WOLDevices implements server.Backend.
func (a *App) WOLDevices() []config.WOLDevice { return a.store.Get().WOL }

// AddWOL implements server.Backend.
func (a *App) AddWOL(d config.WOLDevice) (config.WOLDevice, error) {
	norm, err := stewards.ValidateWOLDevice(d)
	if err != nil {
		return d, err
	}
	if norm.ID == "" {
		norm.ID = norm.MAC
	}
	err = a.store.Update(func(c *config.Config) error {
		for _, x := range c.WOL {
			if x.ID == norm.ID {
				return errors.New("该编号的网络唤醒设备已存在")
			}
		}
		c.WOL = append(c.WOL, norm)
		return nil
	})
	return norm, err
}

// DeleteWOL implements server.Backend.
func (a *App) DeleteWOL(id string) error {
	return a.store.Update(func(c *config.Config) error {
		out := c.WOL[:0]
		found := false
		for _, x := range c.WOL {
			if x.ID == id {
				found = true
				continue
			}
			out = append(out, x)
		}
		if !found {
			return errors.New("未找到该网络唤醒设备")
		}
		c.WOL = out
		return nil
	})
}

// WakeWOL implements server.Backend.
func (a *App) WakeWOL(ctx context.Context, id string) error {
	for _, d := range a.store.Get().WOL {
		if d.ID == id {
			return a.wol.WakeDevice(d)
		}
	}
	return errors.New("未找到该网络唤醒设备")
}

// IPv6Rules implements server.Backend.
func (a *App) IPv6Rules() []config.IPv6Rule { return a.store.Get().IPv6 }

// AddIPv6Rule implements server.Backend.  The config store is authoritative:
// the rule is persisted first and rolled back if ip6tables rejects it, and the
// previously applied rule set is restored if persistence fails.
func (a *App) AddIPv6Rule(ctx context.Context, r config.IPv6Rule) (config.IPv6Rule, error) {
	if err := a.dpEngineBlockedErr(); err != nil {
		return r, err
	}
	a.ip6Mu.Lock()
	defer a.ip6Mu.Unlock()
	old := a.store.Get().IPv6
	// The contract makes `id` optional.  Generate a unique one before
	// validation, because ValidateIPv6Rule (correctly) requires an id.
	if strings.TrimSpace(r.ID) == "" {
		r.ID = a.nextIPv6RuleID()
	} else {
		for _, x := range old {
			if x.ID == r.ID {
				return r, fmt.Errorf("IPv6 规则编号 %q 已存在", r.ID)
			}
		}
	}
	norm, err := stewards.ValidateIPv6Rule(r)
	if err != nil {
		return r, err
	}
	next := append(append([]config.IPv6Rule(nil), old...), norm)
	if err := a.store.Update(func(c *config.Config) error { c.IPv6 = next; return nil }); err != nil {
		_ = a.ip6.Apply(ctx, old)
		return r, err
	}
	if err := a.ip6.Apply(ctx, next); err != nil {
		// Roll the persisted config back and restore the previous rules.
		_ = a.store.Update(func(c *config.Config) error { c.IPv6 = old; return nil })
		_ = a.ip6.Apply(ctx, old)
		return r, err
	}
	return norm, nil
}

// nextIPv6RuleID returns "v6-<unixnano>", disambiguated if two rules are added
// inside the same clock tick.
func (a *App) nextIPv6RuleID() string {
	used := map[string]bool{}
	for _, r := range a.store.Get().IPv6 {
		used[r.ID] = true
	}
	base := fmt.Sprintf("v6-%d", time.Now().UnixNano())
	id := base
	for i := 1; used[id]; i++ {
		id = fmt.Sprintf("%s-%d", base, i)
	}
	return id
}

// UpdateIPv6Rule implements server.Backend.  Fields omitted from patch preserve
// their current values; invalid edits or ip6tables failures roll back cleanly.
func (a *App) UpdateIPv6Rule(ctx context.Context, id string, patch server.IPv6RulePatch) (config.IPv6Rule, error) {
	if err := a.dpEngineBlockedErr(); err != nil {
		return config.IPv6Rule{}, err
	}
	a.ip6Mu.Lock()
	defer a.ip6Mu.Unlock()
	old := a.store.Get().IPv6
	idx := -1
	for i, r := range old {
		if r.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return config.IPv6Rule{}, server.ErrIPv6RuleNotFound
	}
	updated := old[idx]
	updated.Ports = slices.Clone(updated.Ports)
	if patch.Name != nil {
		updated.Name = *patch.Name
	} else if patch.Note != nil {
		updated.Name = *patch.Note
	}
	if patch.Suffix != nil {
		updated.Suffix = *patch.Suffix
	}
	if patch.Ports != nil {
		updated.Ports = slices.Clone(*patch.Ports)
	}
	if patch.Proto != nil {
		updated.Proto = *patch.Proto
	}
	if patch.Enabled != nil {
		updated.Enabled = *patch.Enabled
	}
	norm, err := stewards.ValidateIPv6Rule(updated)
	if err != nil {
		return config.IPv6Rule{}, err
	}
	next := append([]config.IPv6Rule(nil), old...)
	next[idx] = norm
	if err := a.store.Update(func(c *config.Config) error { c.IPv6 = next; return nil }); err != nil {
		_ = a.ip6.Apply(ctx, old)
		return config.IPv6Rule{}, err
	}
	if err := a.ip6.Apply(ctx, next); err != nil {
		_ = a.store.Update(func(c *config.Config) error { c.IPv6 = old; return nil })
		_ = a.ip6.Apply(ctx, old)
		return config.IPv6Rule{}, err
	}
	return norm, nil
}

// DeleteIPv6Rule implements server.Backend.
func (a *App) DeleteIPv6Rule(ctx context.Context, id string) error {
	if err := a.dpEngineBlockedErr(); err != nil {
		return err
	}
	a.ip6Mu.Lock()
	defer a.ip6Mu.Unlock()
	cur := a.store.Get().IPv6
	var kept []config.IPv6Rule
	found := false
	for _, r := range cur {
		if r.ID == id {
			found = true
			continue
		}
		kept = append(kept, r)
	}
	if !found {
		return server.ErrIPv6RuleNotFound
	}
	if err := a.store.Update(func(c *config.Config) error { c.IPv6 = kept; return nil }); err != nil {
		_ = a.ip6.Apply(ctx, cur)
		return err
	}
	if err := a.ip6.Apply(ctx, kept); err != nil {
		_ = a.store.Update(func(c *config.Config) error { c.IPv6 = cur; return nil })
		_ = a.ip6.Apply(ctx, cur)
		return err
	}
	return nil
}

// ExitSafeMode implements server.Backend.
func (a *App) ExitSafeMode(ctx context.Context) error {
	a.modeMu.Lock()
	defer a.modeMu.Unlock()
	cfg := a.store.Get()
	a.safeMode.Store(false)
	if !a.dpEngineFailed.Load() {
		if err := a.syncLocalDNSLocked(ctx, cfg); err != nil {
			a.log.Printf("standalone dns sync after exit safe mode: %v", err)
			return err
		}
	}
	return nil
}

// ---- adapters ----

type commandRunner struct{}

func (commandRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return dataplane.ExecRunner{}.Run(ctx, name, args...)
}

func miWiFiWANCounters(cmd stewards.CommandRunner) func() (stewards.WANCounterReading, bool) {
	return func() (stewards.WANCounterReading, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		raw, _, err := cmd.Run(ctx, "ubus", "call", "trafficd", "wan")
		if err != nil || len(raw) == 0 {
			return stewards.WANCounterReading{}, false
		}
		return stewards.ParseTrafficdWAN(raw)
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func appendUnique(in []string, v string) []string {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}

func removeString(in []string, v string) []string {
	out := in[:0]
	for _, x := range in {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}

var buildStamp = "dev"

// SetBuildStamp is called from main with the -ldflags injected value.
func SetBuildStamp(s string) { buildStamp = s }

func kernelVersion() string {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
