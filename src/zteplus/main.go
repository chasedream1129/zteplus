// Command zteplus is the single static control-plane daemon for BE5100
// (ZXSLC SR7100) firmware V1.0.0.4B8.8000+.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"zteplus/internal/app"
	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/platform"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

// Injected at build time:
//
//	-ldflags "-X main.buildVersion=... -X zteplus/internal/model.Version=... -X main.buildCommit=... -X zteplus/internal/clock.BuildEpochUnix=..."
var (
	buildVersion = "2.0.0"
	buildCommit  = "unknown"
)

func main() {
	if buildVersion != "" {
		model.Version = buildVersion
	} else {
		buildVersion = model.Version
	}
	if handled, code := maybeDispatchBuiltinApplet(os.Args, os.Stdout, os.Stderr); handled {
		os.Exit(code)
	}
	if err := run(); err != nil {
		log.Printf("fatal: %v", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		dataDir    = flag.String("data-dir", "", "persistent data root directory (env: "+config.EnvDataDir+", default: "+config.DefaultDataDir+")")
		cfgPath    = flag.String("config", "", "config file path (default: <data-dir>/config/config.json)")
		runtimeDir = flag.String("runtime-dir", "", "64 MiB tmpfs runtime directory")
		panelDir   = flag.String("panel-dir", "", "optional static web asset directory (compat flag)")
		listen     = flag.String("listen", "", "HTTP listen address (default 0.0.0.0:9099)")
		devMock    = flag.Bool("dev-mock", false, "run a fully simulated router on 127.0.0.1:9099 (requires -tags devmock)")
		noClock    = flag.Bool("no-clock-write", false, "read-only clock guard: never adjust the system clock or query SNTP (smoke tests)")
		showVer    = flag.Bool("version", false, "print version and exit")
		check      = flag.Bool("check", false, "validate the config file and exit")
		sha256File = flag.String("sha256", "", "print SHA-256 hex digest of a file (sha256sum format) and exit")
	)
	flag.Parse()
	if *sha256File != "" {
		sum, err := util.SHA256File(*sha256File)
		if err != nil {
			return err
		}
		fmt.Printf("%s  %s\n", sum, filepath.Base(*sha256File))
		return nil
	}
	if flag.NArg() != 0 {
		return runControl(*runtimeDir, flag.Args())
	}

	if *showVer {
		fmt.Printf("zteplus %s (%s) api=%s firmware>=%s\n",
			buildVersion, buildCommit, model.APIVersion, model.FirmwareBaseline)
		return nil
	}

	logger := log.New(os.Stderr, "zteplus ", log.LstdFlags|log.Lmsgprefix)

	if *devMock {
		return runDevMock(logger, *listen)
	}

	if *check {
		plat := platform.Resolve(context.Background(), nil)
		options := config.FileOptions{DataDir: *dataDir, ExplicitPlatform: plat.Name() == "miwifi"}
		path := *cfgPath
		if path == "" {
			path = config.ConfigPathForDataDir(*dataDir)
		}
		cfg, err := options.ValidateFile(path)
		if err != nil {
			return err
		}
		fmt.Printf("config OK: %s\nlisten=%s runtime=%s\n",
			path, cfg.Listen, cfg.RuntimeDir)
		return nil
	}

	// Escape stock pluginmgr's Cpus_allowed_list: 0 affinity trap before
	// probing hardware or starting daemon goroutines. Online OTA updates replace
	// zteplus.xz without updating /Plugin/apps/zteplus/init.sh, so doing this
	// in Go covers existing routers automatically while skipping short-lived
	// CLI subcommands (--version, ctl, --check, --dev-mock).
	if err := core.UnlockAllCPUs(); err != nil {
		logger.Printf("cpu affinity unlock: %v", err)
	}

	// Probe router platform & hardware tier (standard 512M / pro 1G / ultra 2G+)
	// and set a matching soft Go heap limit unless GOMEMLIMIT is pinned.
	plat := platform.Resolve(context.Background(), nil)
	hw := plat.ProbeHardware(context.Background(), nil, nil)
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(int64(hw.EffectiveLimits().GoMemoryLimitMB) << 20)
	}
	if n, ok := selectGOMAXPROCS(os.Getenv("GOMAXPROCS"), core.OnlineCPUs(), hw.CPUCores); ok {
		runtime.GOMAXPROCS(n)
	}

	var builtinBoxPath string
	builtinApplets := builtinAppletNames()
	if len(builtinApplets) > 0 {
		if exe, err := os.Executable(); err == nil {
			builtinBoxPath = exe
		}
	}

	ensureRuntimeTmpDir(*runtimeDir, logger)
	a, err := app.New(app.Options{
		DataDir: *dataDir, ConfigPath: *cfgPath, RuntimeDir: *runtimeDir, PanelDir: *panelDir,
		Listen: *listen, Logger: logger, NoClockWrite: *noClock,
		Platform: plat, Hardware: &hw,
		BuiltinBoxPath: builtinBoxPath, BuiltinApplets: builtinApplets,
	})
	if err != nil {
		return err
	}
	ensureRuntimeTmpDir(a.Store().Get().RuntimeDir, logger)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	app.SetBuildStamp(buildVersion + "+" + buildCommit)
	if err := a.Start(ctx); err != nil {
		return err
	}
	controlErr := a.StartControl(ctx)
	if controlErr != nil {
		logger.Printf("local control: %v", controlErr)
	}
	cfg := a.Store().Get()
	restart := make(chan struct{}, 1)
	srv := server.New(a, server.Config{
		Restart:     func() { restart <- struct{}{} },
		Listen:      cfg.Listen,
		PanelDir:    cfg.PanelDir,
		SessionTTL:  time.Duration(cfg.Auth.SessionTTLHours) * time.Hour,
		MaxFailures: cfg.Auth.LoginMaxFailures,
		Window:      time.Duration(cfg.Auth.LoginWindowSeconds) * time.Second,
		Lockout:     time.Duration(cfg.Auth.LoginLockoutSeconds) * time.Second,
		Logger:      logger,
	})
	a.SetAuthResetHook(srv.InvalidateAllSessions)
	consoleProbe := func(checkCtx context.Context) error {
		return probeLocalConsoleHealth(checkCtx, srv.ListenAddr())
	}
	a.SetUpdateStopHook(stop)
	a.SetUpdateHealthCheck(func(checkCtx context.Context) error {
		if controlErr != nil {
			return controlErr
		}
		if err := a.CheckUpgradeServices(checkCtx); err != nil {
			return err
		}
		return probeLocalConsoleHealth(checkCtx, srv.ListenAddr())
	})
	a.SetUpdateRestartHook(func() {
		select {
		case restart <- struct{}{}:
		default:
		}
	})
	logger.Printf("zteplus %s listening on %s (mode=%s tier=%s)", buildVersion, cfg.Listen, model.ModeBypass, hw.Tier)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start(ctx) }()
	if controlErr != nil {
		consoleProbe = nil
	}
	go a.ActivatePlugins(ctx, consoleProbe)

	relaunch, runErr := waitDaemon(ctx, stop, restart, errCh, logger)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := a.Close(shutdownCtx); err != nil {
		logger.Printf("shutdown: %v", err)
	}
	if relaunch {
		rtDir := a.Store().Get().RuntimeDir
		exe, err := prepareRelaunch(rtDir, os.Executable, logger)
		if err != nil {
			return err
		}
		args := append([]string(nil), os.Args...)
		args[0] = exe
		return syscall.Exec(exe, args, os.Environ())
	}
	return runErr
}

func waitDaemon(ctx context.Context, stop context.CancelFunc, restart <-chan struct{}, errCh <-chan error, logger *log.Logger) (relaunch bool, runErr error) {
	select {
	case <-restart:
		relaunch = true
		if stop != nil {
			stop()
		}
	case <-ctx.Done():
		if logger != nil {
			logger.Printf("shutdown signal received; restoring stock direct path")
		}
	case err := <-errCh:
		if err != nil {
			if logger != nil {
				logger.Printf("http server error: %v", err)
			}
			runErr = err
			if stop != nil {
				stop()
			}
		}
	}
	return relaunch, runErr
}

func probeLocalConsoleHealth(ctx context.Context, listenAddr string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		return fmt.Errorf("invalid listen address %q", listenAddr)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	probeURL := "http://" + net.JoinHostPort(host, port) + "/api/v1/auth/state"
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return err
	}
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: tr}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("console health probe returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ensureRuntimeTmpDir directs Go's os.TempDir() (used by multipart upload
// parsing and temp files) to <runtimeDir>/tmp when TMPDIR is unset, keeping
// uploads off the small 20 MiB root /tmp on OTA-upgraded routers whose older
// init.sh does not export TMPDIR.
func ensureRuntimeTmpDir(runtimeDir string, logger *log.Logger) {
	if os.Getenv("TMPDIR") != "" || runtimeDir == "" {
		return
	}
	tmpDir := filepath.Join(runtimeDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		if logger != nil {
			logger.Printf("tmpdir: mkdir %s: %v", tmpDir, err)
		}
		return
	}
	_ = os.Chmod(tmpDir, 0o700)
	if err := os.Setenv("TMPDIR", tmpDir); err != nil && logger != nil {
		logger.Printf("tmpdir: set TMPDIR=%s: %v", tmpDir, err)
	}
}

// promoteRename is a package-internal hook for testing rename failures.
var promoteRename = os.Rename

// promoteNextBinary atomically replaces <RuntimeDir>/bin/zteplus with the
// pre-validated .next image before syscall.Exec.  Both files live on the same
// tmpfs, so os.Rename is atomic and the panel can switch binaries after an
// update or rollback without touching JFFS2.  If zteplus.next exists and cannot
// be promoted, it returns an error so run() exits non-zero and init.sh triggers
// automatic rollback instead of silently relaunching the old binary.
func promoteNextBinary(runtimeDir, current string, logger *log.Logger) (string, error) {
	next := filepath.Join(runtimeDir, "bin", "zteplus.next")
	st, err := os.Stat(next)
	if err != nil {
		if os.IsNotExist(err) {
			// In Layout 2 Direct-ELF self-update mode, zteplus.new is renamed
			// over the running binary and no tmpfs zteplus.next is staged. On
			// Linux, /proc/self/exe then carries a " (deleted)" suffix.
			if cleaned, ok := strings.CutSuffix(current, " (deleted)"); ok {
				if cst, cerr := os.Stat(cleaned); cerr == nil && cst.Mode().IsRegular() {
					return cleaned, nil
				}
			}
			return current, nil
		}
		return "", fmt.Errorf("update: stat zteplus.next: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return "", fmt.Errorf("update: invalid zteplus.next (mode=%v size=%d)", st.Mode(), st.Size())
	}
	target := filepath.Join(runtimeDir, "bin", "zteplus")
	if err := os.Chmod(next, 0o755); err != nil && logger != nil {
		logger.Printf("update: chmod zteplus.next: %v", err)
	}
	if err := promoteRename(next, target); err != nil {
		if logger != nil {
			logger.Printf("update: activate zteplus.next failed: %v", err)
		}
		return "", fmt.Errorf("update: activate zteplus.next: %w", err)
	}
	if logger != nil {
		logger.Printf("update: activated %s", target)
	}
	return target, nil
}

// prepareRelaunch records the relaunch uptime BEFORE resolving or promoting
// zteplus.next so that a promotion failure after long daemon uptime still
// triggers init.sh's 60 s early-crash automatic rollback to .prev.
func prepareRelaunch(runtimeDir string, executable func() (string, error), logger *log.Logger) (string, error) {
	recordRelaunchUptime(runtimeDir)
	exe, err := executable()
	if err != nil {
		return "", err
	}
	return promoteNextBinary(runtimeDir, exe, logger)
}

// recordRelaunchUptime writes the current monotonic /proc/uptime seconds to
// <RuntimeDir>/bin/.relaunch-uptime before promoting zteplus.next and calling
// syscall.Exec so init.sh accurately measures early crashes or switch failures
// after an in-place live self-update.
func recordRelaunchUptime(runtimeDir string) {
	if runtimeDir == "" {
		return
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(raw)); len(fields) > 0 {
			if sec, _, ok := strings.Cut(fields[0], "."); ok && sec != "" {
				stamp = sec
			} else if fields[0] != "" {
				stamp = fields[0]
			}
		}
	}
	_ = os.WriteFile(filepath.Join(runtimeDir, "bin", ".relaunch-uptime"), []byte(stamp+"\n"), 0o600)
}

func runControl(dir string, args []string) error {
	if dir == "" {
		dir = config.DefaultRuntimeDir()
	}
	if len(args) > 0 && args[0] == "ctl" {
		args = args[1:]
	}
	path := strings.Join(args, "/")
	method := http.MethodGet
	if len(args) == 5 && args[0] == "plugins" && args[1] == "rescue" {
		path = "plugins/rescue"
	}
	var body io.Reader
	switch path {
	case "plugins/rescue":
		if len(args) != 5 || args[0] != "plugins" || args[1] != "rescue" {
			return fmt.Errorf("usage: zteplus ctl plugins rescue stop|revoke|remove|rollback <id> <etag>")
		}
		path += "?" + url.Values{"op": {args[2]}, "id": {args[3]}, "etag": {args[4]}}.Encode()
		method = http.MethodPost
	case "status", "doctor", "metrics", "devices", "plugins", "plugins/inventory", "adblock", "adblock/sources":
	case "adblock/easylistchina", "adblock/easyprivacy", "plugins/disable-all", "plugins/recover":
		method = http.MethodPost
	case "auth/reset-password":
		method = http.MethodPost
		body = io.LimitReader(os.Stdin, 4096)
	default:
		return fmt.Errorf("usage: zteplus ctl status|doctor|metrics|devices|plugins [inventory|disable-all|recover|rescue <op> <id> <etag>]|adblock [sources|easylistchina|easyprivacy]|auth reset-password")
	}
	client := http.Client{Timeout: 150 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "control", "ctl.sock"))
		},
	}}
	req, err := http.NewRequest(method, "http://local/"+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("control: %s", resp.Status)
	}
	return nil
}

func selectGOMAXPROCS(envVal string, onlineCores, hwCores int) (int, bool) {
	if n, err := strconv.Atoi(strings.TrimSpace(envVal)); err == nil && n > 0 {
		return 0, false
	}
	if onlineCores >= 1 && onlineCores <= 1024 {
		return onlineCores, true
	}
	if hwCores >= 1 && hwCores <= 1024 {
		return hwCores, true
	}
	return 0, false
}
