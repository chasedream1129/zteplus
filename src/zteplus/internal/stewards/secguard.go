package stewards

import (
	"bufio"
	"context"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/dataplane"
)

// CommandRunner runs the read-only sendcmd probes.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// SilentUpgrade is the 4B8 four-switch status (plus optional CloudServer.RandomUpgrade
// on models such as SR7011).  The steward only ever reads these fields; it never
// writes CloudServer/TimeUpgrade/Upgrade.
type SilentUpgrade struct {
	Known            bool   `json:"known"`
	Source           string `json:"source,omitempty"` // "" (ZTE sendcmd) | "miwifi_otapred"
	AutoUpgrade      int    `json:"auto_upgrade"`
	ScheduledUpgrade int    `json:"scheduled_upgrade"`
	TimerSwitch      int    `json:"timer_switch"`
	UpgradeUserCfgEn int    `json:"upgrade_user_cfg_en"`
	RandomUpgrade    *int   `json:"random_upgrade,omitempty"`
	AllLocked        bool   `json:"all_locked"`
	ReadOnly         bool   `json:"read_only"`
	Error            string `json:"error,omitempty"`
}

// SecurityStatus is /api/v1/security/status.
type SecurityStatus struct {
	SecGuard       bool          `json:"sec_guard"`
	ProtectedPorts []int         `json:"protected_ports"`
	LanCIDR        string        `json:"lan_cidr"`
	SilentUpgrade  SilentUpgrade `json:"silent_upgrade"`
	LastCheck      time.Time     `json:"last_check"`
}

// GuardPlane is the narrow dataplane view needed by SecGuard.
type GuardPlane interface {
	EnsureSecGuard(ctx context.Context) error
	Check(ctx context.Context) dataplane.CheckResult
}

// SecGuard owns ZTEPLUS_SEC_GUARD plus the read-only firmware switch view.
type SecGuard struct {
	mu            sync.Mutex
	dp            GuardPlane
	runner        CommandRunner
	miWiFiOTAPath string
	lan           string
	now           func() time.Time
	last          SecurityStatus
}

// NewSecGuard creates the steward.  A nil plane reports the guard as absent
// instead of faking success.
func NewSecGuard(dp GuardPlane, runner CommandRunner, lanCIDR string, now func() time.Time) *SecGuard {
	if now == nil {
		now = time.Now
	}
	return &SecGuard{dp: dp, runner: runner, lan: lanCIDR, now: now}
}

// SetMiWiFiOTAPath enables read-only MiWiFi /etc/config/otapred inspection in
// place of ZTE sendcmd probes.
func (s *SecGuard) SetMiWiFiOTAPath(path string) {
	s.mu.Lock()
	s.miWiFiOTAPath = strings.TrimSpace(path)
	s.mu.Unlock()
}

// Check refreshes SEC_GUARD presence and reads the four switch values.  It
// always forks the external probes, so callers polling a status page should
// prefer CheckCached.
func (s *SecGuard) Check(ctx context.Context) SecurityStatus {
	st := SecurityStatus{ProtectedPorts: []int{}, LanCIDR: s.lan, LastCheck: s.now()}
	if s.dp != nil {
		res := s.dp.Check(ctx)
		st.SecGuard = res.SecGuard
		if res.ProtectedPorts != nil {
			st.ProtectedPorts = res.ProtectedPorts
		}
	}
	st.SilentUpgrade = s.readSwitches(ctx)
	s.mu.Lock()
	s.last = st
	s.mu.Unlock()
	return st
}

// CheckCached returns the previous snapshot while it is younger than maxAge,
// avoiding four subprocess forks per poll.  A non-positive maxAge always runs
// a fresh Check.
func (s *SecGuard) CheckCached(ctx context.Context, maxAge time.Duration) SecurityStatus {
	if maxAge > 0 {
		s.mu.Lock()
		last := s.last
		s.mu.Unlock()
		if !last.LastCheck.IsZero() && s.now().Sub(last.LastCheck) < maxAge {
			return last
		}
	}
	return s.Check(ctx)
}

// Last returns the last check.
func (s *SecGuard) Last() SecurityStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

const sendcmdBin = "sendcmd"

func (s *SecGuard) readSwitches(ctx context.Context) SilentUpgrade {
	s.mu.Lock()
	otaPath := s.miWiFiOTAPath
	s.mu.Unlock()
	if otaPath != "" {
		raw, err := os.ReadFile(otaPath)
		if err != nil {
			return SilentUpgrade{Source: "miwifi_otapred", ReadOnly: true, Error: err.Error()}
		}
		return ParseMiWiFiOtapred(raw)
	}
	out := SilentUpgrade{ReadOnly: true}
	if s.runner == nil {
		out.Error = "sendcmd runner unavailable"
		return out
	}
	fields := map[string]int{}
	var randomUpgrade *int
	tables := []string{"CloudServer", "TimeUpgrade", "Upgrade"}
	for _, table := range tables {
		stdout, stderr, err := s.runner.Run(ctx, sendcmdBin, "1", "DB", "p", table)
		if err != nil {
			out.Error = strings.TrimSpace(string(stderr))
			if out.Error == "" {
				out.Error = err.Error()
			}
			return out
		}
		parsed := parseDBFields(stdout)
		for k, v := range parsed {
			fields[k] = v
		}
		if table == "CloudServer" {
			if rv, okr := parsed["RandomUpgrade"]; okr {
				r := rv
				randomUpgrade = &r
			}
		}
	}
	resolve := func(k string) (int, bool) {
		v, ok := fields[k]
		return v, ok
	}
	a, oka := resolve("AutoUpgrade")
	b, okb := resolve("ScheduledUpgrade")
	c, okc := resolve("TimerSwitch")
	d, okd := resolve("UpgradeUserCfgEn")
	if !oka || !okb || !okc || !okd {
		out.Error = "one or more upgrade switches missing"
		return out
	}
	out.Known = true
	out.AutoUpgrade, out.ScheduledUpgrade, out.TimerSwitch, out.UpgradeUserCfgEn = a, b, c, d
	out.RandomUpgrade = randomUpgrade
	out.AllLocked = a == 0 && b == 0 && c == 0 && d == 0 && (randomUpgrade == nil || *randomUpgrade == 0)
	return out
}

// ParseMiWiFiOtapred parses read-only MiWiFi /etc/config/otapred UCI settings.
// Per stock /usr/sbin/otapredownload, `auto` defaults to 0 (ROM auto-upgrade)
// and `plugin` defaults to 1 (system plugin auto-upgrade).
func ParseMiWiFiOtapred(raw []byte) SilentUpgrade {
	out := SilentUpgrade{Source: "miwifi_otapred", ReadOnly: true}
	inSettings := false
	foundSettings := false
	autoVal, hasAuto := 0, false
	pluginVal, hasPlugin := 1, false
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if f[0] == "config" {
			inSettings = len(f) >= 3 && f[1] == "ota" && strings.Trim(f[2], `'"`) == "settings"
			if inSettings {
				foundSettings = true
			}
			continue
		}
		if !inSettings || f[0] != "option" || len(f) < 3 {
			continue
		}
		key := strings.Trim(f[1], `'"`)
		valStr := strings.Trim(f[2], `'"`)
		switch key {
		case "auto":
			if n, err := strconv.Atoi(valStr); err == nil {
				autoVal, hasAuto = n, true
			}
		case "plugin":
			if n, err := strconv.Atoi(valStr); err == nil {
				pluginVal, hasPlugin = n, true
			}
		}
	}
	if !foundSettings && !hasAuto && !hasPlugin {
		out.Error = "otapred settings missing"
		return out
	}
	out.Known = true
	out.AutoUpgrade = autoVal
	out.ScheduledUpgrade = pluginVal
	out.AllLocked = autoVal == 0 && pluginVal == 0
	return out
}

var dmNameRE = regexp.MustCompile(`<DM\s+name="([^"]+)"`)
var dmValRE = regexp.MustCompile(`(val|value)="([^"]*)"`)

// parseDBFields extracts only numeric <DM name=... val=...> fields.  Multiple
// DMs may share one line in the stock output.
func parseDBFields(b []byte) map[string]int {
	out := map[string]int{}
	for _, line := range strings.Split(string(b), "\n") {
		names := dmNameRE.FindAllStringSubmatch(line, -1)
		vals := dmValRE.FindAllStringSubmatch(line, -1)
		if len(names) == 0 || len(names) != len(vals) {
			continue
		}
		for i := range names {
			if n, err := strconv.Atoi(strings.TrimSpace(vals[i][2])); err == nil {
				out[names[i][1]] = n
			}
		}
	}
	return out
}
