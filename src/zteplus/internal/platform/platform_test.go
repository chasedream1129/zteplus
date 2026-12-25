package platform

import (
	"context"
	"io/fs"
	"os"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"zteplus/internal/hwprofile"
)

type fakeFileInfo struct {
	name string
	dir  bool
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o444 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.dir }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeDirEntry struct {
	name string
	dir  bool
}

func (d fakeDirEntry) Name() string               { return d.name }
func (d fakeDirEntry) IsDir() bool                { return d.dir }
func (d fakeDirEntry) Type() fs.FileMode          { return 0 }
func (d fakeDirEntry) Info() (fs.FileInfo, error) { return fakeFileInfo{name: d.name, dir: d.dir}, nil }

type memFS struct {
	files map[string][]byte
	dirs  map[string][]fs.DirEntry
}

func (m memFS) ReadFile(path string) ([]byte, error) {
	if b, ok := m.files[path]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (m memFS) Stat(path string) (os.FileInfo, error) {
	if _, ok := m.files[path]; ok {
		return fakeFileInfo{name: path}, nil
	}
	if _, ok := m.dirs[path]; ok {
		return fakeFileInfo{name: path, dir: true}, nil
	}
	return nil, os.ErrNotExist
}

func (m memFS) ReadDir(path string) ([]os.DirEntry, error) {
	if entries, ok := m.dirs[path]; ok {
		return entries, nil
	}
	return nil, os.ErrNotExist
}

func saveRegistry(t *testing.T) {
	t.Helper()
	registryMu.RLock()
	orig := slices.Clone(registry)
	registryMu.RUnlock()
	t.Cleanup(func() {
		registryMu.Lock()
		registry = orig
		registryMu.Unlock()
	})
}

type mockMiWiFiAdapter struct{}

func (mockMiWiFiAdapter) Name() string              { return "miwifi" }
func (mockMiWiFiAdapter) DisplayName() string       { return "MiWiFi Fork" }
func (mockMiWiFiAdapter) SupportsStockTuning() bool { return false }
func (mockMiWiFiAdapter) DefaultDataDir() string    { return "/data/miwifi-zteplus" }
func (mockMiWiFiAdapter) DefaultLANBridge() string  { return "br-lan" }
func (mockMiWiFiAdapter) Detect(_ context.Context, r hwprofile.FSReader) bool {
	_, err := r.Stat("/etc/miwifi_version")
	return err == nil
}
func (mockMiWiFiAdapter) ProbeHardware(ctx context.Context, r hwprofile.FSReader, cmd hwprofile.CmdRunner) hwprofile.Profile {
	return hwprofile.Probe(ctx, r, cmd)
}

type stubAdapter struct {
	name     string
	match    bool
	dataDir  string
	lanBr    string
	stockTun bool
}

func (s stubAdapter) Name() string              { return s.name }
func (s stubAdapter) DisplayName() string       { return s.name }
func (s stubAdapter) SupportsStockTuning() bool { return s.stockTun }
func (s stubAdapter) DefaultDataDir() string    { return s.dataDir }
func (s stubAdapter) DefaultLANBridge() string  { return s.lanBr }
func (s stubAdapter) Detect(context.Context, hwprofile.FSReader) bool {
	return s.match
}
func (s stubAdapter) ProbeHardware(ctx context.Context, r hwprofile.FSReader, cmd hwprofile.CmdRunner) hwprofile.Profile {
	return hwprofile.Probe(ctx, r, cmd)
}

func TestBuiltinAdaptersAndOrder(t *testing.T) {
	saveRegistry(t)
	names := RegisteredNames()
	want := []string{"zte", "miwifi", "generic"}
	if !slices.Equal(names, want) {
		t.Fatalf("RegisteredNames() = %v, want %v", names, want)
	}
	// Mutating the returned slice must not affect the registry.
	names[0] = "tampered"
	if RegisteredNames()[0] != "zte" {
		t.Fatal("RegisteredNames returned mutable backing slice")
	}

	zte, ok := ResolveByName("ZTE")
	if !ok || zte.Name() != "zte" || zte.DisplayName() == "" || !zte.SupportsStockTuning() ||
		zte.DefaultDataDir() != "/Plugin/zteplus" || zte.DefaultLANBridge() != "br0" {
		t.Fatalf("unexpected zte adapter: ok=%v adapter=%#v", ok, zte)
	}
	gen, ok := ResolveByName(" generic ")
	if !ok || gen.Name() != "generic" || gen.DisplayName() == "" || gen.SupportsStockTuning() ||
		gen.DefaultDataDir() != "/data/zteplus" || gen.DefaultLANBridge() != "br-lan" {
		t.Fatalf("unexpected generic adapter: ok=%v adapter=%#v", ok, gen)
	}
	if _, ok := ResolveByName("missing"); ok {
		t.Fatal("expected missing adapter lookup to return false")
	}
	if _, ok := ResolveByName("   "); ok {
		t.Fatal("expected empty adapter lookup to return false")
	}
}

func TestResolveDetectionAndFallback(t *testing.T) {
	saveRegistry(t)
	ctx := context.Background()

	// ZTE wins over generic when /proc/capability/boardtype exists alongside Linux markers.
	zteFS := memFS{
		files: map[string][]byte{
			"/proc/capability/boardtype": []byte("type: SR7100\ntotalram: 512M\ncpuprocess: 2\n"),
			"/etc/os-release":            []byte("ID=linux\n"),
			"/proc/version":              []byte("Linux version 5.4\n"),
			"/proc/meminfo":              []byte("MemTotal: 420000 kB\n"),
			"/proc/cpuinfo":              []byte("Features : aes pmull\n"),
		},
	}
	got := Resolve(ctx, zteFS)
	if got.Name() != "zte" {
		t.Fatalf("Resolve(zteFS) = %q, want zte", got.Name())
	}
	wantHW := hwprofile.Probe(ctx, zteFS, nil)
	gotHW := got.ProbeHardware(ctx, zteFS, nil)
	if !reflect.DeepEqual(gotHW, wantHW) {
		t.Fatalf("ZTEAdapter.ProbeHardware mismatch:\ngot:  %+v\nwant: %+v", gotHW, wantHW)
	}

	// Generic Linux/OpenWrt matches when boardtype is absent.
	for _, marker := range []string{"/etc/openwrt_release", "/etc/os-release", "/proc/version"} {
		genFS := memFS{
			files: map[string][]byte{
				marker:          []byte("present\n"),
				"/proc/meminfo": []byte("MemTotal: 1000000 kB\n"),
				"/proc/cpuinfo": []byte("processor\t: 0\nprocessor\t: 1\nFeatures\t: aes\n"),
			},
			dirs: map[string][]fs.DirEntry{
				"/sys/bus/usb/devices": {
					fakeDirEntry{name: "usb1", dir: true},
					fakeDirEntry{name: "1-0:1.0", dir: true},
					fakeDirEntry{name: "1-1", dir: true},
				},
			},
		}
		g := Resolve(ctx, genFS)
		if g.Name() != "generic" {
			t.Fatalf("Resolve(%s) = %q, want generic", marker, g.Name())
		}
		if g.SupportsStockTuning() {
			t.Fatalf("generic adapter should not support stock tuning")
		}
		hw := g.ProbeHardware(ctx, genFS, nil)
		if hw.CPUCores != 2 || !hw.HasAESCE || !hw.USB.Present || hw.USB.ConnectedDevices != 1 || !hw.HasCapability(hwprofile.CapUSB) {
			t.Fatalf("unexpected generic ProbeHardware result: %+v", hw)
		}
	}

	// Empty FS (non-Linux dev host) falls back to ZTEAdapter.
	empty := memFS{}
	fallback := Resolve(nil, empty)
	if fallback.Name() != "zte" {
		t.Fatalf("Resolve(empty) = %q, want zte fallback", fallback.Name())
	}
	// ResolveByName overrides detection even on an empty FS.
	forced, ok := ResolveByName("generic")
	if !ok || forced.Name() != "generic" {
		t.Fatalf("ResolveByName(generic) = (%v, %v), want generic", forced, ok)
	}
}

func TestExternalAdapterRegistrationOverridesPriority(t *testing.T) {
	saveRegistry(t)
	ctx := context.Background()

	// Invalid registrations are safely ignored.
	Register(500, nil)
	Register(500, func() Adapter { return nil })
	Register(500, func() Adapter { return stubAdapter{name: "  "} })
	if got := RegisteredNames(); !slices.Equal(got, []string{"zte", "miwifi", "generic"}) {
		t.Fatalf("invalid registrations mutated registry: %v", got)
	}

	// Simulate dropping a single platform_miwifi.go file calling Register.
	Register(200, func() Adapter { return mockMiWiFiAdapter{} })
	if got := RegisteredNames(); !slices.Equal(got, []string{"miwifi", "zte", "generic"}) {
		t.Fatalf("RegisteredNames() = %v, want [miwifi zte generic]", got)
	}

	miwifiFS := memFS{
		files: map[string][]byte{
			"/etc/miwifi_version":        []byte("1.0.0\n"),
			"/proc/capability/boardtype": []byte("type: SR7100\n"),
			"/etc/os-release":            []byte("ID=openwrt\n"),
		},
	}
	got := Resolve(ctx, miwifiFS)
	if got.Name() != "miwifi" || got.DefaultLANBridge() != "br-lan" || got.SupportsStockTuning() {
		t.Fatalf("expected miwifi adapter to take precedence, got %#v", got)
	}

	// Re-registering the same name at lower priority updates ordering without duplicates.
	Register(5, func() Adapter { return mockMiWiFiAdapter{} })
	if names := RegisteredNames(); !slices.Equal(names, []string{"zte", "generic", "miwifi"}) {
		t.Fatalf("RegisteredNames after priority downgrade = %v, want [zte generic miwifi]", names)
	}
	if resolved := Resolve(ctx, miwifiFS); resolved.Name() != "zte" {
		t.Fatalf("expected zte to win after miwifi priority downgrade, got %q", resolved.Name())
	}
}

func TestRegistryConcurrencySafety(t *testing.T) {
	saveRegistry(t)
	ctx := context.Background()
	fsys := memFS{files: map[string][]byte{"/etc/os-release": []byte("ID=linux\n")}}

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 50 {
				name := "custom-a"
				if (id+j)%2 == 1 {
					name = "custom-b"
				}
				Register(50+(j%30), func() Adapter {
					return stubAdapter{name: name, match: j%3 == 0, dataDir: "/data/" + name, lanBr: "br-lan"}
				})
				_ = RegisteredNames()
				if a := Resolve(ctx, fsys); a == nil {
					t.Errorf("Resolve returned nil")
				}
				_, _ = ResolveByName(name)
			}
		}(i)
	}
	wg.Wait()
}
