package platform

import (
	"context"
	"testing"

	"zteplus/internal/hwprofile"
)

func TestMiWiFiAdapterDetectionAndProbeRD03(t *testing.T) {
	saveRegistry(t)
	ctx := context.Background()

	rd03FS := memFS{
		files: map[string][]byte{
			"/usr/share/xiaoqiang/xiaoqiang_version": []byte("config core 'version'\n\toption ROM '1.0.84'\n\toption HARDWARE 'RD03'\n"),
			"/etc/openwrt_release":                   []byte("DISTRIB_ID='OpenWrt'\n"),
			"/proc/device-tree/model":                []byte("MediaTek MT7981 RFB\x00"),
			"/proc/meminfo":                          []byte("MemTotal: 240000 kB\n"),
			"/proc/cpuinfo":                          []byte("processor\t: 0\nprocessor\t: 1\nFeatures\t: fp asimd aes pmull\n"),
			"/proc/mtd":                              []byte("dev:    size   erasesize  name\nmtd0: 08000000 00020000 \"spi0.0\"\n"),
			"/proc/cgroups":                          []byte("#subsys_name\thierarchy\tnum_cgroups\tenabled\nmemory\t1\t4\t1\n"),
			"/proc/modules":                          []byte("mt_wifi 6000000 1 - Live 0x0\n"),
			"/sys/kernel/debug/hnat/hook_toggle":     []byte("1\n"),
			"/sys/kernel/debug/hnat/whnat_interface": []byte("wl0\nwl1\n"),
			"/sys/kernel/debug/hnat/all_entry":       []byte("entry=1 state=BIND\nentry=2 state=BIND\nentry=3 state=UNBIND\n"),
			"/etc/config/network": []byte(`
config interface 'wan'
	option ifname 'eth0.4'
config interface 'lan'
	option ifname 'eth0.1 eth0.2 eth0.3 eth0.6'
config switch_vlan
	option vlan '1'
	option ports '1 6t'
config switch_vlan
	option vlan '2'
	option ports '2 6t'
config switch_vlan
	option vlan '3'
	option ports '3 6t'
config switch_vlan
	option vlan '4'
	option ports '4 6t'
`),
			"/sys/class/net/eth0.4/carrier": []byte("1\n"),
			"/sys/class/net/eth0.1/carrier": []byte("1\n"),
			"/sys/class/net/eth0.2/carrier": []byte("0\n"),
			"/sys/class/net/eth0.3/carrier": []byte("0\n"),
		},
	}

	got := Resolve(ctx, rd03FS)
	if got.Name() != "miwifi" || got.SupportsStockTuning() || got.DefaultLANBridge() != "br-lan" || got.DefaultDataDir() != "/data/zteplus" {
		t.Fatalf("unexpected resolved MiWiFi adapter: %#v", got)
	}

	p := got.ProbeHardware(ctx, rd03FS, nil)
	if !p.IsMiWiFi() || p.BoardType != "RD03" || p.FirmwareVersion != "1.0.84" {
		t.Fatalf("unexpected MiWiFi identity: %+v", p)
	}
	if p.Tier != hwprofile.TierCompact || p.FlashMB != 128 || p.FFEMaxFlows != 0 || p.WiFiVendor != "mediatek" || !p.HasAESCE {
		t.Fatalf("unexpected MiWiFi hardware metrics: %+v", p)
	}
	if p.MemoryCgroup == nil || !*p.MemoryCgroup {
		t.Fatalf("expected memory_cgroup=true, got %v", p.MemoryCgroup)
	}
	if p.OffloadEngine != "mtk_hnat_wed" || p.OffloadActive == nil || !*p.OffloadActive || p.OffloadFlows != 2 {
		t.Fatalf("unexpected HWNAT offload state: engine=%q active=%v flows=%d", p.OffloadEngine, p.OffloadActive, p.OffloadFlows)
	}
	if len(p.Ports) != 4 || p.Ports[0].Name != "eth0.4" || p.Ports[0].Role != "wan" || !p.Ports[0].LinkUp {
		t.Fatalf("expected 4 physical switch ports (eth0.6 filtered out), got %+v", p.Ports)
	}
	if !p.HasCapability(hwprofile.CapWiFiMediaTek) || !p.HasCapability(hwprofile.CapAESCE) {
		t.Fatalf("missing expected capabilities: %v", p.Capabilities)
	}
}

func TestMiWiFiAdapterRB06NoMemcgAndFlash(t *testing.T) {
	saveRegistry(t)
	ctx := context.Background()

	rb06FS := memFS{
		files: map[string][]byte{
			"/usr/share/xiaoqiang/xiaoqiang_version": []byte("config core 'version'\n\toption ROM '1.0.67'\n\toption HARDWARE 'RB06'\n"),
			"/proc/device-tree/model":                []byte("MediaTek MT7986a RFB\x00"),
			"/proc/meminfo":                          []byte("MemTotal: 450000 kB\n"),
			"/proc/mtd":                              []byte("dev:    size   erasesize  name\nmtd0: 08000000 00020000 \"whole flash\"\n"),
			"/proc/cgroups":                          []byte("#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpuset\t1\t1\t1\n"),
		},
	}

	got := Resolve(ctx, rb06FS)
	if got.Name() != "miwifi" {
		t.Fatalf("Resolve(rb06FS) = %q, want miwifi", got.Name())
	}
	p := got.ProbeHardware(ctx, rb06FS, nil)
	if p.Tier != hwprofile.TierStandard || p.FlashMB != 128 || p.BoardType != "RB06" {
		t.Fatalf("unexpected RB06 profile: %+v", p)
	}
	if p.MemoryCgroup == nil || *p.MemoryCgroup {
		t.Fatalf("expected memory_cgroup=false on kernel without memcg, got %v", p.MemoryCgroup)
	}
}
