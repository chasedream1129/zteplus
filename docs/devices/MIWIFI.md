# MiWiFi 控制面实验适配（RD03 / RB06）

| 机型 | 观察到的 ROM | 内核与架构 | 资源档位 | 验证进度 |
|---|---|---|---|---|
| Xiaomi AX3000T（RD03） | 1.0.84 | Linux 5.4.171，ARM64 | `compact` | `/data/zteplus` 持久化运行、UCI `firewall.include` 幂等自启、原厂 CA DoT/DoH、本地 DNS 接管、`fw3` 头部防护链序、`IPv6Guard` 实测、联合挂载 `cgroup v1`（`memory`+`cpuset`）硬件内存隔离、物理网口探测、HWNAT/WED 保持、`iwinfo` + `trafficd` 遥测、多 VLAN 隔离、`otapred` 只读检测、只读网络概况/MCP Level-1 遥测与 **5 款官方插件（含 Market v2 直装）**均已真机验证；软重启与卸载复装待按维护窗口实测 |
| Redmi AX6000（RB06） | 1.0.67 | Linux 5.4.150，ARM64 | `standard` | `/data/zteplus` 零 DNS 劫持观察模式（`direct_clean` + 双栈 `ZTEPLUS_SEC_GUARD` 头部置顶）已真机升级验证：四核亲和力解锁、无 `memory` cgroup 零残留降级、物理网口精准探测（剔除内部虚拟口与未接线 VLAN）、HWNAT/WED 活跃流与 `pppoe-wan` `trafficd` 测速、双射频 `wl0`/`wl1` 与多 VLAN 隔离（零 `br-miot` 泄漏）、只读网络概况/MCP Level-1 遥测与 **Market v2 `lan-speed` 直装全闭环**全通；自启与纯 SLAAC IPv6 下本地 DNS 过滤待第二阶段启用 |

## 硬件探测与原生遥测能力

- **身份与档位**：通过 `v2.1.0` `internal/platform` 适配注册表注册 `MiWiFiAdapter`（优先级 `80`，低于中兴 `100`、高于通用 OpenWrt `10`），检测 `/usr/share/xiaoqiang/xiaoqiang_version`（`HARDWARE` / `ROM`），读取 `/proc/device-tree/model` 与 `/proc/mtd` 整片记录（`spi*` / `spi-nand` / `whole flash`），并探测 `/proc/cgroups` 的 `memory` 控制器状态。插件宿主动态解析 `/proc/mounts` 中的 `memory` cgroup 挂载点：在 RD03 联合挂载（`/sys/fs/cgroup` 含 `cpuset,memory`）下自动继承 `cpuset.cpus`/`cpuset.mems` 并激活内核硬限额（`cgroup_active=true`），在 RB06（内核未启用 `memory` cgroup）下自动零目录残留降级为软 RSS 监控。
- **只读 Level-1 网络与硬件遥测**：在禁用中兴 Level-3 `stock_tuning` 写入的前提下，`GET /api/v1/system/network-summary` 与 AI MCP `stock_wifi_status`/`stock_hardware_perf` 为 MiWiFi 提供 100% 只读的原生遥测（`br-lan` 双栈路由与 IPv6 状态、UCI `/etc/config/dhcp` 地址池与子网过滤租约计数、`iwinfo` 频段质量、`eth*` 统计、conntrack、`NET_RX` 核分布、RPS、`cpu-thermal` 温度与 MTD 坏块），并为 `zteplus://guide` 追加 MiWiFi 运行时说明。
- **物理以太网口探测**：零子进程解析 `/etc/config/network`（`wan`/`lan` 与 `switch_vlan` 非标签物理口）并结合 `/sys/class/net/<iface>/carrier` 读取实时链路状态，自动排除内部虚拟口（如 `eth0.6`）与无物理端口绑定的 VLAN（如 RB06 `eth0.4`），并在可用时兼容 `swconfig` 高于 1G 的协商速率读取。
- **MTK HWNAT / WED 硬件卸载遥测**：只读探测 `/sys/kernel/debug/hnat/hook_toggle`、`whnat_interface` 与 `all_entry` 活跃 `state=BIND` 流表计数，在系统页硬件能力卡片展示 `MTK HWNAT/WED` 状态而不误报中兴 `FFE`。
- **HWNAT 感知的 WAN 与终端速率**：两款机型开启 MTK HWNAT/PPE 后，绝大部分硬件转发流量绕过 `/proc/net/dev` 逻辑口计数。控制面通过 `ubus call trafficd wan` 获取平滑且包含硬件卸载的 WAN 速率与日累计字节，并通过 `iwinfo <wl*> info/assoclist` 合并 `ubus call trafficd hw` 为无线（`wl0`/`wl1`）与有线终端提供信号、协商速率、Wi-Fi 规格与实时上下行速率。
- **多 VLAN 隔离**：当 `br_iface` 为非 `br0`（如 `br-lan`）且配置 `lan_cidr` 时，同时按网桥过滤 `/proc/net/arp` 并按子网过滤共享 `/tmp/dhcp.leases`，隔离 `br-miot`/`br-guest` 等同机子网。
- **静默升级只读检测**：`SecGuard` 在 MiWiFi 下只读解析 `/etc/config/otapred`（`auto` 与 `plugin` 开关），不调用中兴 `sendcmd` 也不写入任何原厂配置。
- **平台边界**：本阶段仅面向已有 SSH 访问环境的**控制面适配**，不含小米版 `ZTEPlus-Tool` 引导流程，不触碰中兴 `config.bin`、`PluginInfo`、`QDCfg` 或 `sendcmd`。

## 防火墙、抓包与安全默认值

- **OpenWrt `fw3` 链序适配**：MiWiFi 原厂 `fw3` 防火墙在 `INPUT` 与 `FORWARD` 中段即会跳转到终结性的 `zone_lan_*` / `zone_wan_*` / `reject` 链。控制面将双栈 `ZTEPLUS_SEC_GUARD`、`ZTEPLUS_DNS6_GUARD`（IPv6 `INPUT` + `FORWARD`）与 `ZTEPLUS_FWD_GUARD`（IPv4 Anti-DoT）以头部插入（`-I`）方式挂接在所有区链屏障之前，并在检测到旧版尾部漂移时自动先删后插归位；`IPv6Guard` 与 `SideStore` 也同步识别 OpenWrt `fw3` `FORWARD` 屏障链。
- **抓包与界面中立化**：AI MCP `net_capture` 自动将空值、`"lan"`、`"br0"` 映射为实际配置的 `dataplane.br_iface`（`br-lan`）并提示硬件卸载对抓包可见性的影响；系统维护页按 `vendor` 展示 MiWiFi 固件升级与 SSH 恢复提示，不再引导中兴专属备份或工具流程。
- **显式目录与网络参数**：必须显式指定位于 `/Plugin/zteplus` 之外的绝对路径 `--data-dir` 或 `ZTEPLUS_DATA_DIR`，并提供已有的配置文件（默认 `<data-dir>/config/config.json`）。若配置中写明 `data_dir`，须与启动参数一致；可在目标机上使用 `--check` 做只读校验。必须显式填写 `dataplane.br_iface`、`dataplane.bind_address` 与 `dataplane.lan_cidr`（两台样机 LAN 桥均为 `br-lan`）。
- **默认安全值**：省略对应字段时，MiWiFi 默认绑定 `127.0.0.1:9099`、`default_role=direct_clean`、`adblock.enabled=false`，且关闭在线自更新（`update.online_enabled=false`、`update.auto_check=false`），避免误拉取仅面向中兴机型的官方发布包；离线 `.xz` 自更新产物（`zteplus.xz` + `zteplus.xz.sha256`）与 MiWiFi 启动脚本校验格式原生对齐。
- **运行面边界**：`GET /api/v1/system/info` 与诊断包返回探测到的 MiWiFi ROM、`firmware_baseline` 为空、`features.stock_tuning` 为 `false`，安全护盾动态上报受保护的控制面与 DNS 端口而不包含中兴 `8085`/`8086`。启用本地 DNS 后会监听 `:1054` 并按 `br_iface` 挂接 `PREROUTING`；`/data` 与 `/Plugin`、`/status` 共同受 2.5 MiB 剩余空间底线与包维护锁保护。

## 双机真机实测摘要

- **RD03（`mt7981` 2 核 / `compact`）**：`4 MiB` 字典 `CRC32` `xz` 包（约 `3.4 MiB`）存放于 `/data/zteplus/bin/zteplus.xz`，解压运行于 `/var/run/zteplus`（`tmpfs`）。实测常驻 `VmRSS ≈ 16.2 MiB`、双核亲和力 `0-1`、SNTP 校时正常、`/data` 剩余约 `16.1 MiB`；`hardware.ports` 正确识别 4 个物理千兆口（`eth0.4` WAN + `eth0.1..3` LAN）；双栈 `ZTEPLUS_SEC_GUARD` / `ZTEPLUS_DNS6_GUARD` 与 `IPv6Guard`（`ZTEPLUS_IPV6_ALLOW`）均精确位于 `INPUT`/`FORWARD` 头部且尾部 0 残留；只读 `network-summary`、诊断包导出与 MCP 18 项只读工具全通；通过社区插件市场 v2 直装 `lan-speed` 及实测 `ddns`/`net-capture`/`smart-qos`/`home-dns` 共 5 款官方插件全生命周期通过，全部激活联合挂载 `cgroup v1` 硬限额（`cgroup_active=true`，单插件 `VmRSS ≈ 5.5–7.1 MiB`）。
- **RB06（`mt7986` 4 核 / `standard` / 无 `memory` cgroup）**：以零 DNS 劫持观察模式原地升级实测常驻 `VmRSS ≈ 15.7 MiB`、四核亲和力 `0-3`、CPU `< 1%`、SNTP 校时正常、`/data` 剩余约 `29.1 MiB`；`hardware.ports` 精确识别 4 个物理口（`eth1.5` WAN + `eth0.1..3` LAN，自动剔除内部 `eth0.6` 与未接线 `eth0.4`）；双栈 `ZTEPLUS_SEC_GUARD` 位于 `INPUT` 第 1–2 位，零 DNS 劫持规则；`MTK HWNAT/WED` 活跃百余条 `BIND` 流表与 `pppoe-wan` `trafficd` 计数完整生效，2.4G（`wl1`）/ 5G（`wl0`）双射频及 Wi-Fi 5/6 终端遥测正常，严格过滤 `br-miot` 子网；只读 `network-summary`（识别 `br-lan` 全局 IPv6）、MCP 18 项只读工具与社区插件市场 v2 直装 `lan-speed`（`VmRSS ≈ 5.7 MiB`，无 `memcg` 零目录残留）全通，既有生产业务与原厂硬件转发零干扰。
- **已知硬件卸载说明与待验项**：与中兴 FFE 一致，终端暂停（`ZTEPLUS_PAUSED`）会立即阻断新连接，但已建立并进入 MTK HWNAT `BIND` 表的存量流会在硬件老化周期后断开。待验项包括：RD03 软/冷重启自动拉起与一键卸载复装闭环；RB06 第二阶段开启 UCI 自启与纯 SLAAC IPv6 下本地 DNS 过滤实测。
