# 真机硬件档案与适配案例（`docs/devices/`）

本目录按硬件型号归档每一款已完成实机摸底与验证的中兴路由器档案（全部数据均经严格脱敏，不含 SN、MAC、密码或真实 `config.bin`）。

> 兼容性总表与宿主机支持请查阅 [`docs/COMPATIBILITY.md`](../COMPATIBILITY.md)；为新机型提交适配 PR 请先阅读 [`docs/DEVICE-ADAPTATION.md`](../DEVICE-ADAPTATION.md)。

各档案记录对应版本的实测条件。表中装后余量以当时的安装布局为准。`v2.0.0` 计划随正式版提供插件 Beta，发布后按[机主复验回执](../design/DEVICE-VALIDATION.md)补充记录，不能把下表的历史验收当作新版插件已通过实机测试。

---

## 真机硬件横评与验收范围

| 型号（后台代号） | 支持级别 / 运行档位 | SoC & 架构 | 内核 | 内存 / 扩展分区 | 无线方案 | 开机自启机制 | 验证固件 | 详细档案 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **中兴问天 BE7200 Max**<br />`ZXSLC SR7420` | Tier 2 完整版<br />`增强档 · 1G` | 中兴 `ZX279133` 双核 `aarch64` | `Linux 5.4` | `1 GiB` / `/Plugin` `64 MiB`（装后余 `57.36 MiB`） | 高通 Wi-Fi 7（`wlanconfig`/`apstats`） | `PluginInfo` | `V1.0.0.2B4.8000` | [`SR7420.md`](SR7420.md) |
| **中兴问天 BE7200 Pro+**<br />`ZXSLC SR7410` | Tier 2 完整版<br />`增强档 · 1G` | 中兴 `ZX279133` 双核 A53 `aarch64` @ 1 GHz（无 AES-CE） | `Linux 5.4` | `1 GiB` / `/Plugin` `42 MiB`（装后余 `30.6–31.4 MiB`） | 双高通 `QCN6224` Wi-Fi 7（`wlanconfig`/`apstats`） | `PluginInfo` | `V1.0.0.7B4.8000+`（实测 `7B4`/`8B4`） | [`SR7410.md`](SR7410.md) |
| **中兴问天 BE6800 Pro+**<br />`ZXSLC SR7310` | Tier 2 完整版<br />`标准档 · 512M` | `ZX279133` 双核 A53 `aarch64` @ 1 GHz（无 AES-CE） | `Linux 5.4` | `512 MiB` / `/Plugin` `30 MiB`（装后余 `17.0 MiB`） | 联发科 `MT7992` Wi-Fi 7 | `PluginInfo` | `V1.0.0.4B8.8000+` | [`SR7310.md`](SR7310.md) |
| **中兴巡天 BE5100 Pro+**<br />`ZXSLC SR7110`（`E3710P`） | Tier 2 完整版<br />`标准档 · 512M` | `ZX279133` 双核 A53 `aarch64` @ 1 GHz（无 AES-CE） | `Linux 5.4` | `512 MiB` / `/Plugin` `30 MiB`（装后余 `20.1 MiB`） | 联发科 `MT7992` Wi-Fi 7 | `PluginInfo` | `V1.0.0.4B8.8000+` | [`SR7110.md`](SR7110.md) |
| **中兴巡天 BE5100**<br />`ZXSLC SR7100` | Tier 2 完整版<br />`标准档 · 512M` | `ZX279133` 双核 A53 `aarch64` @ 1 GHz（无 AES-CE） | `Linux 5.4` | `512 MiB` / `/Plugin` `30 MiB`（装后余 `~17 MiB`） | 联发科 `MT7992` Wi-Fi 7 | `PluginInfo` | `V1.0.0.4B8.8000+` | [`SR7100.md`](SR7100.md) |
| **中兴巡天 BE3600 Pro**<br />`ZXSLC SR7011`（`SR7010`） | Tier 2 完整版<br />**`紧凑档 · 256M`**（Direct-ELF） | `ZX279129` 双核 A53 `aarch64` @ 1 GHz（**含硬件 AES-CE**） | `Linux 6.1.33` | `256 MiB` / `/Plugin` `30 MiB`（装后余 `11.56 MiB`） | 联发科 `MT7993` Wi-Fi 7 | `QDCfg` + `uuplugind`（仅路由模式） | `V1.0.0.2B4.8000+` | [`SR7011.md`](SR7011.md) |
| **中兴巡天 AX3000**<br />`ZXHN E2631`（`E1630`） | **`ZTEPlus-Lite (Beta)`**<br />`lite_beta`（无 `/Plugin`） | `ZX279128S` 双核 `armv7l` 软浮点（无 VFP/NEON） | `Linux 4.1.25` | `256 MiB` / `/status`（装后余 `2.76 MiB`） | 联发科 Wi-Fi 6 | `QDCfg` + `/owdptsplugin/bin/owdpts` | `V1.0.0.7B6.8000+`（实测 `7B6`/`8B8`） | [`E2631.md`](E2631.md) |

---

## 实验性控制面适配

- **[`MIWIFI.md`](MIWIFI.md)**：小米 AX3000T（`RD03`）与 Redmi AX6000（`RB06`）原厂 MiWiFi 控制面跨品牌实验适配档案与验证边界（当前未计入上表中兴已验证机型）。

## 适配实战案例

- **[`CASE-STUDY-SR7410.md`](CASE-STUDY-SR7410.md)**：中兴问天 BE7200 Pro+（`ZXSLC SR7410`）从零摸底、精简 BusyBox 踩坑、高通 Wi-Fi 7 适配、`7B4 → 8B4` 跨槽 OTA 实测到沉淀出三层多机型统一架构的完整复盘，是提交新机型适配 PR 的首选参考。

## 命名约定

新增机型硬件档案统一存放于本目录，文件名为 **`<BOARD>.md`**（全大写后台主板/机型代号，如 `SR7420.md`、`SR7115.md`），并在提交 PR 时同步更新本表、[`docs/COMPATIBILITY.md`](../COMPATIBILITY.md) 与根目录 [`README.md`](../../README.md)（仅在完成真机闭环验收后标记为「✅ 真机验证」）。
