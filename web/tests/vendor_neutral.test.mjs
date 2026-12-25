import assert from 'node:assert/strict'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import * as esbuild from 'esbuild'

async function loadModule(relPath) {
  const entry = fileURLToPath(new URL(relPath, import.meta.url))
  const stubPlugin = {
    name: 'stub-ui-deps',
    setup(build) {
      build.onResolve({ filter: /^(preact|lucide-preact|\.\/api|\.\/ui|\.\/devices|\.\/adblock|\.\/chart|\.\/ai|\.\/maintenance|\.\/notifications|\.\/network-summary)$/ }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onResolve({ filter: /^preact\// }, (args) => ({
        path: args.path,
        namespace: 'stub',
      }))
      build.onLoad({ filter: /.*/, namespace: 'stub' }, () => ({
        contents: `
          const noop = () => null
          export const useCallback = noop, useEffect = noop, useLayoutEffect = noop, useMemo = noop, useRef = () => ({ current: 0 }), useState = () => [null, noop]
          export const jsx = noop, jsxs = noop, Fragment = noop, lazy = noop, Suspense = noop
          export const api = noop, ApiError = Error, isRequestAborted = () => false, uploadForm = noop, useRemote = noop, waitAndReload = noop
          export const chartScale = () => 1, DeviceList = noop, GuardQuick = noop, AICard = noop, DiagnosticsCard = noop, MaintenanceSection = noop, Notifications = noop, UpdateCard = noop, networkRows = () => []
          export const Activity = noop, AlertTriangle = noop, Archive = noop, ArrowDown = noop, ArrowUp = noop, ArrowUpRight = noop, BookOpen = noop, Bot = noop, Box = noop, Cable = noop, Check = noop, CheckCircle2 = noop, ChevronDown = noop, ChevronRight = noop, Clock = noop, Clock3 = noop, Copy = noop, Cpu = noop, Download = noop, Eye = noop, EyeOff = noop, FileDown = noop, Globe = noop, HardDrive = noop, HeartPulse = noop, Info = noop, ListFilter = noop, LoaderCircle = noop, Lock = noop, MemoryStick = noop, Network = noop, Pencil = noop, Pin = noop, Plus = noop, RefreshCw = noop, RotateCcw = noop, Router = noop, Search = noop, Shield = noop, ShieldAlert = noop, ShieldCheck = noop, Sparkles = noop, Stethoscope = noop, Trash2 = noop, TrendingUp = noop, Upload = noop, Wifi = noop, X = noop, Zap = noop
          export const Badge = noop, Button = noop, Card = noop, Confirm = noop, CopyButton = noop, Empty = noop, Facts = noop, Failure = noop, Link = noop, Loader = noop, Meter = noop, Metric = noop, Modal = noop, Password = noop, Read = noop, Select = noop, Selection = noop, State = noop, Tabs = noop, Toggle = noop
          export const bytes = String, copyText = noop, count = String, names = Object.keys, percent = String, speed = String, time = (v) => v || '—', uptime = String, useAction = noop, useConsole = noop
        `,
        loader: 'js',
      }))
    },
  }
  const built = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'esm',
    jsx: 'automatic',
    jsxImportSource: 'preact',
    plugins: [stubPlugin],
  })
  return import(`data:text/javascript;base64,${Buffer.from(built.outputFiles[0].text, 'utf8').toString('base64')}`)
}

test('traffic ifaceLabel recognizes both br0 and br-* bridges', async () => {
  const { ifaceLabel } = await loadModule('../src/traffic.tsx')
  assert.equal(ifaceLabel('br0'), 'LAN 桥接 · br0')
  assert.equal(ifaceLabel('br-lan'), 'LAN 桥接 · br-lan')
  assert.equal(ifaceLabel('br-guest'), 'LAN 桥接 · br-guest')
  assert.equal(ifaceLabel('eth0.4'), 'WAN · eth0.4')
  assert.equal(ifaceLabel(''), 'WAN · —')
})

test('dns resolveStockDNSAddr and resolveExampleHostIP avoid hardcoded gateway defaults', async () => {
  const { resolveStockDNSAddr, resolveExampleHostIP } = await loadModule('../src/dns.tsx')
  assert.equal(resolveStockDNSAddr('192.0.2.1:53', '192.168.5.1'), '192.0.2.1:53')
  assert.equal(resolveStockDNSAddr('', '192.0.2.1'), '192.0.2.1:53')
  assert.equal(resolveStockDNSAddr('', 'fd00::1'), '[fd00::1]:53')
  assert.equal(resolveStockDNSAddr('', ''), '本机:53')
  assert.equal(resolveExampleHostIP('192.0.2.1'), '192.0.2.10')
  assert.equal(resolveExampleHostIP('192.0.2.10'), '192.0.2.20')
  assert.equal(resolveExampleHostIP('localhost'), '192.168.5.10')
})

test('ai groupAITools omits stock_tuning category when backend capability is false', async () => {
  const { groupAITools } = await loadModule('../src/ai.tsx')
  const tools = [
    { name: 'router_status', label: 'Status', description: '', category: 'system', write: false, enabled: true },
    { name: 'stock_wifi_tune', label: 'Wi-Fi', description: '', category: 'stock_tuning', write: true, stock_tuning: true, enabled: false },
  ]
  assert.deepEqual(
    groupAITools(tools, false, true).map((g) => g.id),
    ['system', 'stock_tuning'],
  )
  assert.deepEqual(
    groupAITools(tools, false, false).map((g) => g.id),
    ['system'],
  )
})

test('networkRows uses dynamic bridge_iface label with br0 fallback', async () => {
  const { networkRows } = await import('../src/network-summary.ts')
  const custom = networkRows({
    ipv6: { global: true, br0_global: true, bridge_iface: 'br-lan', ula: false, link_local: true },
  }).flat().join(' ')
  assert.match(custom, /br-lan 全局 有/)
  assert.doesNotMatch(custom, /br0 全局/)

  const legacy = networkRows({
    ipv6: { global: true, br0_global: true, ula: false, link_local: true },
  }).flat().join(' ')
  assert.match(legacy, /br0 全局 有/)
})

test('system formatForwardingCapacity, silent upgrade, about, and firmware guide adapt for MiWiFi', async () => {
  const { formatForwardingCapacity, buildSilentUpgradeRows, resolveAboutCopy } = await loadModule('../src/system.tsx')
  const { resolveFirmwareUpgradeGuide } = await loadModule('../src/maintenance.tsx')

  assert.equal(formatForwardingCapacity({ conntrack_max: 20000, ffe_max_flows: 40000 }), 'Conntrack 20,000 · FFE 40,000')
  assert.equal(
    formatForwardingCapacity({
      conntrack_max: 16384,
      ffe_max_flows: 0,
      offload_engine: 'mtk_hnat_wed',
      offload_active: true,
      offload_flows: 128,
    }),
    'Conntrack 16,384 · MTK HWNAT/WED 已启用（活跃 128 条）',
  )
  assert.equal(
    formatForwardingCapacity({
      conntrack_max: 16384,
      ffe_max_flows: 0,
      offload_engine: 'mtk_hnat',
      offload_active: false,
      offload_flows: 0,
    }),
    'Conntrack 16,384 · MTK HWNAT 未启用',
  )

  const miRows = buildSilentUpgradeRows(
    { known: true, source: 'miwifi_otapred', all_locked: false, auto_upgrade: 1, scheduled_upgrade: 0, timer_switch: 0, upgrade_user_cfg_en: 0 },
    (v) => String(v),
  )
  assert.deepEqual(miRows, [
    ['固件自动升级 (otapred)', '1'],
    ['插件自动升级 (otapred)', '0'],
  ])

  assert.match(resolveAboutCopy('zte').summary, /中兴原厂固件/)
  assert.match(resolveAboutCopy('xiaomi').summary, /小米 MiWiFi/)
  assert.match(resolveFirmwareUpgradeGuide('zte').summary, /中兴官方固件/)
  assert.match(resolveFirmwareUpgradeGuide('xiaomi').summary, /小米官方固件/)
  assert.match(resolveFirmwareUpgradeGuide('xiaomi').recommended, /uninstall\.sh --keep-config/)
})
