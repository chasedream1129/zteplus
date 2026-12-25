export type Mode = 'bypass'
export type DNSActiveScope = 'local_resolver' | 'stock'
export type Role = 'adblock_only' | 'direct_clean' | 'smart' | 'global'
export type RememberMode = 'session' | '7d' | '30d' | 'persistent'
export type Auth = {
  version: string
  model?: string
  authenticated: boolean
  setup_required?: boolean
  csrf_token?: string
  username?: string
  remember?: RememberMode
  persistent?: boolean
  expires_at?: string
}

export interface Rate {
  time: string
  rx_bps: number
  tx_bps: number
}
export interface Sample extends Rate {
  mem_total_bytes: number
  mem_available_bytes: number
  cpu_percent: number
  conntrack_entries: number
}
export interface WAN {
  iface: string
  rx_bps: number
  tx_bps: number
  rx_bytes_total: number
  tx_bytes_total: number
  daily_rx_bytes: number
  daily_tx_bytes: number
  upload_download_ratio: number
  pcdn_alert: boolean
  pcdn_window_minutes: number
  pcdn_ratio_threshold: number
  pcdn_min_upload_mib: number
  conntrack_entries: number
}
export interface Device {
  mac: string
  ip?: string
  hostname?: string
  alias?: string
  vendor?: string
  interface?: string
  role: Role
  adblock_bypass: boolean
  uu_coexist: boolean
  smart_home: boolean
  internet_paused: boolean
  access_ipv4?: string
  access_ipv6?: string
  pause_until?: number
  online: boolean
  known: boolean
  last_seen: string
  conn_count: number
  rx_bps_est: number
  rate_source?: 'wifi' | 'port'
  rx_bps?: number
  tx_bps?: number
  internal?: boolean
  signal_dbm?: number
  link_mbps?: number
  wifi_mode?: string
  tx_bps_est: number
  rx_bytes_est: number
  tx_bytes_est: number
}
export interface Adblock {
  smart_running?: boolean
  real_running?: boolean
  capture_active?: boolean
  enabled: boolean
  paused: boolean
  pause_remaining_seconds: number
  paused_until?: string
  blocked_today: number
  errors_today?: number
  recovered_today?: number
  allowed_today: number
  blocklist_domains: number
  whitelist_domains: number
  blacklist_domains: number
  block_mode: string
  anti_dot: boolean
  quic_reject: boolean
  lists?: string[]
  last_error?: string
}
export interface Storage {
  plugin_free_bytes: number
  plugin_floor_bytes: number
  plugin_installable_bytes?: number
  plugin_total_bytes: number
  plugin_installed_bytes?: number
  runtime_free_bytes: number
}
export type ResourceTier = 'compact' | 'standard' | 'pro' | 'ultra'
export interface EthPort {
  name: string
  max_speed_mbps: number
  role: 'wan' | 'lan' | string
  link_up: boolean
}
export interface RadioSummary {
  iface: string
  band: string
  channel?: number
  width_mhz?: number
  tx_power_dbm?: number
  client_count: number
  mlo?: boolean
}
export interface USBInfo {
  present: boolean
  ports?: number
  connected_devices: number
  samba_enabled?: boolean
  netbios_name?: string
}
export interface SilentUpgrade {
  known: boolean
  source?: string
  all_locked: boolean
  auto_upgrade: number
  scheduled_upgrade: number
  timer_switch: number
  upgrade_user_cfg_en: number
  random_upgrade?: number
  error?: string
}
export interface TierLimits {
  core_memory_limit_mb: number
  go_memory_limit_mb: number
  plugin_memory_cap_mb: number
  dns_cache_ceiling: number
  dns_cache_max_bytes: number
  max_snapshots: number
  max_snapshots_bytes: number
  adblock_max_rules?: number
  adblock_flash_budget_bytes?: number
}
export interface HardwareProfile {
  vendor?: string
  board_type?: string
  firmware_version?: string
  cpu_name?: string
  cpu_cores: number
  ram_mb: number
  mem_total_bytes?: number
  flash_mb?: number
  tier: ResourceTier
  conntrack_max: number
  ffe_max_flows: number
  offload_engine?: string
  offload_active?: boolean
  offload_flows?: number
  wifi_vendor: string
  has_mlo: boolean
  has_aes_ce?: boolean
  memory_cgroup?: boolean
  ports?: EthPort[]
  radios?: RadioSummary[]
  usb: USBInfo
  capabilities: string[]
  limits: TierLimits
}
export interface Core {
  driver?: string
  running: boolean
  state: string
  version?: string
  last_error?: string
  rss_bytes?: number
  pid?: number
}
export interface Recovery {
  state: string
  crashes_in_120s: number
  last_crash?: string
  safe_mode: boolean
  safe_mode_since?: string
  bypass_since?: string
  last_action?: string
}
export interface ClockStatus {
  time: string
  build_epoch: string
  clamped: boolean
  sntp_ok: boolean
  suspect: boolean
  error?: string
}
export interface StewardStatus {
  id: string
  name: string
  enabled: boolean
  state: string
  summary?: string
}
export type PluginHookBadge = {
  id: string
  name: string
  dns?: boolean
  redirect?: boolean
  scope?: 'lan' | 'devices'
  dns_scope?: 'lan' | 'devices'
  redirect_scope?: 'lan' | 'devices'
  devices?: string[]
}
export type Alert = {
  id: string
  time: string
  code: string
  message: string
  level: string
}
export type SeenAlertCursor = { id?: string; time?: string }
export type UnreadAlertsSummary = {
  count: number
  severity: 'red' | 'amber' | ''
  latest: SeenAlertCursor
}
export interface Status {
  mode: Mode
  cpu?: { online?: string; host_allowed?: string; max_procs: number }
  core?: Core
  recovery: Recovery
  ipv4_transparent_proxy?: boolean
  ipv6_stock_direct: boolean
  dns_capture_active: boolean
  version: string
  build: string
  model: string
  kernel?: string
  safe_mode: boolean
  update_pending?: boolean
  uptime_seconds: number
  time: string
  wan: WAN
  adblock: Adblock
  clock?: ClockStatus
  devices: { online: number; total: number; unknown: number }
  plugins: {
    installed: number
    running: number
    memory_cap_mb: number
    memory_used_mb: number
    active_hooks?: PluginHookBadge[]
  }
  storage: Storage
  hardware?: HardwareProfile
  stewards?: StewardStatus[]
  alerts?: Alert[]
  onboarding?: {
    needed: boolean
    completed: boolean
    has_subscription?: boolean
    smart_routing?: boolean
    has_adblock: boolean
  }
}

export type AdPresetCategory = 'cn' | 'global' | 'privacy' | 'device'

export interface AdPreset {
  id: string
  name?: string
  description?: string
  url: string
  hours: number
  recommended?: boolean
  homepage?: string
  category?: AdPresetCategory
  rule_hint?: number
  size_hint_kb?: number
  tags?: string[]
  warning?: string
}

export interface AdBundle {
  id: string
  name: string
  description: string
  preset_ids: string[]
  rule_hint?: number
  recommended?: boolean
  tags?: string[]
}

export interface AdFeedMeta {
  auto_refresh: boolean
  refresh_hours: number
  next_refresh?: string
  max_lists: number
  max_rules: number
  max_list_bytes: number
  merged_rules: number
  merged_block: number
  merged_allow: number
  flash_used_bytes: number
  flash_budget_bytes: number
  plugin_free_bytes?: number
  plugin_floor_bytes?: number
  bundles?: AdBundle[]
  busy?: boolean
  progress?: string
}

export type DNSAutoApplyStatus = 'probed' | 'kept' | 'applied' | 'skipped' | 'failed'

export interface DNSStatusSummary {
  active_scope?: string
  dns_capture_active?: boolean
  smart_running?: boolean
  resolver_active?: boolean
}

export type UpdateCheckState = 'unchecked' | 'up_to_date' | 'update_available' | 'source_unreachable' | 'disabled'

export interface UpdateCheckViewInput {
  online_enabled?: boolean
  check_state?: string
  last_check_error?: string
  last_check?: {
    has_update?: boolean
    latest_version?: string
    comparison?: number
    checked_at?: string
  }
}

export function resolveUpdateCheckState(input?: UpdateCheckViewInput): {
  state: UpdateCheckState
  label: string
  tone: 'muted' | 'green' | 'amber'
  detail?: string
} {
  if (!input || input.online_enabled === false || input.check_state === 'disabled') {
    return { state: 'disabled', label: '已关闭在线检查', tone: 'muted' }
  }
  const err = (input.last_check_error || '').trim()
  if (input.check_state === 'source_unreachable' || (err && !input.last_check?.has_update)) {
    return {
      state: 'source_unreachable',
      label: '更新源不可用',
      tone: 'amber',
      detail: err || '暂时无法访问更新源，请检查网络或稍后重试。',
    }
  }
  if (input.check_state === 'update_available' || input.last_check?.has_update) {
    const latest = (input.last_check?.latest_version || '').trim()
    return {
      state: 'update_available',
      label: latest ? `发现新版本 ${latest}` : '发现新版本',
      tone: 'amber',
    }
  }
  if (input.check_state === 'unchecked' || !input.last_check) {
    return { state: 'unchecked', label: '尚未检查', tone: 'muted' }
  }
  const newerLocal = input.last_check.comparison !== undefined && input.last_check.comparison < 0
  return {
    state: 'up_to_date',
    label: newerLocal ? '当前版本较新' : '已是最新',
    tone: 'green',
  }
}

export type UpdateProgress = {
  active: boolean
  op_id?: string
  phase?: 'manifest' | 'downloading' | 'verifying' | 'done' | 'canceled' | 'error' | ''
  source?: string
  file_name?: string
  downloaded_bytes: number
  total_bytes: number
  speed_bps?: number
  stalled_sec?: number
  started_at?: number
  error?: string
}

function isLockedUpdatePhase(phase?: UpdateProgress['phase']): boolean {
  return phase === 'verifying' || phase === 'done'
}

export function mergeUpdateProgress(
  prev: UpdateProgress | undefined,
  snap: UpdateProgress,
  expectedOpId: string,
): UpdateProgress | undefined {
  const expected = expectedOpId.trim()
  const snapOpId = snap.op_id?.trim() ?? ''
  if (!expected || !snapOpId || snapOpId !== expected) return prev
  const samePrevOp = !prev?.op_id || prev.op_id.trim() === expected
  if (prev && samePrevOp && isLockedUpdatePhase(prev.phase)) {
    if (prev.phase === 'done') return snap.phase === 'done' ? snap : prev
    if (snap.phase !== 'verifying' && snap.phase !== 'done' && snap.phase !== 'error') return prev
  }
  return snap
}

function formatUpdateBytes(value: number): string {
  if (!Number.isFinite(value) || value < 0) return '0 B'
  const power = value > 0 ? Math.min(4, Math.floor(Math.log(value) / Math.log(1024))) : 0
  return `${Number((value / 1024 ** power).toFixed(power >= 2 ? 2 : 1))} ${['B', 'KiB', 'MiB', 'GiB', 'TiB'][power]}`
}

export function describeSystemUpdateProgress(
  progress: UpdateProgress | undefined,
  elapsedSec = 0,
): { label: string; detail: string; ratio: number; indeterminate: boolean } {
  const secs = Number.isFinite(elapsedSec) ? Math.max(0, Math.floor(elapsedSec)) : 0
  const secText = `已耗时 ${secs}s`
  const name = progress?.file_name?.trim() || ''
  const phase = progress?.phase || 'manifest'
  if (phase === 'canceled') {
    return {
      label: '正在取消下载并清理临时文件…',
      detail: [name, secText].filter(Boolean).join(' · '),
      ratio: 0,
      indeterminate: true,
    }
  }
  if (phase === 'verifying' || phase === 'done') {
    return {
      label: '下载完成，正在核对 SHA-256、解压并验证签名…',
      detail: [name, secText].filter(Boolean).join(' · '),
      ratio: 1,
      indeterminate: true,
    }
  }
  if (phase === 'error') {
    return {
      label: progress?.error?.trim() || '更新下载失败',
      detail: secText,
      ratio: 0,
      indeterminate: false,
    }
  }
  if (phase === 'downloading') {
    const source = progress?.source?.trim() || ''
    const total = Number.isFinite(progress?.total_bytes) && (progress?.total_bytes ?? 0) > 0 ? progress!.total_bytes : 0
    const rawDownloaded = Number.isFinite(progress?.downloaded_bytes) ? Math.max(0, progress!.downloaded_bytes) : 0
    const downloaded = total > 0 ? Math.min(rawDownloaded, total) : rawDownloaded
    const ratio = total > 0 ? Math.max(0, Math.min(1, downloaded / total)) : 0
    const pct = total > 0 ? `${Math.round(ratio * 100)}%` : ''
    const sizeText = total > 0
      ? `${formatUpdateBytes(downloaded)} / ${formatUpdateBytes(total)}`
      : downloaded > 0
        ? formatUpdateBytes(downloaded)
        : ''
    const stalledSec = Number.isFinite(progress?.stalled_sec) ? Math.floor(progress!.stalled_sec!) : 0
    const speedBps = Number.isFinite(progress?.speed_bps) ? progress!.speed_bps! : 0
    const speedOrStall = stalledSec >= 3
      ? `等待数据 ${stalledSec}s`
      : speedBps > 0
        ? `${formatUpdateBytes(speedBps)}/s`
        : ''
    return {
      label: source ? `正在下载新版系统包（${source}）` : '正在下载新版系统包…',
      detail: [sizeText, pct, speedOrStall, secText].filter(Boolean).join(' · '),
      ratio,
      indeterminate: total <= 0 || downloaded === 0,
    }
  }
  return {
    label: '正在获取并校验官方签名清单…',
    detail: secText,
    ratio: 0,
    indeterminate: true,
  }
}

export type ReleaseNoteBlock = {
  kind: 'heading' | 'item' | 'paragraph'
  title?: string
  text: string
}

const MAX_RELEASE_NOTE_BLOCKS = 40

function stripInlineMarkdown(raw: string): string {
  return raw
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/`/g, '')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .trim()
}

export function parseReleaseNotesBlocks(raw?: string): ReleaseNoteBlock[] {
  if (!raw) return []
  const lines = raw.replace(/\r\n?/g, '\n').split('\n')
  const blocks: ReleaseNoteBlock[] = []
  let seenContent = false
  for (const rawLine of lines) {
    if (blocks.length >= MAX_RELEASE_NOTE_BLOCKS) break
    const line = rawLine.trim()
    if (!line) continue
    if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(line)) continue
    if (!seenContent && /^#{1,2}\s+ZTEPlus\s+v?[\w.-]+/i.test(line)) {
      seenContent = true
      continue
    }
    seenContent = true
    const headingMatch = /^#{2,4}\s+(.+)$/.exec(line)
    if (headingMatch) {
      const text = stripInlineMarkdown(headingMatch[1])
      if (text) blocks.push({ kind: 'heading', text })
      continue
    }
    const bulletMatch = /^[-*]\s+(.+)$/.exec(line)
    if (bulletMatch) {
      const body = bulletMatch[1].trim()
      const boldLead = /^\*\*([^*]+?)\*\*\s*[:：]\s*(.*)$/.exec(body)
      if (boldLead) {
        const title = stripInlineMarkdown(boldLead[1])
        const text = stripInlineMarkdown(boldLead[2])
        if (title || text) blocks.push({ kind: 'item', title: title || undefined, text })
      } else {
        const text = stripInlineMarkdown(body)
        if (text) blocks.push({ kind: 'item', text })
      }
      continue
    }
    const text = stripInlineMarkdown(line)
    if (text) blocks.push({ kind: 'paragraph', text })
  }
  return blocks
}

export type SecGuardState = 'active' | 'inactive' | 'stale' | 'unknown'

export function resolveSecGuardState(
  steward?: Pick<StewardStatus, 'state' | 'summary' | 'enabled'>,
  sec?: { sec_guard?: boolean; last_check?: string },
): {
  state: SecGuardState
  label: string
  tone: 'green' | 'red' | 'amber' | 'muted'
  summary?: string
} {
  const raw = (steward?.state || '').trim().toLowerCase()
  const summary = steward?.summary?.trim() || undefined
  if (raw === 'active' || raw === 'inactive' || raw === 'stale' || raw === 'unknown') {
    if (raw === 'active') return { state: 'active', label: '已生效', tone: 'green', summary }
    if (raw === 'inactive') return { state: 'inactive', label: '未生效', tone: 'red', summary }
    if (raw === 'stale') return { state: 'stale', label: '检测过期', tone: 'amber', summary }
    return { state: 'unknown', label: '尚未检测', tone: 'muted', summary }
  }
  if (sec && typeof sec.sec_guard === 'boolean') {
    const hasCheck = !!sec.last_check && !sec.last_check.startsWith('0001-')
    if (!hasCheck) return { state: 'unknown', label: '尚未检测', tone: 'muted', summary }
    return sec.sec_guard
      ? { state: 'active', label: '已生效', tone: 'green', summary }
      : { state: 'inactive', label: '未生效', tone: 'red', summary }
  }
  return { state: 'unknown', label: '尚未检测', tone: 'muted', summary }
}

export function formatSnapshotRestoreWarnings(warnings?: readonly string[] | null): string[] {
  if (!warnings?.length) return []
  return warnings.map((item) => (typeof item === 'string' ? item.trim() : '')).filter(Boolean)
}

export function isDNSCaptureActive(
  status: Pick<Status, 'safe_mode'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
  override?: boolean,
): boolean {
  if (status.safe_mode || status.recovery?.safe_mode) return false
  if (override !== undefined) return override
  return !!status.dns_capture_active
}

export function isAdblockDNSCaptured(
  adblock: Pick<Adblock, 'capture_active'>,
  status: Pick<Status, 'safe_mode'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): boolean {
  return isDNSCaptureActive(status, adblock.capture_active)
}

export function resolveScopeBarMode(
  status: Pick<Status, 'safe_mode'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): 'standalone_dns' | 'none' {
  if (status.safe_mode || status.recovery?.safe_mode) return 'none'
  if (status.dns_capture_active) return 'standalone_dns'
  return 'none'
}

export function resolveScopeBarSummary(
  scopeMode: 'standalone_dns' | 'none',
  activeHooks: readonly PluginHookBadge[],
): {
  primary?: { tone: 'muted' | 'teal' | 'violet'; label: string }
  secondary?: { tone: 'teal'; label: string }
} {
  const hasLanRedirect = activeHooks.some(
    (h) => h.redirect && (h.redirect_scope === 'lan' || (!h.redirect_scope && h.scope === 'lan')),
  )
  if (hasLanRedirect) return { primary: { tone: 'violet', label: '插件转发已启用' } }
  if (activeHooks.some((h) => h.redirect)) return { primary: { tone: 'violet', label: '部分设备由插件转发' } }
  if (activeHooks.some((h) => h.dns)) return { primary: { tone: 'teal', label: '本地 DNS · 插件上游' } }
  if (scopeMode === 'standalone_dns') {
    return {
      primary: { tone: 'muted', label: '原厂硬件直连' },
      secondary: { tone: 'teal', label: '局域网 DNS 独立接管' },
    }
  }
  return {}
}

export function resolveDNSActiveScope(
  view: DNSStatusSummary,
  status: Pick<Status, 'safe_mode'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): DNSActiveScope {
  if (status.safe_mode || status.recovery?.safe_mode) return 'stock'
  if (view.active_scope === 'local_resolver' || view.active_scope === 'stock') {
    return view.active_scope
  }
  if (isDNSCaptureActive(status, view.dns_capture_active) || view.resolver_active) return 'local_resolver'
  return 'stock'
}

export function resolveAdblockScopeLabel(
  data: Pick<Adblock, 'enabled' | 'paused' | 'real_running' | 'capture_active' | 'last_error'>,
  status: Pick<Status, 'safe_mode'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): string {
  if (!data.enabled) return '已关闭'
  if (status.safe_mode || status.recovery?.safe_mode) return '安全模式暂停'
  if (data.last_error) return '规则应用失败'
  const dnsCaptured = isAdblockDNSCaptured(data, status)
  if (!dnsCaptured) return '未接管 DNS'
  if (data.paused) return '已暂停'
  if (data.real_running) return '全屋设备（本地 DNS 过滤）'
  return '未运行'
}

export function resolveGuardQuickState(
  status: Pick<Status, 'safe_mode' | 'adblock'> & {
    dns_capture_active?: boolean
    recovery?: { safe_mode?: boolean }
  },
): { label: string; tone: 'green' | 'amber' | 'red' | 'muted' } {
  const { adblock } = status
  if (!adblock.enabled) return { label: '已关闭', tone: 'muted' }
  if (status.safe_mode || status.recovery?.safe_mode) return { label: '安全模式暂停', tone: 'amber' }
  if (adblock.last_error) return { label: '规则应用失败', tone: 'red' }
  if (!adblock.blocklist_domains && !adblock.blacklist_domains) return { label: '待添加规则', tone: 'amber' }
  if (adblock.paused) return { label: '已暂停', tone: 'amber' }
  const dnsCaptured = isDNSCaptureActive(status)
  if (!dnsCaptured) return { label: '未接管 DNS', tone: 'amber' }
  if (adblock.capture_active || adblock.real_running) {
    return { label: '过滤中', tone: 'green' }
  }
  return { label: '解析器离线', tone: 'amber' }
}

export const DEFAULT_AD_MAX_LISTS = 16
export const DEFAULT_AD_MAX_RULES = 800000
export const DEFAULT_AD_MAX_LIST_BYTES = 8 * 1024 * 1024
export const DEFAULT_AD_FLASH_BUDGET_BYTES = 8 * 1024 * 1024
export const AD_REFRESH_PRESET_HOURS = [0, 6, 12, 24, 72, 168] as const
export const DNS_AUTOPROBE_PRESET_HOURS = [0, 6, 12, 24, 72] as const

export function adSlotIndex(kind: string): number {
  if (kind === 'adblock') return 0
  const m = /^adblock(\d+)$/.exec(kind)
  if (!m) return -1
  const n = Number(m[1])
  return n >= 2 ? n - 1 : -1
}

export function adSlotKinds(maxLists = DEFAULT_AD_MAX_LISTS, sourceKeys?: string[]): string[] {
  const cap = Math.max(1, Math.floor(maxLists) || DEFAULT_AD_MAX_LISTS)
  const list: string[] = ['adblock']
  for (let i = 2; i <= cap; i++) list.push(`adblock${i}`)
  if (sourceKeys?.length) {
    const seen = new Set(list)
    const extras = sourceKeys
      .filter((k) => !seen.has(k) && adSlotIndex(k) >= 0)
      .sort((a, b) => adSlotIndex(a) - adSlotIndex(b))
    list.push(...extras)
  }
  return list
}

export function isAdSlotOnline(entry?: { online?: boolean; url?: string; hours?: number }): boolean {
  if (!entry) return false
  if (entry.online !== undefined) return entry.online
  return !!(entry.hours || entry.url)
}

export function isAdSlotConfigured(entry?: {
  online?: boolean
  url?: string
  hours?: number
  count?: number
  exceptions?: number
  error?: string
  disabled?: boolean
}): boolean {
  if (!entry) return false
  return !!(entry.online || entry.url || entry.hours || entry.count || entry.exceptions || entry.error || entry.disabled)
}

export const DEFAULT_AD_PROGRESS_TEXT = '正在并发下载、去重合并并写入规则…'

export function formatAdProgressText(
  progress?: string,
  elapsedSeconds = 0,
  fallback = DEFAULT_AD_PROGRESS_TEXT,
): string {
  const text = progress?.trim() || fallback
  const secs = Number.isFinite(elapsedSeconds) ? Math.max(0, Math.floor(elapsedSeconds)) : 0
  return `${text} · 已用 ${secs}s`
}

export function maskFeedURL(raw?: string): string {
  const trimmed = (raw || '').trim()
  if (!trimmed) return ''
  try {
    const parsed = new URL(trimmed)
    const host = parsed.host
    if (!host) return '•••'
    const hasDetails = (parsed.pathname && parsed.pathname !== '/') || !!parsed.search || !!parsed.hash
    return hasDetails ? `${host}/•••` : host
  } catch {
    const withoutScheme = trimmed.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    const withoutAuth = withoutScheme.includes('@') ? withoutScheme.slice(withoutScheme.indexOf('@') + 1) : withoutScheme
    const cut = withoutAuth.search(/[/?#]/)
    const host = (cut >= 0 ? withoutAuth.slice(0, cut) : withoutAuth).trim()
    if (!host) return '•••'
    return cut >= 0 ? `${host}/•••` : host
  }
}

export function formatRuleHint(n?: number): string {
  if (!n || n <= 0 || !Number.isFinite(n)) return ''
  if (n >= 10000) {
    const wan = (Math.round(n / 1000) / 10).toFixed(1).replace(/\.0$/, '')
    return `约 ${wan} 万条`
  }
  return `约 ${Math.round(n).toLocaleString('zh-CN')} 条`
}

export function resolveUnreadAlerts(
  alerts: Alert[] | undefined,
  seen?: SeenAlertCursor | null,
): UnreadAlertsSummary {
  if (!alerts?.length) return { count: 0, severity: '', latest: {} }
  const last = alerts[alerts.length - 1]
  const latest: SeenAlertCursor = {}
  if (last.id) latest.id = last.id
  if (last.time) latest.time = last.time

  const latestRecoveredIdx = new Map<string, number>()
  for (let i = 0; i < alerts.length; i++) {
    const code = alerts[i].code || ''
    if (code.length > '_recovered'.length && code.endsWith('_recovered')) {
      latestRecoveredIdx.set(code.slice(0, -'_recovered'.length), i)
    }
  }

  const seenId = seen?.id?.trim() || ''
  let seenIdx = -1
  if (seenId) {
    for (let i = alerts.length - 1; i >= 0; i--) {
      if (alerts[i].id === seenId) {
        seenIdx = i
        break
      }
    }
  }
  const seenMs = seen?.time ? Date.parse(seen.time) : NaN
  const useTimeFallback = seenIdx < 0 && Number.isFinite(seenMs)

  let count = 0
  let hasError = false
  let hasWarn = false
  for (let i = seenIdx >= 0 ? seenIdx + 1 : 0; i < alerts.length; i++) {
    const alert = alerts[i]
    if (useTimeFallback) {
      const alertMs = alert.time ? Date.parse(alert.time) : NaN
      if (Number.isFinite(alertMs) && alertMs <= seenMs) continue
    }
    const code = alert.code || ''
    if (code && !code.endsWith('_recovered') && (latestRecoveredIdx.get(code) ?? -1) > i) {
      continue
    }
    if (alert.level === 'error') {
      hasError = true
      count += 1
    } else if (alert.level === 'warn') {
      hasWarn = true
      count += 1
    }
  }

  return {
    count,
    severity: hasError ? 'red' : hasWarn ? 'amber' : '',
    latest,
  }
}

export function accessResult(device: Pick<Device, 'access_ipv4' | 'access_ipv6' | 'internet_paused'>) {
  const action = device.internet_paused ? '暂停' : '恢复'
  if (device.access_ipv4 !== 'applied') return action + '规则待核对'
  if (device.access_ipv6 === 'applied') return '已' + action + '上网'
  const reason = device.access_ipv6 === 'failed' ? '同步失败' :
    device.access_ipv6 === 'unavailable' ? '工具不可用' : '状态未知'
  return 'IPv4 已' + action + '，IPv6 ' + reason
}
