import { useCallback, useEffect, useRef, useState } from 'preact/hooks'
import {
  Activity,
  Archive,
  ArrowUpRight,
  BookOpen,
  ChevronRight,
  Clock,
  Cpu,
  Download,
  HardDrive,
  HeartPulse,
  Info,
  Network,
  Pin,
  Plus,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-preact'
import { lazy, Suspense } from 'preact/compat'
import { api, useRemote, waitAndReload } from './api'
import { cpuAllowance, cpuList } from './cpu'
import {
  formatSnapshotRestoreWarnings,
  resolveSecGuardState,
  type HardwareProfile,
  type Recovery,
  type ResourceTier,
  type SilentUpgrade,
  type Storage,
} from './model'
import { formatRecoveryAction, t } from './i18n'
import {
  Badge,
  Button,
  bytes,
  Card,
  Confirm,
  Failure,
  Facts,
  Loader,
  Meter,
  Modal,
  Password,
  Selection,
  time,
  uptime,
  useAction,
  useConsole,
  type Child,
  type Close,
} from './ui'
import { HealthCenter } from './health-center'
import { DiagnosticsCard, UpdateCard } from './maintenance'

const Notifications = lazy(() => import('./notifications'))

function CPUDetails() {
  const { status: { cpu } } = useConsole()
  if (!cpu) return null
  const online = cpuList(cpu.online)
  const host = cpuAllowance(cpu.host_allowed, cpu.online)
  const allowed = cpuList(cpu.host_allowed)
  const parallelLimit = allowed && cpu.max_procs > 0 && cpu.max_procs < allowed.count
  return <details class="disclosure">
    <summary>
      处理器调度 · 在线 {online ? online.count + ' 核' : '未知'} · 允许 {allowed ? allowed.count + ' 核' : '未知'}
      {(host.limited || parallelLimit) && <Badge tone="amber">受限</Badge>}
    </summary>
    <div class="stack tight">
      <Facts rows={[
        ['系统在线', online?.text || '未读取到'],
        ['允许使用核心', host.text],
        ['并行执行上限', cpu.max_procs > 0 ? cpu.max_procs + ' 线程' : '未读取到'],
      ]} />
      {host.limited && <small class="amber">系统调度只允许主进程使用部分在线核心。</small>}
      {parallelLimit && <small class="amber">并行上限低于允许的核心数，并发任务会受此限制。</small>}
      <small>允许列表来自当前主进程。各插件的运行限制在<a href="/plugins">插件中心</a>单独显示。</small>
    </div>
  </details>
}

type Security = {
  sec_guard: boolean
  protected_ports?: number[]
  lan_cidr: string
  last_check: string
  silent_upgrade: SilentUpgrade
}
type Info = {
  api_version: string
  firmware?: string
  firmware_version?: string
  firmware_baseline: string
  dev_mock: boolean
  hardware?: HardwareProfile
  limits: {
    resource_tier?: ResourceTier
    core_memory_limit_mb: number
    go_memory_limit_mb?: number
    plugin_memory_cap_mb?: number
    dns_cache_ceiling?: number
    max_snapshots?: number
    max_snapshots_bytes?: number
    adblock_max_rules?: number
    adblock_flash_budget_bytes?: number
    conntrack_max?: number
    ffe_max_flows?: number
  }
}

export const tierMeta: Record<ResourceTier, { label: string; tone: string }> = {
  compact: { label: '紧凑档 · 256M', tone: 'amber' },
  standard: { label: '标准档 · 512M', tone: 'blue' },
  pro: { label: 'Pro 档 · 1G', tone: 'teal' },
  ultra: { label: '旗舰档 · 2G+', tone: 'violet' },
}

const wifiVendorLabel: Record<string, string> = {
  qualcomm: '高通',
  mediatek: '联发科',
}

function formatPortSpeed(mbps: number): string {
  if (!Number.isFinite(mbps) || mbps <= 0) return ''
  return mbps >= 2500 ? `${mbps / 1000}G` : mbps >= 1000 ? '1G' : `${mbps}M`
}

export function formatForwardingCapacity(
  hw: Pick<HardwareProfile, 'conntrack_max' | 'ffe_max_flows' | 'offload_engine' | 'offload_active' | 'offload_flows'>,
): string {
  const parts: string[] = []
  if (hw.conntrack_max > 0) parts.push(`Conntrack ${hw.conntrack_max.toLocaleString('zh-CN')}`)
  if (hw.ffe_max_flows > 0) {
    parts.push(`FFE ${hw.ffe_max_flows.toLocaleString('zh-CN')}`)
  } else if (hw.offload_engine) {
    const label = hw.offload_engine === 'mtk_hnat_wed' ? 'MTK HWNAT/WED' : 'MTK HWNAT'
    if (hw.offload_active) {
      parts.push(
        hw.offload_flows && hw.offload_flows > 0
          ? `${label} 已启用（活跃 ${hw.offload_flows.toLocaleString('zh-CN')} 条）`
          : `${label} 已启用`,
      )
    } else if (hw.offload_active === false) {
      parts.push(`${label} 未启用`)
    } else {
      parts.push(label)
    }
  }
  return parts.join(' · ') || '—'
}

export function resolveSystemFirmware(
  info?: Pick<Info, 'firmware' | 'firmware_version' | 'firmware_baseline' | 'hardware'> | null,
  model?: string,
): { label: string; value: string } {
  const live = (info?.firmware || info?.firmware_version || '').trim()
  if (live) return { label: '原厂固件', value: live }
  const baseline = (info?.firmware_baseline || '').trim()
  const ident = `${info?.hardware?.board_type || ''} ${model || ''}`.trim().toUpperCase()
  // Avoid displaying BE5100's hardcoded legacy baseline verbatim on other router models.
  if (baseline === 'V1.0.0.4B8.8000' && ident && !ident.includes('7100') && !ident.includes('5100')) {
    return { label: t.baseline, value: '—' }
  }
  return { label: t.baseline, value: baseline || '—' }
}
export type RestorePlan = {
  created: string
  devices: number
  paused: number
  lists: number
  rules: number
  wol: number
  confirm?: string
  encrypted?: boolean
  dns_enabled?: boolean
  dns_upstreams?: number
  hosts?: number
  adblock_enabled?: boolean
  ipv6_rules?: number
  sidestore_enabled?: boolean
  plugin_recipes?: number
}
export type SnapshotSummary = {
  dns_enabled?: boolean
  adblock_enabled?: boolean
  lists?: number
  devices?: number
  rules?: number
  ipv6_rules?: number
  sidestore_enabled?: boolean
  plugin_recipes?: number
}
export type ConfigSnapshot = SnapshotSummary & {
  id: string
  name: string
  note?: string
  source: 'manual' | 'ai' | 'mcp' | 'auto'
  pinned: boolean
  created_at: string
  size_bytes: number
  summary?: SnapshotSummary
}
type SnapshotListResponse = {
  snapshots: ConfigSnapshot[] | null
  count: number
  max_count: number
  total_bytes: number
  max_bytes: number
}
type SnapshotPreview = {
  snapshot: ConfigSnapshot
  summary?: RestorePlan
  plan?: RestorePlan
  changes?: string[] | null
}
type SnapshotRestoreResult = {
  restored: boolean
  restarted: boolean
  snapshot?: ConfigSnapshot
  summary?: RestorePlan
  plan?: RestorePlan
  changes?: string[] | null
  warnings?: string[] | null
}

const snapshotSourceMeta: Record<string, { label: string; tone: string }> = {
  manual: { label: '手动', tone: 'blue' },
  ai: { label: 'AI', tone: 'violet' },
  mcp: { label: 'AI', tone: 'violet' },
  auto: { label: '自动保护', tone: 'amber' },
}

export function buildPlanFacts(plan: RestorePlan): [Child, Child][] {
  const rows: [Child, Child][] = [['备份时间', time(plan.created)]]
  if (plan.encrypted !== undefined) {
    rows.push(['加密状态', plan.encrypted ? '口令加密' : '未加密（明文）'])
  }
  if (plan.dns_enabled !== undefined || plan.dns_upstreams != null || plan.hosts != null) {
    const parts: string[] = []
    if (plan.dns_enabled !== undefined) parts.push(plan.dns_enabled ? '已开启' : '已关闭')
    if (plan.dns_upstreams != null) parts.push(`${plan.dns_upstreams} 上游`)
    if (plan.hosts != null) parts.push(`${plan.hosts} 内网域名`)
    rows.push(['DNS 优选', parts.join(' · ')])
  }
  if (plan.adblock_enabled !== undefined) {
    rows.push(['去广告', `${plan.adblock_enabled ? '已开启' : '已关闭'} · 列表 ${plan.lists} / 手动规则 ${plan.rules}`])
  } else {
    rows.push(['过滤列表 / 手动规则', `${plan.lists} / ${plan.rules}`])
  }
  rows.push(['设备策略', `${plan.devices} 台，其中 ${plan.paused} 台暂停上网`])
  if (plan.ipv6_rules != null) {
    rows.push(['IPv6 放行规则', `${plan.ipv6_rules} 条`])
  }
  if (plan.sidestore_enabled !== undefined) {
    rows.push(['SideStore 续签', plan.sidestore_enabled ? '已开启' : '已关闭'])
  }
  if ((plan.plugin_recipes ?? 0) > 0) {
    rows.push(['插件配置配方', `${plan.plugin_recipes} 个（恢复后可在插件中心按需应用）`])
  }
  rows.push(['网络唤醒', `${plan.wol} 台`])
  return rows
}

export function formatSnapshotSummary(summary?: SnapshotSummary): string {
  if (!summary) return ''
  const parts: string[] = []
  if (summary.dns_enabled !== undefined) parts.push(`DNS ${summary.dns_enabled ? '开' : '关'}`)
  if (summary.adblock_enabled !== undefined) parts.push(`去广告 ${summary.adblock_enabled ? '开' : '关'}`)
  const counts: string[] = []
  if (summary.lists) counts.push(`${summary.lists} 列表`)
  if (summary.rules) counts.push(`${summary.rules} 规则`)
  if (summary.devices) counts.push(`${summary.devices} 设备`)
  if (summary.ipv6_rules) counts.push(`${summary.ipv6_rules} IPv6`)
  if (summary.sidestore_enabled) counts.push('SideStore')
  if (counts.length) parts.push(counts.join(' / '))
  return parts.join(' · ')
}

function BackupDialog({ restore, close }: Close & { restore: boolean }) {
  const { notify } = useConsole()
  const [password, setPassword] = useState('')
  const [repeat, setRepeat] = useState('')
  const [preview, show] = useState<RestorePlan>()
  const [ready, setReady] = useState(false)
  const [file, setFile] = useState<File>()
  const [dragging, setDragging] = useState(false)
  const action = useAction()
  const endpoint = '/system/backup'
  async function submit() {
    if (!restore) {
      if (password.length > 0 && password !== repeat) throw new Error('两次输入的口令不同')
      const result = await api<{ data: string }>(endpoint, 'POST', { action: 'export', password })
      const link = document.createElement('a')
      link.download = `zteplus-${new Date().toISOString().slice(0, 10)}.zteplus`
      link.href = URL.createObjectURL(new Blob([result.data], { type: 'application/octet-stream' }))
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(link.href), 30000)
      notify(password ? '加密备份已开始下载' : '备份已开始下载')
      close()
      return
    }
    if (!file || !file.size || file.size > 20 * 1024 * 1024) throw new Error('请选择 20 MiB 以内的 .zteplus 备份文件')
    const plan = await api<RestorePlan>(endpoint, 'POST', {
      action: preview ? 'restore' : 'preview',
      confirm: preview?.confirm,
      password,
      data: (await file.text()).trim(),
    })
    if (!preview) return show(plan)
    setReady(true)
    waitAndReload(3500)
  }
  return (
    <Modal title={restore ? '恢复配置' : '导出备份'} close={close} busy={action.busy || ready}>
      {ready ? (
        <p>配置已写入，服务正在重启。检测到服务恢复后页面会自动刷新，请使用本机原密码登录。</p>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault()
            void action.run(submit)
          }}
        >
          {restore && (
            <div
              class={`drop rpkg-drop ${dragging ? 'over' : ''}`}
              onDragOver={(e) => {
                e.preventDefault()
                if (!action.busy) setDragging(true)
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault()
                setDragging(false)
                if (action.busy) return
                const dropped = e.dataTransfer?.files?.[0]
                if (!dropped) return
                setFile(dropped)
                show(undefined)
                action.clear()
              }}
            >
              <Upload />
              {file ? (
                <>
                  <b>{file.name}</b>
                  <small>{bytes(file.size)} · 点击或拖拽更换</small>
                </>
              ) : (
                <>
                  <b>点击或拖拽 .zteplus 备份文件到这里</b>
                  <small>支持 .zteplus 备份，不超过 20 MiB</small>
                </>
              )}
              <input
                type="file"
                aria-label="选择备份文件"
                disabled={action.busy}
                onChange={(e) => {
                  const picked = e.currentTarget.files?.[0]
                  if (picked) {
                    setFile(picked)
                    show(undefined)
                    action.clear()
                  }
                  e.currentTarget.value = ''
                }}
              />
            </div>
          )}
          <Password
            label={restore ? '备份口令（加密备份必填）' : '备份口令（选填）'}
            name="password"
            required={false}
            maxLength={128}
            autoComplete="off"
            value={password}
            placeholder={
              restore
                ? '明文备份请留空；加密备份请填口令'
                : '留空导出明文备份（内网推荐）；填写口令则生成加密备份'
            }
            readOnly={action.busy}
            onInput={(e) => {
              const next = e.currentTarget.value
              setPassword(next)
              if (!next) setRepeat('')
              show(undefined)
            }}
          />
          {!restore && password.length > 0 && (
            <Password
              label="再次输入口令"
              name="repeat"
              required
              maxLength={128}
              autoComplete="off"
              value={repeat}
              placeholder="请再次输入口令"
              readOnly={action.busy}
              onInput={(e) => setRepeat(e.currentTarget.value)}
            />
          )}
          {!restore && (
            <small>
              留空将导出明文备份，恢复时无需口令；若需分享或存网盘，可设置任意长度口令生成加密备份。备份不含登录密码与访问令牌。
            </small>
          )}
          {preview && (
            <>
              <Facts rows={buildPlanFacts(preview)} />
              <small class="amber">将覆盖上述配置并重启 ZTEPlus，本地 DNS 过滤会短暂中断。</small>
            </>
          )}
          <Failure error={action.error} />
          <div class="actions">
            <Button disabled={action.busy} onClick={close}>
              {t.cancel}
            </Button>
            <Button kind={preview ? 'danger' : 'primary'} type="submit" busy={action.busy}>
              {!restore ? (password ? '下载加密备份' : '下载备份') : preview ? '确认覆盖并重启服务' : '检查备份'}
            </Button>
          </div>
        </form>
      )}
    </Modal>
  )
}

function CreateSnapshotModal({ close, onCreated }: Close & { onCreated: () => Promise<void> }) {
  const [name, setName] = useState('')
  const [note, setNote] = useState('')
  const [pin, setPin] = useState(false)
  const action = useAction()
  return (
    <Modal title="保存当前快照" close={close} busy={action.busy}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void action.run(
            async () => {
              await api('/system/snapshots', 'POST', {
                name: name.trim() || undefined,
                note: note.trim() || undefined,
                pin,
              })
              await onCreated()
            },
            pin ? '已保存并锁定为打底快照' : '配置快照已保存',
            close,
          )
        }}
      >
        <label>
          快照名称（选填）
          <input
            name="name"
            maxLength={64}
            value={name}
            placeholder="例如 baseline"
            disabled={action.busy}
            onInput={(e) => setName(e.currentTarget.value)}
          />
        </label>
        <label>
          备注（选填）
          <input
            name="note"
            maxLength={200}
            value={note}
            placeholder="记录当前 DNS、去广告或设备策略状态"
            disabled={action.busy}
            onInput={(e) => setNote(e.currentTarget.value)}
          />
        </label>
        <label>
          <input
            type="checkbox"
            checked={pin}
            disabled={action.busy}
            onChange={(e) => setPin(e.currentTarget.checked)}
          />
          锁定为打底快照（防自动覆盖，AI 与手动均可一键回滚）
        </label>
        <Failure error={action.error} />
        <div class="actions">
          <Button disabled={action.busy} onClick={close}>
            {t.cancel}
          </Button>
          <Button kind="primary" type="submit" busy={action.busy}>
            保存快照
          </Button>
        </div>
      </form>
    </Modal>
  )
}

function RestoreSnapshotModal({
  snapshot,
  close,
  onRestored,
}: Close & { snapshot: ConfigSnapshot; onRestored: () => Promise<void> }) {
  const { notify, reload } = useConsole()
  const [preview, setPreview] = useState<SnapshotPreview>()
  const [loading, setLoading] = useState(true)
  const [previewErr, setPreviewErr] = useState('')
  const [restarting, setRestarting] = useState(false)
  const [restoreWarnings, setRestoreWarnings] = useState<string[]>([])
  const action = useAction()
  const mounted = useRef(true)
  const snapPath = `/system/snapshots/${encodeURIComponent(snapshot.id)}`

  useEffect(() => () => {
    mounted.current = false
  }, [])

  const loadPreview = useCallback(async () => {
    setLoading(true)
    setPreviewErr('')
    try {
      const res = await api<SnapshotPreview>(`${snapPath}/preview`, 'POST')
      if (mounted.current) setPreview(res)
    } catch (error) {
      if (mounted.current) setPreviewErr((error as Error).message)
    } finally {
      if (mounted.current) setLoading(false)
    }
  }, [snapPath])

  useEffect(() => {
    void loadPreview()
  }, [loadPreview])

  async function confirmRestore() {
    const res = await api<SnapshotRestoreResult>(`${snapPath}/restore`, 'POST')
    if (res?.restarted) {
      setRestarting(true)
      notify('快照已恢复，服务正在重启…')
      waitAndReload(3500)
      return
    }
    const warnings = formatSnapshotRestoreWarnings(res?.warnings)
    await Promise.all([reload(), onRestored()])
    if (warnings.length > 0) {
      setRestoreWarnings(warnings)
      notify(`快照配置已写入（含 ${warnings.length} 项提醒，请在弹窗中查看）`)
      return
    }
    notify('配置快照已恢复')
    close()
  }

  const changes = preview?.changes ?? []
  const src = snapshotSourceMeta[snapshot.source] ?? { label: snapshot.source || '手动', tone: 'muted' }
  return (
    <Modal title={`恢复快照：${snapshot.name || snapshot.id}`} close={close} busy={action.busy || restarting}>
      {restarting ? (
        <p>快照配置已写入，服务正在重启。检测到服务恢复后页面会自动刷新。</p>
      ) : restoreWarnings.length > 0 ? (
        <div class="stack">
          <div class="stack tight inset" role="alert">
            <b>快照配置已写入，请核对未完成步骤或提醒（{restoreWarnings.length} 项）：</b>
            <ul class="snapshot-changes">
              {restoreWarnings.map((warning, i) => (
                <li key={i}>{warning}</li>
              ))}
            </ul>
          </div>
          <div class="actions">
            <Button kind="primary" onClick={close}>
              知道了
            </Button>
          </div>
        </div>
      ) : (
        <div class="stack">
          <div class="row wrap">
            <b>{snapshot.name || snapshot.id}</b>
            {snapshot.pinned && <Badge tone="teal">打底 · 已锁定</Badge>}
            <Badge tone={src.tone}>{src.label}</Badge>
            <small class="muted">
              {time(snapshot.created_at)} · {bytes(snapshot.size_bytes)}
            </small>
          </div>
          {snapshot.note && <small class="snapshot-note">{snapshot.note}</small>}
          <Failure error={previewErr} retry={() => void loadPreview()} />
          {loading && !preview && (
            <div class="stack tight">
              <Loader />
              <small class="muted">正在对比快照与当前配置差异…</small>
            </div>
          )}
          {preview && (
            <>
              {changes.length > 0 ? (
                <div class="stack tight inset snapshot-diff">
                  <b>配置变更对比（{changes.length} 项）</b>
                  <ul class="snapshot-changes">
                    {changes.map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div class="hint">该快照与当前配置无主要差异，仍可执行恢复。</div>
              )}
              {(preview.summary || preview.plan) && <Facts rows={buildPlanFacts((preview.summary ?? preview.plan)!)} />}
              <small class="amber">
                将写入快照内的设备、过滤、DNS 等设置，并尝试立即生效。保留现有自动化规则、插件及其授权。系统会尝试保存恢复前的保护快照。
              </small>
            </>
          )}
          <Failure error={action.error} />
          <div class="actions">
            <Button disabled={action.busy} onClick={close}>
              {t.cancel}
            </Button>
            <Button
              kind="danger"
              icon={<RotateCcw />}
              busy={action.busy}
              disabled={loading || !!previewErr || !preview}
              onClick={() => void action.run(confirmRestore)}
            >
              确认恢复快照
            </Button>
          </div>
        </div>
      )}
    </Modal>
  )
}

function BackupCard() {
  const { status } = useConsole()
  const [dialog, show] = useState<'export' | 'restore'>()
  const [createOpen, setCreateOpen] = useState(false)
  const [restoreTarget, setRestoreTarget] = useState<ConfigSnapshot>()
  const [deleteTarget, setDeleteTarget] = useState<ConfigSnapshot>()
  const [busyId, setBusyId] = useState('')
  const isMock = status.build === 'dev-mock'
  const snapshots = useRemote<SnapshotListResponse>(isMock ? null : '/system/snapshots')
  const snapAction = useAction()
  const list = snapshots.data?.snapshots ?? []

  function togglePin(snap: ConfigSnapshot) {
    const key = `pin:${snap.id}`
    setBusyId(key)
    void snapAction.run(async () => {
      try {
        await api(`/system/snapshots/${encodeURIComponent(snap.id)}/pin`, 'POST', { pinned: !snap.pinned })
        await snapshots.reload()
      } finally {
        setBusyId('')
      }
    }, snap.pinned ? '已解除打底锁定' : '已锁定为打底快照')
  }

  return (
    <Card
      class="span"
      title={
        <>
          <Archive class="blue" />
          配置备份与快照
        </>
      }
    >
      <div class="backup-row">
        <small class="shrink">
          包含 DNS 优选与内网域名、去广告规则与开关、设备策略、IPv6 规则、SideStore 及网络唤醒；登录密码与访问令牌不包含在内。
        </small>
        <div class="actions">
          <Button
            icon={<Download />}
            disabled={isMock}
            title={isMock ? '模拟环境暂不支持配置备份' : undefined}
            onClick={() => show('export')}
          >
            导出备份
          </Button>
          <Button
            icon={<Upload />}
            disabled={isMock}
            title={isMock ? '模拟环境暂不支持配置备份' : undefined}
            onClick={() => show('restore')}
          >
            恢复配置
          </Button>
        </div>
      </div>
      {isMock ? (
        <small class="amber">当前为模拟环境，暂不支持导出、快照与恢复配置。</small>
      ) : (
        <div class="stack tight snapshot-section">
          <div class="snapshot-head">
            <div class="row wrap">
              <h3>路由器内置快照</h3>
              {snapshots.data && (
                <Badge tone="muted">
                  {snapshots.data.count}/{snapshots.data.max_count} · {bytes(snapshots.data.total_bytes)}
                </Badge>
              )}
            </div>
            <Button
              kind="primary"
              icon={<Plus />}
              disabled={snapAction.busy}
              onClick={() => setCreateOpen(true)}
            >
              保存当前快照
            </Button>
          </div>
          <Failure error={snapshots.error} retry={snapshots.reload} />
          <Failure error={snapAction.error} />
          {!snapshots.data && !snapshots.error && <Loader />}
          {snapshots.data && list.length === 0 && (
            <div class="hint">
              尚未保存快照。建议先保存一份打底快照，AI 调优或手动修改出错时可一键回滚。
            </div>
          )}
          {list.length > 0 && (
            <div class="snapshot-list">
              {list.map((snap) => {
                const src = snapshotSourceMeta[snap.source] ?? { label: snap.source || '手动', tone: 'muted' }
                const summaryText = formatSnapshotSummary(snap.summary ?? snap)
                return (
                  <div class={`snapshot-item ${snap.pinned ? 'pinned' : ''}`} key={snap.id}>
                    <div class="snapshot-main">
                      <div class="row wrap snapshot-title-row">
                        <b>{snap.name || snap.id}</b>
                        {snap.pinned && <Badge tone="teal">打底 · 已锁定</Badge>}
                        <Badge tone={src.tone}>{src.label}</Badge>
                        <small class="muted">
                          {time(snap.created_at)} · {bytes(snap.size_bytes)}
                        </small>
                      </div>
                      {snap.note && <small class="snapshot-note">{snap.note}</small>}
                      {summaryText && <small class="muted">{summaryText}</small>}
                    </div>
                    <div class="snapshot-actions">
                      <Button
                        kind="ghost"
                        class="inline-btn snapshot-btn"
                        icon={<Pin />}
                        busy={busyId === `pin:${snap.id}`}
                        disabled={snapAction.busy}
                        onClick={() => togglePin(snap)}
                      >
                        {snap.pinned ? '解锁' : '锁定'}
                      </Button>
                      <Button
                        kind="ghost"
                        class="inline-btn snapshot-btn"
                        icon={<RotateCcw />}
                        disabled={snapAction.busy}
                        onClick={() => setRestoreTarget(snap)}
                      >
                        恢复
                      </Button>
                      <a
                        class="btn ghost inline-btn snapshot-btn"
                        href={`/api/v1/system/snapshots/${encodeURIComponent(snap.id)}/download`}
                        download
                      >
                        <Download />
                        下载
                      </a>
                      <Button
                        kind="ghost"
                        class="inline-btn red snapshot-btn"
                        icon={<Trash2 />}
                        disabled={snapAction.busy}
                        onClick={() => setDeleteTarget(snap)}
                      >
                        删除
                      </Button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}
      {dialog && <BackupDialog restore={dialog === 'restore'} close={() => show(undefined)} />}
      {createOpen && (
        <CreateSnapshotModal close={() => setCreateOpen(false)} onCreated={snapshots.reload} />
      )}
      {restoreTarget && (
        <RestoreSnapshotModal
          snapshot={restoreTarget}
          close={() => setRestoreTarget(undefined)}
          onRestored={snapshots.reload}
        />
      )}
      {deleteTarget && (
        <Confirm
          title={deleteTarget.pinned ? '删除已锁定打底快照' : '删除配置快照'}
          danger
          close={() => setDeleteTarget(undefined)}
          success="快照已删除"
          task={async () => {
            const force = deleteTarget.pinned ? '?force=1' : ''
            await api(`/system/snapshots/${encodeURIComponent(deleteTarget.id)}${force}`, 'DELETE')
            await snapshots.reload()
          }}
        >
          {deleteTarget.pinned
            ? `「${deleteTarget.name || deleteTarget.id}」已锁定为打底快照，删除后将无法一键回滚到此状态，确认强制删除？`
            : `确认删除配置快照「${deleteTarget.name || deleteTarget.id}」？删除后不可恢复。`}
        </Confirm>
      )}
    </Card>
  )
}

const repoURL = 'https://github.com/MiohalationM/zteplus'
const authorURL = 'https://github.com/MiohalationM'

function LicenseModal({ close }: Close) {
  const [text, setText] = useState('')
  const [err, setErr] = useState('')
  useEffect(() => {
    fetch('/licenses.txt')
      .then((r) => (r.ok ? r.text() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then(setText)
      .catch(() => setErr('未能读取第三方开源许可文件。'))
  }, [])
  return (
    <Modal title="开源协议与第三方许可" close={close} wide>
      <p>ZTEPlus 本体采用 GNU General Public License v3.0（GPL-3.0）开源协议发布。后端零第三方 Go 依赖；前端内嵌组件许可声明如下：</p>
      <Failure error={err} />
      {text ? <pre class="license-text selectable">{text}</pre> : !err && <Loader />}
    </Modal>
  )
}

export function buildSilentUpgradeRows(
  u: SilentUpgrade | undefined,
  formatVal: (v?: number) => Child,
): [Child, Child][] {
  if (u?.source === 'miwifi_otapred') {
    return [
      ['固件自动升级 (otapred)', formatVal(u.auto_upgrade)],
      ['插件自动升级 (otapred)', formatVal(u.scheduled_upgrade)],
    ]
  }
  const rows: [Child, Child][] = [
    ['自动升级', formatVal(u?.auto_upgrade)],
    ['计划升级', formatVal(u?.scheduled_upgrade)],
    ['定时开关', formatVal(u?.timer_switch)],
    ['用户升级设置', formatVal(u?.upgrade_user_cfg_en)],
  ]
  if (u?.random_upgrade !== undefined) {
    rows.push(['随机静默升级 (RandomUpgrade)', formatVal(u.random_upgrade)])
  }
  return rows
}

export function resolveAboutCopy(vendor?: string): { summary: string; affiliation: string } {
  if ((vendor || '').trim().toLowerCase() === 'xiaomi') {
    return {
      summary:
        '面向原厂固件路由器的零刷机开源增强控制台（当前运行于小米 MiWiFi 适配模式），完整保留原厂无线与 MTK HWNAT/WED 硬件加速。',
      affiliation: '小米（Xiaomi）及中兴通讯（ZTE）',
    }
  }
  return {
    summary:
      '面向中兴原厂固件路由器（巡天 BE3600 Pro / BE5100 / BE5100 Pro+ / 问天 BE6800 Pro+ / BE7200 Pro+ 等机型）的零刷机开源增强控制台，完整保留原厂 Wi-Fi 7 与硬件加速。',
    affiliation: '中兴通讯（ZTE）',
  }
}

function AboutCard({ vendor }: { vendor?: string }) {
  const { status } = useConsole()
  const [licenses, showLicenses] = useState(false)
  const ver = status.build?.match(/^\d+\.\d+\.\d+[^+]*/)?.[0] || status.version
  const commit = status.build?.includes('+') ? status.build.slice(status.build.indexOf('+') + 1) : ''
  const about = resolveAboutCopy(vendor)
  return (
    <Card
      class="span"
      title={
        <>
          <Info class="blue" />
          关于 ZTEPlus
        </>
      }
      side={<Badge tone="teal">GPL-3.0 开源</Badge>}
    >
      <p>{about.summary}</p>
      <div class="about-links">
        <a class="btn" href={repoURL} target="_blank" rel="noreferrer">
          GitHub 仓库
          <ArrowUpRight />
        </a>
        <a class="btn" href={authorURL} target="_blank" rel="noreferrer">
          作者主页
          <ArrowUpRight />
        </a>
        <a class="btn" href={`${repoURL}#readme`} target="_blank" rel="noreferrer">
          项目主页
          <ArrowUpRight />
        </a>
        <a class="btn" href={`${repoURL}/releases`} target="_blank" rel="noreferrer">
          更新日志
          <ArrowUpRight />
        </a>
        <a class="btn" href={`${repoURL}/issues`} target="_blank" rel="noreferrer">
          反馈问题
          <ArrowUpRight />
        </a>
        <Button icon={<BookOpen />} onClick={() => showLicenses(true)}>
          开源许可说明
        </Button>
      </div>
      <small class="muted">
        当前版本 v{ver}{commit ? `（${commit}）` : ''} · 本项目为独立社区开源项目，与{about.affiliation}无任何官方关联。
      </small>
      {licenses && <LicenseModal close={() => showLicenses(false)} />}
    </Card>
  )
}

type Tab = 'status' | 'notifications'
const tabs: { id: Tab; label: string }[] = [
  { id: 'status', label: t.systemStatusTab },
  { id: 'notifications', label: t.systemNotifyTab },
]

function resolveSystemTab(tab?: string): Tab {
  if (tab === 'notifications') return 'notifications'
  return 'status'
}

export default function System() {
  const { status, sample, reload, openOnboarding, tab: contextTab, setTab } = useConsole()
  const [local, setLocal] = useState<Tab>(() => resolveSystemTab(contextTab))
  const [advOpen, setAdvOpen] = useState(() => location.hash === '#health-center')
  const userToggledAdv = useRef(false)
  useEffect(() => {
    // /notifications deep-links straight to the notifications tab; /system resets.
    setLocal(resolveSystemTab(contextTab))
  }, [contextTab])
  useEffect(() => {
    if (local !== 'status' || location.hash !== '#health-center') return
    setAdvOpen(true)
    const frame = requestAnimationFrame(() => {
      document.getElementById('health-center')?.scrollIntoView({
        behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
        block: 'start',
      })
    })
    return () => cancelAnimationFrame(frame)
  }, [local])
  const onStatus = local === 'status'
  const info = useRemote<Info>(onStatus ? '/system/info' : null)
  const security = useRemote<Security>(onStatus ? '/security' : null, 60000)
  const health = useRemote<{ status: 'ok' | 'safe_mode' | 'degraded' }>(onStatus ? '/system/health' : null, 15000)
  const storage = useRemote<Storage>(onStatus ? '/storage' : null, 30000)
  const recovery = useRemote<Recovery>(onStatus ? '/recovery' : null, 15000)
  const switchVal = (v?: number) =>
    v == null ? '—' : v === 0 ? <span class="green">已关闭 (0)</span> : <span class="amber">已开启 ({v})</span>
  const action = useAction()
  const wizardAction = useAction()
  const healthLabel = { ok: '主程序已响应', safe_mode: t.safe, degraded: t.degraded }
  const derivedHealth = health.error ? undefined : health.data?.status
  const storageData = storage.data ?? status.storage
  const storageLow = storageData.plugin_free_bytes < storageData.plugin_floor_bytes
  const recoveryData = recovery.data ?? status.recovery
  const sec = security.data
  const secSteward = status.stewards?.find((s) => s.id === 'sec-guard')
  const secGuard = resolveSecGuardState(secSteward, sec)
  const u = sec?.silent_upgrade
  const hw = info.data?.hardware
  const hwTier = hw?.tier ? tierMeta[hw.tier] : undefined
  const fw = resolveSystemFirmware(info.data, status.model)
  const clockSuspect = !!status.clock?.suspect
  const hasAdvWarn =
    secGuard.state === 'inactive' ||
    secGuard.state === 'stale' ||
    !!(u && u.known && !u.all_locked) ||
    storageLow ||
    location.hash === '#health-center'
  useEffect(() => {
    if (hasAdvWarn && !userToggledAdv.current) setAdvOpen(true)
  }, [hasAdvWarn])
  function select(next: Tab) {
    setLocal(next)
    setTab(next === 'status' ? undefined : next)
  }
  function scrollToHealthCenter() {
    setAdvOpen(true)
    userToggledAdv.current = true
    if (location.hash !== '#health-center') history.replaceState(null, '', '/system#health-center')
    requestAnimationFrame(() => {
      document.getElementById('health-center')?.scrollIntoView({
        behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
        block: 'start',
      })
    })
  }
  return (
    <div class="stack">
      <div class="tabs page-tabs">
        <Selection value={local} />
        {tabs.map((item) => (
          <button key={item.id} aria-pressed={local === item.id} onClick={() => select(item.id)}>
            {item.label}
          </button>
        ))}
      </div>
      {local === 'status' && (
        <div class="columns">
          {clockSuspect && (
            <div class="notice amber span" role="alert">
              <Clock />
              <div>
                <b>{t.clockSuspectNotice}</b>
                <small>{t.clockHint}</small>
              </div>
              <Button
                kind="primary"
                icon={<Clock />}
                busy={action.busy}
                onClick={() => void action.run(async () => {
                  await api('/system/clock/sync', 'POST')
                  await reload()
                }, t.clockSynced)}
              >
                {t.clockSyncNow}
              </Button>
            </div>
          )}
          <section class="card span system-summary">
            <div class="system-summary-head">
              <div class="system-summary-id">
                <Cpu class="blue" />
                <h2>{status.model || t.system}</h2>
                <div class="row wrap">
                  <Badge tone={derivedHealth === 'ok' ? 'green' : health.error ? 'amber' : 'muted'}>
                    {derivedHealth ? healthLabel[derivedHealth] : health.error ? '主程序状态未确认' : '正在读取主程序状态'}
                  </Badge>
                  {hwTier && <Badge tone={hwTier.tone}>{hwTier.label}</Badge>}
                  {secGuard.state === 'inactive' && <Badge tone="red">端口保护未生效</Badge>}
                  {secGuard.state === 'stale' && <Badge tone="amber">护盾检测过期</Badge>}
                  {u && u.known && !u.all_locked && <Badge tone="amber">静默升级未锁</Badge>}
                  {storageLow && <Badge tone="red">闪存余量低</Badge>}
                </div>
              </div>
              <div class="system-summary-actions">
                <Button
                  icon={<Activity />}
                  onClick={scrollToHealthCenter}
                >
                  健康中心
                </Button>
                <Button
                  icon={<HeartPulse />}
                  busy={wizardAction.busy}
                  onClick={() =>
                    void wizardAction.run(async () => {
                      await api('/system/onboarding', 'POST', { action: 'reopen' })
                      await reload()
                      openOnboarding()
                    })
                  }
                >
                  快速引导
                </Button>
                <a
                  class="btn"
                  href={`http://${location.hostname}/`}
                  target="_blank"
                  rel="noopener"
                  title="宽带拨号、Wi-Fi、访客网络、Mesh、DHCP 和原厂固件升级"
                >
                  <Network />
                  {t.openNative}
                  <ArrowUpRight />
                </a>
              </div>
            </div>
            <Failure error={info.error} retry={info.reload} />
            <Failure error={wizardAction.error} />
            <dl class="system-summary-grid">
              <div>
                <dt>{t.build}</dt>
                <dd>{status.build || status.version}</dd>
              </div>
              <div>
                <dt>{fw.label}</dt>
                <dd>
                  {fw.value}
                  {status.kernel && <small>内核 {status.kernel}</small>}
                </dd>
              </div>
              <div>
                <dt>{t.uptime}</dt>
                <dd>{uptime(status.uptime_seconds)}</dd>
              </div>
              <div>
                <dt>{t.memory}</dt>
                <dd>{`${bytes(sample?.mem_available_bytes)} ${t.available} / ${bytes(sample?.mem_total_bytes)}`}</dd>
              </div>
              <div>
                <dt>{t.space}</dt>
                <dd>
                  <span class={storageLow ? 'red' : undefined}>
                    {bytes(storageData.plugin_free_bytes)} 可用
                  </span>
                  <small>运行内存余 {bytes(storageData.runtime_free_bytes)}</small>
                </dd>
              </div>
            </dl>
          </section>
          <UpdateCard vendor={hw?.vendor} />
          <BackupCard />
          <DiagnosticsCard />
          <details
            class="card span adv-maint"
            open={advOpen}
            onToggle={(e) => setAdvOpen((e.currentTarget as HTMLDetailsElement).open)}
          >
            <summary onClick={() => { userToggledAdv.current = true }}>
              <span class="adv-maint-title">
                <ChevronRight class="adv-maint-chev" />
                <span>高级运维与硬件详情</span>
                {secGuard.state === 'inactive' && <Badge tone="red">端口保护异常</Badge>}
                {secGuard.state === 'stale' && <Badge tone="amber">护盾检测过期</Badge>}
                {u && u.known && !u.all_locked && <Badge tone="amber">静默升级未锁</Badge>}
                {storageLow && <Badge tone="red">闪存余量低</Badge>}
              </span>
              <span class="adv-maint-hint">端口护盾 · 硬件参数 · 存储 · 自动化 · 故障恢复 · 关于</span>
            </summary>
            <div class="columns adv-maint-body">
              <Card
                class={hw ? undefined : 'span'}
                title={
                  <>
                    <ShieldCheck class="teal" />
                    {t.security}
                  </>
                }
              >
                <Failure error={security.error} retry={security.reload} />
                <Facts
                  rows={[
                    [
                      '管理端口保护',
                      <Badge tone={secGuard.tone}>{t.secGuardStates[secGuard.state] || secGuard.label}</Badge>,
                    ],
                    ...(secGuard.summary ? ([['护盾状态说明', secGuard.summary]] as [Child, Child][]) : []),
                    [t.protectedPorts, sec?.protected_ports?.join(' / ')],
                    ['局域网范围', sec?.lan_cidr],
                    [t.lastCheck, time(sec?.last_check)],
                  ]}
                />
                <div class="card-subhead">
                  <h3>{t.silent}</h3>
                  {(!u || u.known) && (
                    <Badge tone={!u ? 'muted' : u.all_locked ? 'green' : 'amber'}>
                      {!u ? '—' : u.all_locked ? t.locked : t.unlocked}
                    </Badge>
                  )}
                </div>
                {!u || u.known ? (
                  <>
                    <Facts rows={buildSilentUpgradeRows(u, switchVal)} />
                    {u && !u.all_locked && (
                      <div class="hint amber" role="status">
                        {u.source === 'miwifi_otapred'
                          ? '检测到原厂自动升级开关未完全关闭，固件更新可能导致 SSH 或控制台失效。建议在小米路由器管理后台关闭原厂自动更新。'
                          : '检测到原厂自动升级开关未完全关闭，固件更新可能导致控制台失效。建议在 ZTEPlus 工具箱中关闭原厂自动更新。'}
                      </div>
                    )}
                  </>
                ) : (
                  <p class="amber">{t.unknownUpgrade}</p>
                )}
                <Failure error={u?.error} />
              </Card>
              {hw && (
                <Card
                  title={
                    <>
                      <Network class="teal" />
                      硬件能力
                    </>
                  }
                >
                  <Facts
                    rows={([
                      [
                        '处理器与内存',
                        [
                          hw.cpu_name ? `${hw.cpu_name}${hw.cpu_cores ? ` (${hw.cpu_cores} 核)` : ''}` : hw.cpu_cores ? `${hw.cpu_cores} 核` : '',
                          hw.ram_mb ? `${hw.ram_mb} MiB RAM` : '',
                          hw.flash_mb ? `${hw.flash_mb} MiB Flash` : '',
                        ]
                          .filter(Boolean)
                          .join(' · ') || '—',
                      ],
                      [
                        '硬件转发容量',
                        formatForwardingCapacity(hw),
                      ],
                      [
                        '档位自适配配额',
                        `控制面 ${info.data?.limits.go_memory_limit_mb ?? hw.limits.go_memory_limit_mb} MiB · 插件 ${info.data?.limits.plugin_memory_cap_mb ?? hw.limits.plugin_memory_cap_mb} MiB · 去广告 ${Math.round((info.data?.limits.adblock_max_rules ?? hw.limits.adblock_max_rules ?? 800000) / 10000)} 万条 · 快照 ${info.data?.limits.max_snapshots ?? hw.limits.max_snapshots} 份`,
                      ],
                      ...(hw.ports?.length
                        ? [
                            [
                              '物理网口',
                              <div class="row wrap">
                                {hw.ports.map((p) => {
                                  const spd = formatPortSpeed(p.max_speed_mbps)
                                  return (
                                    <Badge key={p.name} tone={p.link_up ? 'green' : 'muted'}>
                                      {p.name}
                                      {p.role === 'wan' ? ' WAN' : ''}
                                      {spd ? ` ${spd}` : ''}
                                    </Badge>
                                  )
                                })}
                              </div>,
                            ] as [Child, Child],
                          ]
                        : []),
                      ...(hw.radios?.length
                        ? [
                            [
                              `无线射频${wifiVendorLabel[hw.wifi_vendor] ? `（${wifiVendorLabel[hw.wifi_vendor]}）` : ''}`,
                              <div class="row wrap">
                                {hw.radios.map((r) => (
                                  <Badge key={`${r.band}-${r.iface}`} tone={r.mlo ? 'violet' : 'blue'}>
                                    {r.mlo
                                      ? 'MLO'
                                      : `${r.band}${r.channel ? ` CH${r.channel}` : ''}${r.width_mhz ? ` ${r.width_mhz}MHz` : ''}${r.client_count ? ` (${r.client_count})` : ''}`}
                                  </Badge>
                                ))}
                              </div>,
                            ] as [Child, Child],
                          ]
                        : []),
                      ...(hw.usb?.present
                        ? [
                            [
                              'USB 扩展口',
                              `${hw.usb.ports || 1} 口 · 已接入 ${hw.usb.connected_devices} 台设备 · Samba ${
                                hw.usb.samba_enabled
                                  ? hw.usb.netbios_name
                                    ? `已开启 (${hw.usb.netbios_name})`
                                    : '已开启'
                                  : '未开启'
                              }`,
                            ] as [Child, Child],
                          ]
                        : []),
                    ] as [Child, Child][])}
                  />
                </Card>
              )}
              <Card
                title={
                  <>
                    <HardDrive class="violet" />
                    {t.space}
                  </>
                }
              >
                <Failure error={storage.error} retry={storage.reload} />
                {storageLow && <Failure error={t.lowSpace} />}
                {storageData.plugin_total_bytes > 0 && (
                  <Meter
                    label={t.flash}
                    value={storageData.plugin_total_bytes - storageData.plugin_free_bytes}
                    max={storageData.plugin_total_bytes}
                    tone={storageLow ? 'red' : 'violet'}
                  />
                )}
                <Facts
                  rows={[
                    [t.flash, storageData.plugin_total_bytes > 0 ? bytes(storageData.plugin_total_bytes) : '—'],
                    [t.pluginUsage, bytes(storageData.plugin_installed_bytes ?? 0)],
                    [t.available, bytes(storageData.plugin_free_bytes)],
                    [t.runtime, bytes(storageData.runtime_free_bytes)],
                  ]}
                />
              </Card>
              <Card
                title={
                  <>
                    <HeartPulse class="amber" />
                    {t.recover}
                  </>
                }
              >
                <Failure error={recovery.error} retry={recovery.reload} />
                <div class="stack tight">
                  <small>主程序响应与业务可用性分别检查。<a href="/dns">DNS 优选</a>可核对上游，<a href="/plugins">插件中心</a>可查看业务状态和撤权。</small>
                  <small>
                    {hw?.vendor === 'xiaomi'
                      ? '面板无法访问时，可通过 SSH 执行 /data/zteplus/stop.sh --clean-firewall 恢复原厂直连，或检查 /var/run/zteplus/logs/daemon.log。'
                      : '面板无法访问时，可通过 ZTEPlus 工具箱检查 SSH 和插件停用入口。请先核对设备与备份。'}
                  </small>
                </div>
                <Facts
                  rows={([
                    ['运行状态', t.recoveryStates[recoveryData.state] || recoveryData.state],
                    [t.crashes, recoveryData.crashes_in_120s],
                    [t.lastCrash, time(recoveryData.last_crash)],
                    ...(time(recoveryData.bypass_since) !== '—'
                      ? [[t.bypassSince, time(recoveryData.bypass_since)] as [Child, Child]]
                      : []),
                    [t.lastAction, formatRecoveryAction(recoveryData.last_action)],
                  ] as [Child, Child][])}
                />
                {info.data?.dev_mock && (
                  <div class="actions left">
                    <Button
                      busy={action.busy}
                      onClick={() =>
                        action.run(async () => {
                          await api('/recovery/simulate-crash', 'POST')
                          await recovery.reload()
                        }, t.simulate)
                      }
                    >
                      {t.simulate}
                    </Button>
                  </div>
                )}
                <Failure error={action.error} />
              </Card>
              <HealthCenter />
              <div class="span">
                <CPUDetails />
              </div>
              <AboutCard vendor={hw?.vendor} />
            </div>
          </details>
        </div>
      )}
      {local === 'notifications' && (
        <Suspense fallback={<Loader />}>
          <Notifications />
        </Suspense>
      )}
    </div>
  )
}
