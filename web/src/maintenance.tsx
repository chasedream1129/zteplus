import type { ComponentChildren } from 'preact'
import { useEffect, useRef, useState } from 'preact/hooks'
import {
  CheckCircle2,
  Clock,
  Download,
  FileDown,
  LoaderCircle,
  RefreshCw,
  Stethoscope,
  Trash2,
  Upload,
} from 'lucide-preact'
import { ApiError, api, isRequestAborted, uploadForm, useRemote, waitAndReload } from './api'
import { t } from './i18n'
import { networkRows, type NetworkSummary } from './network-summary'
import {
  describeSystemUpdateProgress,
  mergeUpdateProgress,
  parseReleaseNotesBlocks,
  resolveUpdateCheckState,
  type ReleaseNoteBlock,
  type Status,
  type UpdateProgress,
} from './model'
import { describeUploadProgress, newMarketOpId } from './rpkg'
import {
  Badge,
  Button,
  Card,
  Confirm,
  CopyButton,
  Facts,
  Failure,
  Modal,
  Toggle,
  bytes,
  time,
  useAction,
  useConsole,
} from './ui'

type UpdateState = {
  pending: boolean
  previous_sha256?: string
  previous_version?: string
  target_sha256?: string
  target_version?: string
  applied_at?: string
  boot_attempts: number
  confirmed_at?: string
  last_rollback_reason?: string
}
type UpdateBackup = { path?: string; exists: boolean; size: number; sha256?: string; version?: string; mod_time?: string }
type UpdateCheck = {
  current_version: string
  current_build?: string
  manifest_url: string
  latest_version: string
  latest_build?: string
  published_at?: string
  notes?: string
  url?: string
  sha256?: string
  size?: number
  has_update: boolean
  comparison: number
  checked_at: string
}
type UpdateStatus = {
  version: string
  build: string
  package_path: string
  package_exists: boolean
  package_sha256?: string
  package_size: number
  backup?: UpdateBackup
  state: UpdateState
  pending: boolean
  check_state?: 'unchecked' | 'up_to_date' | 'update_available' | 'source_unreachable' | 'disabled'
  last_check_error?: string
  last_check?: UpdateCheck
  manifest_url: string
  default_manifest_url?: string
  online_enabled?: boolean
  auto_check?: boolean
  reclaimable_bytes: number
}
type UpdatePreview = {
  source: string
  confirm: string
  expires_at: string
  version?: string
  build?: string
  published_at?: string
  notes?: string
  package_sha256: string
  package_size: number
  binary_sha256: string
  binary_size: number
  signed: boolean
  signature_state: string
  manifest_url?: string
  plugin_free_bytes: number
  plugin_free_after_bytes: number
  plugin_floor_bytes: number
  current_package_sha256?: string
  current_package_size?: number
}

function buildCommit(version?: string, build?: string) {
  const raw = (build || '').trim()
  if (!raw) return ''
  if (version && raw === version) return ''
  const plus = raw.indexOf('+')
  if (plus >= 0 && raw.slice(plus + 1)) return raw.slice(plus + 1)
  return raw
}

type DoctorCheck = {
  id: string
  label: string
  status: 'ok' | 'warn' | 'fail'
  summary: string
  detail?: string
  suggestion?: string
  latency_ms?: number
}
type DoctorReport = {
  checked_at: string
  overall: 'ok' | 'warn' | 'fail'
  duration_ms: number
  checks: DoctorCheck[]
}
type DiagBundle = {
  filename: string
  generated_at: string
  size_bytes: number
  redacted_fields: string[]
  content: string
}

function doctorTone(status: 'ok' | 'warn' | 'fail') {
  return status === 'ok' ? 'green' : status === 'warn' ? 'amber' : 'red'
}

function ReleaseNotes({ notes }: { notes?: string }) {
  const blocks = parseReleaseNotesBlocks(notes)
  if (!blocks.length) return null
  const children: ComponentChildren[] = []
  let items: ReleaseNoteBlock[] = []
  const flushItems = (keyBase: number) => {
    if (!items.length) return
    const batch = items
    items = []
    children.push(
      <ul key={`ul-${keyBase}`}>
        {batch.map((item, idx) => (
          <li key={idx}>
            {item.title ? (
              <>
                <strong>{item.title}</strong>
                {item.text ? `：${item.text}` : ''}
              </>
            ) : (
              item.text
            )}
          </li>
        ))}
      </ul>,
    )
  }
  blocks.forEach((block, i) => {
    if (block.kind === 'item') {
      items.push(block)
      return
    }
    flushItems(i)
    if (block.kind === 'heading') {
      children.push(<h4 key={`h-${i}`}>{block.text}</h4>)
    } else {
      children.push(<p key={`p-${i}`}>{block.text}</p>)
    }
  })
  flushItems(blocks.length)
  return <div class="update-notes">{children}</div>
}

export function resolveFirmwareUpgradeGuide(vendor?: string): {
  summary: string
  intro: string
  recommended: string
  afterward: string
} {
  if (vendor === 'xiaomi') {
    return {
      summary: '想升级小米官方固件？',
      intro: '这里升级的是 ZTEPlus 控制台；如需手动升级小米原厂固件，请注意部分版本可能会重置 SSH 或自启项。',
      recommended:
        '推荐做法：① 先在下方导出一次 .zteplus 配置 → ② 确认已保留持久化 SSH 入口，并按需通过 SSH 执行 /data/zteplus/uninstall.sh --keep-config 清理运行态与防火墙链 → ③ 去小米管理页手动升级 → ④ 升完确认 SSH 可用后重新部署 ZTEPlus。',
      afterward:
        '如果升级后面板无法访问：通过 SSH 执行 /data/zteplus/stop.sh --clean-firewall 可一键恢复原厂直连并清理所有 ZTEPLUS 防火墙链。',
    }
  }
  return {
    summary: '想升级中兴官方固件？',
    intro: '这里升级的是 ZTEPlus 控制台；已关闭的后台静默更新不会影响你去原厂管理页手动升级中兴官方固件。',
    recommended: '',
    afterward: '',
  }
}

export function UpdateCard({ vendor }: { vendor?: string } = {}) {
  const { status, notify, setUpdateRestarting } = useConsole()
  const remote = useRemote<UpdateStatus>('/system/update', 0)
  const action = useAction()
  const modalAction = useAction()
  const [busyOp, setBusyOp] = useState('')
  const [check, setCheck] = useState<UpdateCheck>()
  const [preview, setPreview] = useState<UpdatePreview>()
  const [file, setFile] = useState<File>()
  const [dragging, setDragging] = useState(false)
  const [cardDragging, setCardDragging] = useState(false)
  const cardDragDepth = useRef(0)
  const [bgChecking, setBgChecking] = useState(false)
  const [fetchingUpdate, setFetchingUpdate] = useState(false)
  const [fetchCanceling, setFetchCanceling] = useState(false)
  const [fetchProgress, setFetchProgress] = useState<UpdateProgress>()
  const [fetchElapsedSec, setFetchElapsedSec] = useState(0)
  const [fetchError, setFetchError] = useState('')
  const fetchAbortRef = useRef<AbortController | null>(null)
  const activeFetchOpIdRef = useRef('')
  const fetchCanceledByUserRef = useRef(false)
  const [uploadProg, setUploadProg] = useState<{ loaded: number; total: number; speedBps: number }>({
    loaded: 0,
    total: 0,
    speedBps: 0,
  })
  const [uploadElapsedSec, setUploadElapsedSec] = useState(0)
  const [restarting, setRestarting] = useState(false)
  const [dialog, setDialog] = useState<'offline' | 'confirm' | 'rollback' | 'cleanup'>()
  const mounted = useRef(true)
  const autoChecked = useRef(false)
  const prevStatusPending = useRef(status.update_pending)
  const data = remote.data

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      fetchAbortRef.current?.abort()
    }
  }, [])

  useEffect(() => {
    if (!fetchingUpdate) {
      setFetchProgress(undefined)
      setFetchElapsedSec(0)
      return
    }
    let cancelled = false
    let pollTimer: number | undefined
    const opId = activeFetchOpIdRef.current
    const pollAbort = new AbortController()
    const started = Date.now()
    const scheduleNext = () => {
      if (cancelled) return
      pollTimer = window.setTimeout(() => void poll(), 350)
    }
    const poll = async () => {
      if (cancelled) return
      try {
        const snap = await api<UpdateProgress>('/system/update/progress', 'GET', undefined, {
          timeoutMs: 4000,
          signal: pollAbort.signal,
        })
        if (cancelled || activeFetchOpIdRef.current !== opId) return
        setFetchProgress((prev) => mergeUpdateProgress(prev, snap, opId))
      } catch {
        /* transient poll error or aborted on cleanup while router is downloading */
      } finally {
        scheduleNext()
      }
    }
    void poll()
    const tickTimer = window.setInterval(() => {
      if (!cancelled) setFetchElapsedSec(Math.floor((Date.now() - started) / 1000))
    }, 500)
    return () => {
      cancelled = true
      pollAbort.abort()
      if (pollTimer !== undefined) clearTimeout(pollTimer)
      clearInterval(tickTimer)
    }
  }, [fetchingUpdate])

  useEffect(() => {
    if (!(dialog === 'offline' && !preview && modalAction.busy)) {
      setUploadElapsedSec(0)
      return
    }
    const started = Date.now()
    const timer = window.setInterval(() => {
      setUploadElapsedSec(Math.floor((Date.now() - started) / 1000))
    }, 500)
    return () => clearInterval(timer)
  }, [dialog, preview, modalAction.busy])

  useEffect(() => {
    if (prevStatusPending.current !== status.update_pending) {
      prevStatusPending.current = status.update_pending
      void remote.reload()
    }
  }, [status.update_pending])

  function runOp(op: string, task: () => Promise<unknown>, message?: string) {
    setFetchError('')
    setBusyOp(op)
    void action.run(async () => {
      try {
        await task()
      } finally {
        setBusyOp('')
      }
    }, message)
  }

  function closeDialog() {
    if (action.busy || modalAction.busy || fetchingUpdate) return
    modalAction.clear()
    setDragging(false)
    if (dialog === 'offline' || dialog === 'confirm') {
      setPreview(undefined)
      setFile(undefined)
      setUploadProg({ loaded: 0, total: 0, speedBps: 0 })
    }
    setDialog(undefined)
  }

  function handleOfflineFile(picked?: File | null) {
    if (!picked || fetchingUpdate) return
    setFile(picked)
    setPreview(undefined)
    setDragging(false)
    modalAction.clear()
    setDialog('offline')
    void modalAction.run(() => previewUpload(picked))
  }

  function openRollback() {
    modalAction.clear()
    setDialog('rollback')
  }

  useEffect(() => {
    if (data?.last_check && !check) setCheck(data.last_check)
    if (data && data.online_enabled === false && check) setCheck(undefined)
  }, [data?.last_check, data?.online_enabled])

  useEffect(() => {
    if (!data || autoChecked.current) return
    const isPending = !!data.pending || !!data.state?.pending || !!status.update_pending
    const isOnline = data.online_enabled !== false
    if (!isOnline || isPending || data.last_check) return
    autoChecked.current = true
    setBgChecking(true)
    void api<UpdateCheck>(
      '/system/update/check',
      'POST',
      { manifest_url: (data.manifest_url || '').trim() },
      { timeoutMs: 20000 },
    )
      .then((result) => {
        if (!mounted.current) return
        setCheck(result)
        void remote.reload()
      })
      .catch(() => {
        if (mounted.current) {
          setCheck(undefined)
          void remote.reload()
        }
      })
      .finally(() => {
        if (mounted.current) setBgChecking(false)
      })
  }, [data?.online_enabled, data?.pending, data?.state?.pending, data?.last_check, data?.manifest_url, status.update_pending])

  async function reloadAll() {
    await remote.reload()
  }

  async function saveUpdateSettings(patch: { online_enabled?: boolean; auto_check?: boolean; manifest_url?: string }) {
    const next = await api<UpdateStatus>('/system/update', 'PATCH', patch)
    if (next.online_enabled === false) {
      setCheck(undefined)
      setPreview(undefined)
    }
    await reloadAll()
  }

  async function runCheck(overrideURL?: string) {
    const targetURL = overrideURL !== undefined ? overrideURL : (data?.manifest_url || '').trim()
    try {
      const result = await api<UpdateCheck>('/system/update/check', 'POST', { manifest_url: targetURL })
      setCheck(result)
      setPreview(undefined)
    } catch (error) {
      setCheck(undefined)
      throw error
    } finally {
      await reloadAll()
    }
  }

  async function cancelFetch() {
    const opId = activeFetchOpIdRef.current
    if (!fetchingUpdate || fetchCanceling || fetchCancelLocked || !opId) return
    const controller = fetchAbortRef.current
    setFetchCanceling(true)
    try {
      const res = await api<{ canceled?: boolean; status?: string }>(
        '/system/update/cancel',
        'POST',
        { op_id: opId },
      )
      if (!mounted.current || activeFetchOpIdRef.current !== opId) return
      if (res?.canceled === true) {
        fetchCanceledByUserRef.current = true
        controller?.abort()
      } else if (res?.status === 'verifying') {
        setFetchCanceling(false)
        setFetchProgress((prev) => {
          if (prev?.op_id === opId && prev.phase === 'done') return prev
          return {
            ...(prev ?? { active: true, op_id: opId, downloaded_bytes: 0, total_bytes: 0 }),
            op_id: opId,
            phase: 'verifying',
          }
        })
        notify('下载已完成，正在核验安装包，请稍候…')
      } else if (res?.status === 'done') {
        setFetchCanceling(false)
        setFetchProgress((prev) => ({
          ...(prev ?? { active: false, op_id: opId, downloaded_bytes: 0, total_bytes: 0 }),
          active: false,
          op_id: opId,
          phase: 'done',
        }))
        notify('下载与核验已完成')
      } else {
        setFetchCanceling(false)
        notify('未能确认取消当前下载，正在等待路由器返回状态，可稍后再试', 'warn')
      }
    } catch {
      if (!mounted.current || activeFetchOpIdRef.current !== opId) return
      setFetchCanceling(false)
      notify('取消请求通信异常，正在等待路由器返回实际状态…', 'warn')
    }
  }

  async function previewFetch() {
    if (fetchingUpdate || action.busy) return
    const url = (data?.manifest_url || '').trim() || check?.manifest_url || ''
    const opId = newMarketOpId()
    const controller = new AbortController()
    activeFetchOpIdRef.current = opId
    fetchAbortRef.current = controller
    fetchCanceledByUserRef.current = false
    action.clear()
    setFetchError('')
    setFetchCanceling(false)
    setFetchProgress(undefined)
    setFetchingUpdate(true)
    try {
      const result = await api<UpdatePreview>(
        '/system/update/preview',
        'POST',
        { action: 'fetch', manifest_url: url, op_id: opId },
        { signal: controller.signal, timeoutMs: 330_000 },
      )
      if (!mounted.current || activeFetchOpIdRef.current !== opId) return
      setPreview(result)
      modalAction.clear()
      setDialog('confirm')
    } catch (e) {
      if (!mounted.current) return
      if (isRequestAborted(e) || (e instanceof ApiError && e.code === 'canceled') || fetchCanceledByUserRef.current) {
        setFetchError('')
        notify('已取消下载')
      } else {
        setFetchError(e instanceof Error ? e.message : String(e))
      }
    } finally {
      if (fetchAbortRef.current === controller) fetchAbortRef.current = null
      if (activeFetchOpIdRef.current === opId) activeFetchOpIdRef.current = ''
      if (mounted.current) {
        setFetchCanceling(false)
        setFetchingUpdate(false)
      }
    }
  }

  async function previewUpload(picked?: File) {
    const target = picked || file
    if (!target) throw new Error('请选择更新包文件')
    if (target.size > 5 * 1024 * 1024) throw new Error('更新包不能超过 5 MiB')
    setUploadProg({ loaded: 0, total: target.size, speedBps: 0 })
    setUploadElapsedSec(0)
    const form = new FormData()
    form.append('package', target)
    const result = await uploadForm<UpdatePreview>('/system/update/preview', form, (p) => {
      if (!mounted.current) return
      setUploadProg(p)
    })
    if (!mounted.current) return
    setPreview(result)
  }

  async function applyUpdate() {
    if (!preview) return
    setUpdateRestarting?.(true)
    try {
      await api('/system/update/apply', 'POST', { confirm: preview.confirm })
    } catch (err) {
      setUpdateRestarting?.(false)
      throw err
    }
    setPreview(undefined)
    setDialog(undefined)
    setRestarting(true)
    waitAndReload(3000)
  }

  async function rollbackUpdate() {
    setUpdateRestarting?.(true)
    try {
      await api('/system/update/rollback', 'POST', { reason: '用户手动回退' })
    } catch (err) {
      setUpdateRestarting?.(false)
      throw err
    }
    setDialog(undefined)
    setRestarting(true)
    waitAndReload(3000)
  }

  async function deleteBackup() {
    await api('/system/update/backup', 'DELETE')
    await reloadAll()
  }

  const pending = !!data?.pending || !!data?.state?.pending
  const controlsBusy = action.busy || fetchingUpdate
  const fetchCancelLocked = fetchProgress?.phase === 'verifying' || fetchProgress?.phase === 'done'
  const effectiveFetchProgress = fetchCanceling && !fetchCancelLocked
    ? { ...(fetchProgress ?? { active: true, downloaded_bytes: 0, total_bytes: 0 }), phase: 'canceled' as const }
    : fetchProgress
  const fetchProgressView = fetchingUpdate
    ? describeSystemUpdateProgress(effectiveFetchProgress, fetchElapsedSec)
    : undefined
  const uploadTotal = uploadProg.total || file?.size || 0
  const uploadDone = uploadTotal > 0 && uploadProg.loaded >= uploadTotal
  const rawUploadView = modalAction.busy && dialog === 'offline' && !preview
    ? describeUploadProgress(
        'inspect',
        file?.name || '更新包',
        uploadProg.loaded,
        uploadTotal,
        uploadProg.speedBps,
        uploadElapsedSec,
      )
    : undefined
  const uploadProgressView = rawUploadView && uploadDone
    ? { ...rawUploadView, label: '上传完成，正在解压并校验数字签名…' }
    : rawUploadView
  const onlineEnabled = data?.online_enabled !== false
  const autoCheck = onlineEnabled && data?.auto_check !== false
  const version = data?.version || status.version
  const commit = buildCommit(version, data?.build || status.build)
  const checkView = resolveUpdateCheckState(
    data
      ? {
          online_enabled: onlineEnabled,
          check_state:
            data.check_state === 'source_unreachable' || data.check_state === 'disabled'
              ? data.check_state
              : check && check !== data.last_check
                ? check.has_update
                  ? 'update_available'
                  : 'up_to_date'
                : data.check_state,
          last_check_error: data.last_check_error,
          last_check: check || data.last_check,
        }
      : undefined,
  )
  const hasUpdate = onlineEnabled && checkView.state === 'update_available'
  const badgeTone = pending || hasUpdate || checkView.state === 'source_unreachable' ? 'amber' : 'green'
  const badgeLabel = pending
    ? '待确认'
    : checkView.state === 'source_unreachable'
      ? checkView.label
      : hasUpdate
        ? checkView.label
        : `v${version}`

  return (
    <Card
      class={cardDragging ? 'span drop-target-over' : 'span'}
      title={
        <>
          <RefreshCw class="blue" />
          版本更新与回退
        </>
      }
      side={<Badge tone={badgeTone}>{badgeLabel}</Badge>}
      onDragEnter={(e) => {
        if (!e.dataTransfer?.types?.includes('Files') || controlsBusy || modalAction.busy || restarting || dialog) return
        cardDragDepth.current += 1
        setCardDragging(true)
      }}
      onDragOver={(e) => {
        if (!e.dataTransfer?.types?.includes('Files') || controlsBusy || modalAction.busy || restarting || dialog) return
        e.preventDefault()
      }}
      onDragLeave={() => {
        if (cardDragDepth.current <= 0) return
        cardDragDepth.current -= 1
        if (cardDragDepth.current === 0) setCardDragging(false)
      }}
      onDrop={(e) => {
        if (!e.dataTransfer?.types?.includes('Files')) return
        e.preventDefault()
        cardDragDepth.current = 0
        setCardDragging(false)
        if (controlsBusy || modalAction.busy || restarting || dialog) return
        const dropped = e.dataTransfer?.files?.[0]
        if (dropped) handleOfflineFile(dropped)
      }}
    >
      <Failure error={remote.error} retry={remote.reload} />
      {restarting && (
        <div class="hint amber" role="status">
          <b>正在重启以切换版本，请稍候…</b> 检测到服务恢复后页面会自动刷新。
        </div>
      )}
      {data && (
        <>
          {pending && !restarting && (
            <div class="stack tight inset" role="status">
              <div class="row wrap between">
                <b>待确认版本详情</b>
                <Badge tone="amber">待确认</Badge>
              </div>
              <Facts
                rows={[
                  ['目标版本', data.state.target_version || '未知版本'],
                  ['应用时间', time(data.state.applied_at)],
                  ['启动次数', data.state.boot_attempts],
                  ...(data.state.last_rollback_reason
                    ? ([['上次回退原因', data.state.last_rollback_reason]] as [string, string][])
                    : []),
                ]}
              />
              <small class="muted">请在页面顶部横幅中确认保留新版本或回退上一版。</small>
            </div>
          )}

          <div class="update-hero">
            <div class="stack tight">
              <div class="row wrap">
                <b class="update-ver">v{version}</b>
                {commit && <code class="commit-tag">{commit}</code>}
              </div>
              <small>
                {data.package_exists ? `当前安装包 ${bytes(data.package_size)}` : '未找到本地更新包'}
              </small>
            </div>
            <div class="actions">
              {hasUpdate && (
                <Button
                  kind="primary"
                  icon={<Download />}
                  busy={fetchingUpdate}
                  disabled={controlsBusy}
                  onClick={() => void previewFetch()}
                >
                  下载新版本
                </Button>
              )}
              <Button
                icon={<RefreshCw />}
                busy={busyOp === 'check' || bgChecking}
                disabled={controlsBusy || bgChecking || !onlineEnabled}
                onClick={() => runOp('check', () => runCheck())}
              >
                检查更新
              </Button>
              <Button
                icon={<Upload />}
                disabled={controlsBusy}
                onClick={() => {
                  setPreview(undefined)
                  setFile(undefined)
                  setUploadProg({ loaded: 0, total: 0, speedBps: 0 })
                  modalAction.clear()
                  setDialog('offline')
                }}
              >
                本地更新包
              </Button>
              {data.backup?.exists && (
                <>
                  {!pending && (
                    <Button disabled={controlsBusy} onClick={openRollback}>
                      回退版本
                    </Button>
                  )}
                  <Button
                    kind="ghost"
                    class="red"
                    icon={<Trash2 />}
                    disabled={controlsBusy || pending}
                    onClick={() => setDialog('cleanup')}
                  >
                    清理备份
                  </Button>
                </>
              )}
            </div>
          </div>

          {fetchProgressView && (
            <div class="inset rpkg-progress" role="status" aria-live="polite">
              <div class="row between rpkg-gap-xs">
                <span class="rpkg-progress-label">
                  <LoaderCircle size={14} class="spin" />
                  {fetchProgressView.label}
                </span>
                {!fetchProgressView.indeterminate && (
                  <span class="rpkg-progress-pct">{Math.round(fetchProgressView.ratio * 100)}%</span>
                )}
              </div>
              <div class={`rpkg-progress-track ${fetchProgressView.indeterminate ? 'indeterminate' : ''}`}>
                <div
                  class="rpkg-progress-fill"
                  style={fetchProgressView.indeterminate ? undefined : { transform: `scaleX(${fetchProgressView.ratio})` }}
                />
              </div>
              <div class="update-progress-foot">
                <small class="rpkg-progress-meta">{fetchProgressView.detail}</small>
                <Button
                  kind="ghost"
                  class="inline-btn"
                  disabled={fetchCanceling || fetchCancelLocked}
                  onClick={() => void cancelFetch()}
                >
                  {fetchCanceling ? '取消中…' : '取消下载'}
                </Button>
              </div>
            </div>
          )}

          {onlineEnabled && (checkView.state === 'source_unreachable' || checkView.state === 'unchecked' || check) && (
            <div class="stack tight inset" role="status">
              <div class="row wrap between">
                <div class="row wrap">
                  <b>
                    {checkView.state === 'source_unreachable'
                      ? checkView.label
                      : checkView.state === 'unchecked'
                        ? checkView.label
                        : `最新版本：${check?.latest_version || '—'}`}
                  </b>
                  <Badge tone={checkView.tone}>{checkView.label}</Badge>
                </div>
                {check?.checked_at && (
                  <small>
                    {checkView.state === 'source_unreachable' ? '上次成功检查于 ' : '检查于 '}
                    {time(check.checked_at)}
                    {check.size ? ` · ${bytes(check.size)}` : ''}
                  </small>
                )}
              </div>
              {checkView.state === 'source_unreachable' && checkView.detail && (
                <small class="amber">{checkView.detail}</small>
              )}
              {checkView.state === 'unchecked' && (
                <small class="muted">尚未完成在线版本检查，当前仅展示本地已安装版本信息。</small>
              )}
              <ReleaseNotes notes={check?.notes} />
            </div>
          )}

          <div class="update-grid">
            <div class="stack tight">
              <Toggle
                label="启用在线更新（GitHub Releases）"
                checked={onlineEnabled}
                disabled={controlsBusy}
                onChange={(e) =>
                  runOp(
                    'settings',
                    () => saveUpdateSettings({ online_enabled: e.currentTarget.checked }),
                    e.currentTarget.checked ? '已开启在线更新' : '已关闭在线更新，不再联网检查',
                  )
                }
              />
              <Toggle
                label="每日定时检查新版本（仅提示，永不自动安装）"
                checked={autoCheck}
                disabled={controlsBusy || !onlineEnabled}
                onChange={(e) =>
                  runOp(
                    'settings',
                    () => saveUpdateSettings({ auto_check: e.currentTarget.checked }),
                    e.currentTarget.checked ? '已开启每日检查新版本' : '已关闭定时检查',
                  )
                }
              />
              <small>
                {!onlineEnabled
                  ? '已彻底关闭联网检测与下载，仅保留「本地更新包」手动更新。'
                  : autoCheck
                    ? '每天仅在内存中轻量检查一次并展示提示，下载与安装始终由你手动确认。'
                    : '已关闭定时检查，仅在你点击「检查更新」时联网查询。'}
              </small>
            </div>
            <div class="update-meta">
              <Facts
                rows={[
                  ['当前版本', `v${version}`],
                  ['更新方式', onlineEnabled ? '在线检测 / 本地 .xz 包' : '仅本地 .xz 包'],
                  [
                    '旧版备份',
                    data.backup?.exists
                      ? `${data.backup.version || '上一版本'} · ${bytes(data.backup.size)}`
                      : '暂无旧版备份',
                  ],
                ]}
              />
            </div>
          </div>

          <details class="disclosure">
            <summary>{resolveFirmwareUpgradeGuide(vendor).summary}</summary>
            <div class="stack tight" style="margin-top:8px">
              <small class="muted">{resolveFirmwareUpgradeGuide(vendor).intro}</small>
              {vendor === 'xiaomi' ? (
                <>
                  <small class="muted">{resolveFirmwareUpgradeGuide(vendor).recommended}</small>
                  <small class="muted">{resolveFirmwareUpgradeGuide(vendor).afterward}</small>
                </>
              ) : (
                <>
                  <small class="muted">
                    <b>推荐做法：</b>① 先在下方导出一次 <code>.zteplus</code> 配置 → ② 在 <b>ZTEPlus 工具箱</b>点「仅卸载面板（保留 SSH）」（<b>切勿点「彻底恢复原厂」</b>，会删掉 SSH）→ ③ 去原厂管理页手动升级 → ④ 升完用工具箱补存新版备份并装回 ZTEPlus。
                  </small>
                  <small class="muted">
                    <b>如果已经在原厂后台直接点了升级：</b>通常不会伤网（扩展空间与 SSH 独立保留，若新固件暂不兼容，ZTEPlus 会自动安全退出恢复原厂直连）。升级完成后打开 <b>ZTEPlus 工具箱</b>体检并补存一份新版备份即可。
                  </small>
                </>
              )}
            </div>
          </details>

          <Failure error={action.error || fetchError} />

          {(dialog === 'offline' || dialog === 'confirm') && (
            <Modal
              title={preview ? `确认升级：${preview.version || '本地更新包'}` : '上传本地更新包'}
              close={closeDialog}
              busy={modalAction.busy}
            >
              {!preview ? (
                <div class="stack">
                  <div
                    class={`drop rpkg-drop ${dragging ? 'over' : ''}`}
                    onDragOver={(e) => {
                      e.preventDefault()
                      if (!modalAction.busy) setDragging(true)
                    }}
                    onDragLeave={() => setDragging(false)}
                    onDrop={(e) => {
                      e.preventDefault()
                      setDragging(false)
                      if (modalAction.busy) return
                      const dropped = e.dataTransfer?.files?.[0]
                      if (dropped) handleOfflineFile(dropped)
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
                        <b>点击或拖拽 .xz 更新包到这里</b>
                        <small>最大 5 MiB，选定后自动上传校验</small>
                      </>
                    )}
                    <input
                      type="file"
                      aria-label="选择更新包"
                      disabled={modalAction.busy}
                      onChange={(e) => {
                        const picked = e.currentTarget.files?.[0]
                        if (picked) handleOfflineFile(picked)
                        e.currentTarget.value = ''
                      }}
                    />
                  </div>
                  {uploadProgressView && (
                    <div class="inset rpkg-progress" role="status" aria-live="polite">
                      <div class="row between rpkg-gap-xs">
                        <span class="rpkg-progress-label">
                          <LoaderCircle size={14} class="spin" />
                          {uploadProgressView.label}
                        </span>
                        {!uploadProgressView.indeterminate && (
                          <span class="rpkg-progress-pct">{Math.round(uploadProgressView.ratio * 100)}%</span>
                        )}
                      </div>
                      <div class={`rpkg-progress-track ${uploadProgressView.indeterminate ? 'indeterminate' : ''}`}>
                        <div
                          class="rpkg-progress-fill"
                          style={uploadProgressView.indeterminate ? undefined : { transform: `scaleX(${uploadProgressView.ratio})` }}
                        />
                      </div>
                      {uploadProgressView.detail && <small class="rpkg-progress-meta">{uploadProgressView.detail}</small>}
                    </div>
                  )}
                  <small>选定或拖入文件后将自动在运行内存中解压、核对完整性并校验数字签名，确认前不会改动存储区。</small>
                  <Failure error={modalAction.error} />
                  <div class="actions">
                    <Button disabled={modalAction.busy} onClick={closeDialog}>
                      取消
                    </Button>
                    {file && !modalAction.busy && modalAction.error && (
                      <Button
                        kind="primary"
                        icon={<Upload />}
                        onClick={() => void modalAction.run(() => previewUpload())}
                      >
                        重新校验
                      </Button>
                    )}
                  </div>
                </div>
              ) : (
                <div class="stack">
                  <div class="row wrap between">
                    <b>更新包校验通过</b>
                    <Badge tone={preview.signed ? 'green' : 'muted'}>
                      {preview.signed ? '已验证签名' : '未签名'}
                    </Badge>
                  </div>
                  <Facts
                    rows={[
                      ['目标版本', preview.version || '本地更新包'],
                      ['更新包大小', bytes(preview.package_size)],
                      ['解压后程序', bytes(preview.binary_size)],
                      ['签名状态', preview.signature_state === 'verified' ? '数字签名验证通过' : '未包含数字签名'],
                      ['升级后可用空间', `${bytes(preview.plugin_free_after_bytes)}（底线 ${bytes(preview.plugin_floor_bytes)}）`],
                      ['确认有效至', time(preview.expires_at)],
                    ]}
                  />
                  <ReleaseNotes notes={preview.notes} />
                  <small class="amber">
                    确认后将先备份当前版本再重启服务（网络短暂中断数秒）；若新版本启动后 30 秒内异常退出将自动回退。
                  </small>
                  <Failure error={modalAction.error} />
                  <div class="actions">
                    {dialog === 'offline' ? (
                      <Button
                        disabled={modalAction.busy}
                        onClick={() => {
                          setPreview(undefined)
                          setFile(undefined)
                          modalAction.clear()
                        }}
                      >
                        重新选择
                      </Button>
                    ) : (
                      <Button disabled={modalAction.busy} onClick={closeDialog}>
                        取消
                      </Button>
                    )}
                    <Button
                      kind="primary"
                      icon={<CheckCircle2 />}
                      busy={modalAction.busy}
                      onClick={() => void modalAction.run(applyUpdate)}
                    >
                      确认升级并重启
                    </Button>
                  </div>
                </div>
              )}
            </Modal>
          )}

          {dialog === 'rollback' && (
            <Modal title={t.updateRollbackTitle} close={closeDialog} busy={modalAction.busy}>
              <p>{t.updateRollbackDesc}</p>
              <Failure error={modalAction.error} />
              <div class="actions">
                <Button disabled={modalAction.busy} onClick={closeDialog}>
                  {t.cancel}
                </Button>
                <Button
                  kind="danger"
                  busy={modalAction.busy}
                  onClick={() => void modalAction.run(rollbackUpdate, t.updateRollbackDone)}
                >
                  {t.confirm}
                </Button>
              </div>
            </Modal>
          )}
          {dialog === 'cleanup' && (
            <Confirm
              title="清理旧版备份"
              close={() => setDialog(undefined)}
              success="已释放备份空间"
              task={deleteBackup}
            >
              删除旧版本备份以释放存储空间。删除后将无法一键回退到上一版本。
            </Confirm>
          )}
        </>
      )}
    </Card>
  )
}

export function DiagnosticsCard() {
  const { status, reload } = useConsole()
  const action = useAction()
  const [busyOp, setBusyOp] = useState('')
  const [syncedClock, setSyncedClock] = useState<Status['clock']>()
  const clock =
    syncedClock && (!status.clock?.time || Date.parse(syncedClock.time) > Date.parse(status.clock.time))
      ? syncedClock
      : status.clock
  const [network, setNetwork] = useState<NetworkSummary>()
  const rows = network ? networkRows(network) : []
  const [report, setReport] = useState<DoctorReport>()
  const [bundle, setBundle] = useState<DiagBundle>()
  const [synced, setSynced] = useState(false)
  const suspect = !!clock?.suspect
  const clockBadge = suspect
    ? { tone: 'red', label: t.clockSuspect }
    : clock?.clamped && !clock.sntp_ok
      ? { tone: 'amber', label: t.clockUnsynced }
      : { tone: 'green', label: t.clockNormal }
  const cardBadge = report
    ? { tone: doctorTone(report.overall), label: t.doctorOverall[report.overall] || report.overall }
    : { tone: 'muted', label: '待体检' }

  useEffect(() => {
    if (syncedClock && status.clock?.time && Date.parse(status.clock.time) >= Date.parse(syncedClock.time)) {
      setSyncedClock(undefined)
    }
  }, [syncedClock, status.clock?.time])

  function runOp(op: string, task: () => Promise<unknown>, message: string) {
    setBusyOp(op)
    void action.run(async () => {
      try {
        await task()
      } finally {
        setBusyOp('')
      }
    }, message)
  }

  async function syncClock() {
    const res = await api<NonNullable<Status['clock']>>('/system/clock/sync', 'POST')
    setSyncedClock(res)
    setSynced(true)
    try {
      await reload()
    } finally {
      setSyncedClock(undefined)
    }
  }
  async function readNetwork() {
    setNetwork(undefined)
    setNetwork(await api<NetworkSummary>('/system/network-summary'))
  }
  async function runDoctor() {
    const result = await api<DoctorReport>('/system/doctor', 'POST')
    setReport(result)
    return result
  }
  async function exportBundle() {
    const result = await api<DiagBundle>('/system/diagnostics/export', 'POST', { include_doctor: true })
    setBundle(result)
    const link = document.createElement('a')
    link.download = result.filename
    link.href = URL.createObjectURL(new Blob([result.content], { type: 'application/json' }))
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(link.href), 30000)
    return result
  }

  return (
    <Card
      class="span"
      title={
        <>
          <Stethoscope class="teal" />
          {t.doctorTitle}
        </>
      }
      side={<Badge tone={cardBadge.tone}>{cardBadge.label}</Badge>}
    >
      <div class="diag-bar inset">
        <div class="stack tight">
          <div class="row wrap">
            <b>{t.clock}</b>
            <code class="commit-tag">{clock ? time(clock.time) : '—'}</code>
            <Badge tone={clockBadge.tone}>{clockBadge.label}</Badge>
          </div>
          <small class="muted">{t.clockHint}</small>
          <small class="muted">导出将附带最新一键网络体检（需数秒），已自动剔除密码、令牌与设备 MAC/IP，全程在内存中生成。</small>
        </div>
        <div class="actions">
          <Button icon={<Clock />} busy={busyOp === 'clock'} disabled={action.busy} onClick={() => runOp('clock', syncClock, t.clockSynced)}>
            {t.clockSync}
          </Button>
          <Button busy={busyOp === 'network'} disabled={action.busy} onClick={() => runOp('network', readNetwork, '已读取本机网络概况')}>
            只读网络概况
          </Button>
          <Button kind="primary" icon={<Stethoscope />} busy={busyOp === 'doctor'} disabled={action.busy} onClick={() => runOp('doctor', runDoctor, t.doctorDone)}>
            {t.doctorRun}
          </Button>
          <Button icon={<FileDown />} busy={busyOp === 'export'} disabled={action.busy} onClick={() => runOp('export', exportBundle, t.diagExported)}>
            {t.diagExport}
          </Button>
        </div>
      </div>
      {network && (
        <div class="stack tight inset" role="status">
          <div class="row wrap between">
            <b>只读网络概况 · {time(network.collected_at)}</b>
            <div class="actions">
              <CopyButton label="复制脱敏摘要" value={['网络概况 · ' + time(network.collected_at), ...rows.map(([k, v]) => k + '  ' + v)].join('\n')} />
              <a class="btn" href={`http://${location.hostname}/`} target="_blank" rel="noopener noreferrer">{t.openNative}</a>
            </div>
          </div>
          <Facts rows={rows} />
          <small class="muted">仅采样本机状态。地址池记录无法确认剩余租约。无线统计按有效样本分别计算，弱信号 ≤ −75 dBm，低信噪比 &lt; 20 dB，链路速率仅供参考。</small>
        </div>
      )}
      {clock?.error && <small class="amber">{clock.error}</small>}
      {synced && !suspect && <small class="green">{t.clockSynced}</small>}

      {report && (
        <div class="stack tight inset" role="status">
          <div class="row wrap between">
            <b>{t.doctorTitle}</b>
            <Badge tone={doctorTone(report.overall)}>{t.doctorOverall[report.overall] || report.overall}</Badge>
          </div>
          <small class="muted">
            {t.doctorCheckedAt} {time(report.checked_at)} · {t.doctorDuration} {report.duration_ms} ms
          </small>
          <div class="doctor-list">
            {report.checks.map((check) => (
              <div class="doctor-row" key={check.id}>
                <div class="shrink">
                  <b>{check.label}</b>
                  <small class="muted">{check.summary}</small>
                  {check.detail && <small class="muted truncate">{check.detail}</small>}
                  {check.suggestion && (
                    <small class="amber">
                      {t.doctorSuggestion}：{check.suggestion}
                    </small>
                  )}
                </div>
                <div class="doctor-meta">
                  <Badge tone={doctorTone(check.status)}>{t.doctorStatus[check.status] || check.status}</Badge>
                  {check.latency_ms != null && <small class="muted">{check.latency_ms} ms</small>}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <Failure error={action.error} />
      {bundle && (
        <div class="stack tight" role="status">
          <Facts
            rows={[
              [t.diagFile, bundle.filename],
              [t.diagSize, bytes(bundle.size_bytes)],
              [t.diagRedacted, bundle.redacted_fields.length],
            ]}
          />
          <small class="muted">{t.diagHint}</small>
        </div>
      )}
    </Card>
  )
}
