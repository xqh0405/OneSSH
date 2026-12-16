import { LockOpen, Plus, WarningCircle } from '@phosphor-icons/react'
import { useEffect, useState } from 'react'
import {
  useApproveDestructiveApproval,
  useCreateDestructiveGrant,
  useDestructiveApprovals,
  useDestructiveGrants,
  useExtendDestructiveGrant,
  useHosts,
  useRejectDestructiveApproval,
  useRevokeDestructiveGrant,
  useTokens,
} from '@/api/queries'
import type { DestructiveApproval, DestructiveGrant } from '@/api/types'
import { ConfirmDialog } from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { Field } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { MultiSelect } from '@/components/ui/multi-select'
import { PageHeader } from '@/components/ui/page-header'
import { PageTransition } from '@/components/ui/page-transition'
import { Select } from '@/components/ui/select'
import { formatTime } from '@/lib/format'

/** 与后端护栏识别的破坏性动词保持一致；`*` 是全部通配，`mkfs*` 覆盖 mkfs.ext4 这类 */
const VERB_OPTIONS = [
  { value: 'rm', label: 'rm' },
  { value: 'rmdir', label: 'rmdir' },
  { value: 'unlink', label: 'unlink' },
  { value: 'shred', label: 'shred' },
  { value: 'truncate', label: 'truncate' },
  { value: 'srm', label: 'srm' },
  { value: 'dd', label: 'dd' },
  { value: 'wipefs', label: 'wipefs' },
  { value: 'mkswap', label: 'mkswap' },
  { value: 'fdisk', label: 'fdisk' },
  { value: 'parted', label: 'parted' },
  { value: 'sgdisk', label: 'sgdisk' },
  { value: 'blkdiscard', label: 'blkdiscard' },
  { value: 'mkfs*', label: 'mkfs*（所有 mkfs.*）' },
  { value: 'find -delete', label: 'find -delete' },
  { value: 'shutdown', label: 'shutdown' },
  { value: 'reboot', label: 'reboot' },
  { value: 'halt', label: 'halt' },
  { value: 'poweroff', label: 'poweroff' },
  { value: '*', label: '全部破坏性动词（*）' },
]

const GRANT_MAX_WINDOW = 60 * 60

/** 批准时可直接选择的放行时长；批准后仍可在放行条上逐次延长，最长 1 小时 */
const APPROVE_MINUTES = [15, 30, 45, 60]

function remainText(now: number, expiresAt: number) {
  const seconds = Math.max(0, expiresAt - now)
  const minutes = Math.floor(seconds / 60)
  const rest = seconds % 60
  return `${minutes}:${String(rest).padStart(2, '0')}`
}

export function DestructiveGrantsPage() {
  const grants = useDestructiveGrants()
  const approvals = useDestructiveApprovals()
  const tokens = useTokens()
  const hosts = useHosts()
  const createGrant = useCreateDestructiveGrant()
  const extendGrant = useExtendDestructiveGrant()
  const revokeGrant = useRevokeDestructiveGrant()
  const approveApproval = useApproveDestructiveApproval()
  const rejectApproval = useRejectDestructiveApproval()

  const [open, setOpen] = useState(false)
  const [tokenId, setTokenId] = useState<number | undefined>(undefined)
  const [hostId, setHostId] = useState<number | undefined>(undefined)
  const [verbs, setVerbs] = useState<string[]>([])
  const [reason, setReason] = useState('')
  const [error, setError] = useState('')
  const [revoking, setRevoking] = useState<DestructiveGrant | null>(null)
  const [approving, setApproving] = useState<DestructiveApproval | null>(null)
  const [approveMinutes, setApproveMinutes] = useState(15)
  const [rejecting, setRejecting] = useState<DestructiveApproval | null>(null)
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000))

  // 倒计时数字只在本地每秒推进；过期条目的退场交给列表的定时刷新
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000)
    return () => window.clearInterval(timer)
  }, [])

  const tokenName = (id: number) => tokens.data?.find((token) => token.id === id)?.name ?? `#${id}`
  const hostName = (id: number) => hosts.data?.find((host) => host.id === id)?.name ?? `#${id}`

  const resetForm = () => {
    setTokenId(undefined)
    setHostId(undefined)
    setVerbs([])
    setReason('')
    setError('')
  }

  const openCreate = () => {
    resetForm()
    setOpen(true)
  }

  const submit = async () => {
    if (tokenId == null) {
      setError('请选择令牌')
      return
    }
    if (hostId == null) {
      setError('请选择主机')
      return
    }
    if (verbs.length === 0) {
      setError('至少选择一个放行动词')
      return
    }
    setError('')
    try {
      await createGrant.mutateAsync({ token_id: tokenId, host_id: hostId, verbs, reason: reason.trim() })
      setOpen(false)
      resetForm()
    } catch {
      /* 失败提示已由 mutation 的统一 onError 弹出，这里只负责别关弹窗 */
    }
  }

  const extend = async (grant: DestructiveGrant) => {
    try {
      await extendGrant.mutateAsync(grant.id)
    } catch {
      /* 统一 onError 已提示 */
    }
  }

  const active = (grants.data ?? []).filter((grant) => grant.expires_at > now)
  const pending = (approvals.data ?? []).filter((approval) => approval.expires_at > now)

  const openApprove = (approval: DestructiveApproval) => {
    setApproveMinutes(15)
    setApproving(approval)
  }

  const submitApprove = async () => {
    if (!approving) return
    try {
      await approveApproval.mutateAsync({ id: approving.id, minutes: approveMinutes })
      setApproving(null)
    } catch {
      /* 统一 onError 已提示，保留弹窗以便调整 */
    }
  }

  return (
    <PageTransition>
      <PageHeader
        title="临时放行"
        subtitle="破坏性命令限时放行：每次 15 分钟，自首次放行起最长 1 小时；到期自动失效"
        actions={
          <Button variant="primary" onClick={openCreate}>
            <Plus size={16} />
            新增放行
          </Button>
        }
      />

      {pending.length > 0 && (
        <div className="mb-4 space-y-2">
          <h2 className="text-[13px] font-medium text-muted">待审批（{pending.length}）</h2>
          <Card className="divide-y divide-border">
            {pending.map((approval) => (
              <div key={approval.id} className="space-y-2 p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-text">{tokenName(approval.token_id)}</span>
                      <span className="text-muted">→</span>
                      <span className="font-medium text-text">{hostName(approval.host_id)}</span>
                      {approval.tool && <Badge variant="outline">{approval.tool}</Badge>}
                      {approval.verbs.map((verb) => (
                        <Badge key={verb} variant="warning">
                          {verb}
                        </Badge>
                      ))}
                    </div>
                    <p className="text-[12px] text-muted">
                      审批单 #{approval.id} · 共触发 {approval.seen_count} 次 · 最近 {formatTime(approval.last_seen_at)}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <Button variant="primary" size="sm" onClick={() => openApprove(approval)}>
                      批准
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => setRejecting(approval)}>
                      拒绝
                    </Button>
                  </div>
                </div>
                <pre className="max-h-32 overflow-auto rounded-[8px] border border-border bg-surface-2 px-3 py-2 font-mono text-[12px] whitespace-pre-wrap text-text">
                  {approval.command_preview}
                </pre>
              </div>
            ))}
          </Card>
        </div>
      )}

      {grants.isError ? (
        <Card className="flex min-h-[320px] items-center justify-center">
          <EmptyState
            icon={<WarningCircle size={24} className="text-danger" />}
            title="放行列表加载失败"
            description={(grants.error as Error).message}
            action={
              <Button variant="outline" onClick={() => void grants.refetch()}>
                重试
              </Button>
            }
          />
        </Card>
      ) : active.length === 0 ? (
        <Card className="flex min-h-[320px] items-center justify-center">
          <EmptyState
            icon={<LockOpen size={24} />}
            title="当前没有生效的放行"
            description="命令被护栏拦下时会自动生成待审批单，批准后即在此显示生效中的放行。"
          />
        </Card>
      ) : (
        <Card className="divide-y divide-border">
          {active.map((grant) => {
            const atCap = grant.expires_at >= grant.first_at + GRANT_MAX_WINDOW
            return (
              <div key={grant.id} className="flex flex-wrap items-start justify-between gap-3 p-4">
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-text">{tokenName(grant.token_id)}</span>
                    <span className="text-muted">→</span>
                    <span className="font-medium text-text">{hostName(grant.host_id)}</span>
                    {grant.verbs.map((verb) => (
                      <Badge key={verb} variant="outline">
                        {verb === '*' ? '全部破坏性动词' : verb}
                      </Badge>
                    ))}
                  </div>
                  <p className="text-[13px] text-muted">
                    剩余 <span className="font-medium tabular-nums text-text">{remainText(now, grant.expires_at)}</span>
                    ，至 {formatTime(grant.expires_at)}
                    {grant.reason && ` · ${grant.reason}`}
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={atCap || extendGrant.isPending}
                    title={atCap ? '已达自首次放行起 1 小时上限' : '再延长 15 分钟'}
                    onClick={() => void extend(grant)}
                  >
                    {atCap ? '已达 1 小时上限' : '延长 15 分钟'}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => setRevoking(grant)}>
                    撤销
                  </Button>
                </div>
              </div>
            )
          })}
        </Card>
      )}

      <Dialog
        open={open}
        onOpenChange={(next) => {
          setOpen(next)
          if (!next) resetForm()
        }}
        size="md"
        title="新增临时放行"
        footer={
          <>
            <Button variant="ghost" type="button" onClick={() => setOpen(false)}>
              取消
            </Button>
            <Button
              variant="primary"
              type="submit"
              form="destructive-grant-form"
              loading={createGrant.isPending}
            >
              放行 15 分钟
            </Button>
          </>
        }
      >
        <form
          id="destructive-grant-form"
          className="space-y-4"
          onSubmit={(event) => {
            event.preventDefault()
            void submit()
          }}
        >
          <Field label="令牌" required>
            {(id) => (
              <Select
                id={id}
                value={tokenId}
                onChange={setTokenId}
                placeholder="选择令牌"
                options={(tokens.data ?? []).map((token) => ({ value: token.id, label: token.name }))}
              />
            )}
          </Field>
          <Field label="主机" required>
            {(id) => (
              <Select
                id={id}
                value={hostId}
                onChange={setHostId}
                placeholder="选择主机"
                options={(hosts.data ?? []).map((host) => ({ value: host.id, label: host.name }))}
              />
            )}
          </Field>
          <Field label="放行动词" required hint="只放行选中的破坏性动词；不勾选则一条命令里的其他动词仍会被拦截">
            {(id) => (
              <MultiSelect
                id={id}
                value={verbs}
                onChange={setVerbs}
                options={VERB_OPTIONS}
                placeholder="选择动词"
                searchPlaceholder="搜索动词…"
              />
            )}
          </Field>
          <Field label="原因" hint="只用于审计与界面说明，最多 200 字">
            {(id) => (
              <Input
                id={id}
                value={reason}
                maxLength={200}
                placeholder="例如：清理测试环境临时文件"
                onChange={(event) => setReason(event.target.value)}
              />
            )}
          </Field>
          {error && <p className="text-[12px] text-danger">{error}</p>}
        </form>
      </Dialog>

      <ConfirmDialog
        open={revoking !== null}
        onOpenChange={(next) => !next && setRevoking(null)}
        title="撤销这条放行？"
        description="撤销后立即生效，Agent 的破坏性命令会重新被护栏拦截。"
        confirmText="撤销"
        danger
        onConfirm={async () => {
          if (!revoking) return
          await revokeGrant.mutateAsync(revoking.id)
        }}
      />

      <Dialog
        open={approving !== null}
        onOpenChange={(next) => !next && setApproving(null)}
        size="sm"
        title={approving ? `批准审批单 #${approving.id}` : '批准审批'}
        footer={
          <>
            <Button variant="ghost" type="button" onClick={() => setApproving(null)}>
              取消
            </Button>
            <Button
              variant="primary"
              type="submit"
              form="approve-grant-form"
              loading={approveApproval.isPending}
            >
              批准并放行
            </Button>
          </>
        }
      >
        {approving && (
          <form
            id="approve-grant-form"
            className="space-y-4"
            onSubmit={(event) => {
              event.preventDefault()
              void submitApprove()
            }}
          >
            <p className="text-[13px] text-muted">
              将为令牌「{tokenName(approving.token_id)}」在主机「{hostName(approving.host_id)}」上放行动词：
              {approving.verbs.join('、')}。批准后 Agent 需重新发起原命令。
            </p>
            <Field label="放行时长" required hint="最长 1 小时；生效后仍可再延长 15 分钟">
              {(id) => (
                <Select
                  id={id}
                  value={approveMinutes}
                  onChange={setApproveMinutes}
                  options={APPROVE_MINUTES.map((minutes) => ({
                    value: minutes,
                    label: `${minutes} 分钟`,
                  }))}
                />
              )}
            </Field>
          </form>
        )}
      </Dialog>

      <ConfirmDialog
        open={rejecting !== null}
        onOpenChange={(next) => !next && setRejecting(null)}
        title="拒绝这条审批？"
        description="拒绝后不会签发放行条，Agent 的破坏性命令仍会被拦截。"
        confirmText="拒绝"
        danger
        onConfirm={async () => {
          if (!rejecting) return
          await rejectApproval.mutateAsync(rejecting.id)
        }}
      />
    </PageTransition>
  )
}
