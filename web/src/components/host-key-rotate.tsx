import { CheckCircle, WarningCircle, XCircle } from '@phosphor-icons/react'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import type { ApiError } from '@/api/client'
import { useHostRotations, useRotateHostKey } from '@/api/queries'
import type { Host, KeyRotationStep, RotateKeyResult, SSHKey } from '@/api/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog } from '@/components/ui/dialog'
import { Field } from '@/components/ui/field'
import { Select } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { formatTime } from '@/lib/format'

type StepListProps = {
  steps: KeyRotationStep[]
}

/** 逐步结果：成功的打勾、失败的给出原因，紧跟在触发它的弹窗里 */
function StepList({ steps }: StepListProps) {
  if (!steps.length) return null
  return (
    <ol className="space-y-2">
      {steps.map((step, index) => (
        <li key={`${index}-${step.name}`} className="flex items-start gap-2 text-[13px]">
          {step.ok ? (
            <CheckCircle size={15} className="mt-0.5 shrink-0 text-success" />
          ) : (
            <XCircle size={15} className="mt-0.5 shrink-0 text-danger" />
          )}
          <div className="min-w-0">
            <p className={step.ok ? 'text-text' : 'text-danger'}>{step.name}</p>
            {step.detail && (
              <p className="mt-0.5 break-words text-[12px] text-muted">{step.detail}</p>
            )}
          </div>
        </li>
      ))}
    </ol>
  )
}

type Failure = {
  message: string
  steps: KeyRotationStep[]
  rolledBack: boolean
  warnings: string[]
}

type RotateKeyDialogProps = {
  host: Host
  keys: SSHKey[]
  open: boolean
  onOpenChange: (open: boolean) => void
}

/**
 * 轮换弹窗：生成新钥或改用已有密钥，由网关完成写公钥、验证登录、切换引用与清理旧钥。
 * 失败时保留步骤清单，用户能看出远端是否已经回滚。
 */
export function RotateKeyDialog({ host, keys, open, onOpenChange }: RotateKeyDialogProps) {
  const [mode, setMode] = useState<'generate' | 'existing'>('generate')
  const [keyID, setKeyID] = useState<number | undefined>(undefined)
  const [removeOld, setRemoveOld] = useState(true)
  const [result, setResult] = useState<RotateKeyResult | null>(null)
  const [failure, setFailure] = useState<Failure | null>(null)
  const rotate = useRotateHostKey()

  // 每次打开都是一次新的轮换，上一轮的结果不能带进来
  useEffect(() => {
    if (!open) return
    setMode('generate')
    setKeyID(undefined)
    setRemoveOld(true)
    setResult(null)
    setFailure(null)
  }, [open, host.id])

  const candidates = keys.filter((key) => key.id !== host.key_id)
  const busy = rotate.isPending

  const submit = async () => {
    if (mode === 'existing' && keyID === undefined) {
      toast.error('请选择要切换到的密钥')
      return
    }
    setResult(null)
    setFailure(null)
    try {
      const res = await rotate.mutateAsync({
        id: host.id,
        payload:
          mode === 'existing'
            ? { key_id: keyID, remove_old: removeOld }
            : { generate: true, remove_old: removeOld },
      })
      setResult(res)
      toast.success(`密钥已轮换到 ${res.new_key.name}`)
    } catch (error) {
      const apiError = error as ApiError
      const body = apiError.body as (RotateKeyResult & { error?: string }) | undefined
      setFailure({
        message: apiError.message,
        steps: body?.steps ?? [],
        rolledBack: Boolean(body?.rolled_back),
        warnings: body?.warnings ?? [],
      })
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      size="md"
      title={`轮换密钥 · ${host.name}`}
      description="网关会写入新公钥、用新密钥验证登录，再切换主机引用并清理旧公钥。"
      footer={
        result ? (
          <Button variant="primary" onClick={() => onOpenChange(false)}>
            完成
          </Button>
        ) : (
          <>
            <Button variant="ghost" type="button" onClick={() => onOpenChange(false)}>
              取消
            </Button>
            <Button variant="primary" type="button" loading={busy} onClick={() => void submit()}>
              {busy ? '正在轮换…' : '开始轮换'}
            </Button>
          </>
        )
      }
    >
      <div className="space-y-4">
        {result ? (
          <div className="space-y-3">
            <div className="flex items-center gap-2 text-[13px]">
              <CheckCircle size={16} className="text-success" />
              <span className="text-text">
                已切换到 <span className="font-medium">{result.new_key.name}</span>
              </span>
            </div>
            <StepList steps={result.steps} />
            {result.warnings.length > 0 && (
              <ul className="space-y-1 rounded-[8px] bg-warning/10 px-3 py-2 text-[12px] text-warning">
                {result.warnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            )}
          </div>
        ) : (
          <>
            <div className="flex gap-2">
              <Button
                type="button"
                variant={mode === 'generate' ? 'primary' : 'ghost'}
                onClick={() => setMode('generate')}
                disabled={busy}
              >
                生成新密钥
              </Button>
              <Button
                type="button"
                variant={mode === 'existing' ? 'primary' : 'ghost'}
                onClick={() => setMode('existing')}
                disabled={busy || candidates.length === 0}
              >
                使用已有密钥
              </Button>
            </div>

            {mode === 'existing' && (
              <Field
                label="目标密钥"
                required
                hint={candidates.length === 0 ? '没有其它可用密钥，请先生成新密钥' : undefined}
              >
                {(id) => (
                  <Select
                    id={id}
                    value={keyID}
                    onChange={setKeyID}
                    placeholder="选择密钥"
                    options={candidates.map((key) => ({ value: key.id, label: key.name }))}
                  />
                )}
              </Field>
            )}

            <label className="flex items-start gap-2 rounded-[8px] bg-surface-2 px-3 py-2.5">
              <Checkbox
                className="mt-0.5"
                checked={removeOld}
                onCheckedChange={(checked) => setRemoveOld(checked === true)}
                disabled={busy}
                aria-label="轮换后移除目标机旧公钥"
              />
              <span className="text-[13px] text-text">
                轮换后移除目标机旧公钥
                <span className="mt-0.5 block text-[12px] text-muted">
                  关掉则旧公钥继续有效；目标机若还有别的系统依赖它，可以先保留。
                </span>
              </span>
            </label>

            {failure && (
              <div className="space-y-2">
                <div className="flex items-start gap-2 rounded-[8px] bg-danger/10 px-3 py-2 text-[13px] text-danger">
                  <WarningCircle size={16} className="mt-0.5 shrink-0" />
                  <span className="break-words">{failure.message}</span>
                </div>
                <p className="text-[12px] text-muted">
                  {failure.rolledBack
                    ? '目标机 authorized_keys 已回滚，主机密钥引用未变。'
                    : '远端未改动，主机密钥引用未变。'}
                </p>
                <StepList steps={failure.steps} />
                {failure.warnings.length > 0 && (
                  <ul className="space-y-1 text-[12px] text-warning">
                    {failure.warnings.map((warning) => (
                      <li key={warning}>{warning}</li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </Dialog>
  )
}

type RotationHistoryDialogProps = {
  host: Host
  open: boolean
  onOpenChange: (open: boolean) => void
}

/** 轮换历史：主机改名、密钥删除后也保留快照，失败记录带失败原因 */
export function RotationHistoryDialog({ host, open, onOpenChange }: RotationHistoryDialogProps) {
  const history = useHostRotations(open ? host.id : null)

  return (
    <Dialog
      open={open}
      onOpenChange={onOpenChange}
      size="lg"
      title={`轮换历史 · ${host.name}`}
      footer={
        <Button variant="ghost" onClick={() => onOpenChange(false)}>
          关闭
        </Button>
      }
    >
      {history.isLoading ? (
        <div className="space-y-2">
          {Array.from({ length: 3 }, (_, index) => (
            <Skeleton key={index} className="h-16 rounded-[8px]" />
          ))}
        </div>
      ) : !history.data?.length ? (
        <p className="text-[13px] text-muted">还没有轮换记录。</p>
      ) : (
        <ul className="space-y-3">
          {history.data.map((item) => (
            <li key={item.id} className="rounded-[8px] border border-border px-3 py-2.5">
              <div className="flex flex-wrap items-center gap-2 text-[13px]">
                <span className="tabular-nums text-muted">{formatTime(item.created_at)}</span>
                <span className="text-text">
                  {item.old_key_name ?? '未知旧钥'} → {item.new_key_name}
                </span>
                {item.ok ? <Badge variant="accent">成功</Badge> : <Badge variant="warning">失败</Badge>}
              </div>
              {!item.ok && item.error && (
                <p className="mt-1 break-words text-[12px] text-danger">{item.error}</p>
              )}
              {item.warnings.length > 0 && (
                <ul className="mt-1 space-y-0.5 text-[12px] text-warning">
                  {item.warnings.map((warning) => (
                    <li key={warning}>{warning}</li>
                  ))}
                </ul>
              )}
            </li>
          ))}
        </ul>
      )}
    </Dialog>
  )
}
