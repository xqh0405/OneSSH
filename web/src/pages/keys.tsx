import { useState } from 'react'
import { Controller, useForm } from 'react-hook-form'
import { Check, Copy, Key, Plus, Trash } from '@phosphor-icons/react'
import { AnimatePresence, motion, useReducedMotion } from 'motion/react'
import { toast } from 'sonner'
import { useCreateKey, useDeleteKey, useDeleteKeys, useHosts, useKeyPrivateKey, useKeys } from '@/api/queries'
import type { KeyPayload, SSHKey } from '@/api/types'
import { ConfirmDialog } from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { Field } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { PageHeader } from '@/components/ui/page-header'
import { PageTransition } from '@/components/ui/page-transition'
import { Select } from '@/components/ui/select'
import { SelectionBar } from '@/components/ui/selection-bar'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import { cn } from '@/lib/cn'
import { copyText } from '@/lib/clipboard'
import { formatTime, publicKeyLine } from '@/lib/format'
import { staggerContainer, staggerItem } from '@/lib/motion'

type KeyFormValues = {
  name: string
  mode: KeyPayload['mode']
  private_key: string
  passphrase: string
}

const defaultValues: KeyFormValues = {
  name: '',
  mode: 'generate',
  private_key: '',
  passphrase: '',
}

export function KeysPage() {
  const keys = useKeys()
  const hosts = useHosts()
  const createKey = useCreateKey()
  const deleteKey = useDeleteKey()
  const deleteKeys = useDeleteKeys()
  const revealPrivateKey = useKeyPrivateKey()
  const reduceMotion = useReducedMotion()
  const [createOpen, setCreateOpen] = useState(false)
  const [deleting, setDeleting] = useState<SSHKey | null>(null)
  const [revealing, setRevealing] = useState<SSHKey | null>(null)
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [batchDeleting, setBatchDeleting] = useState(false)
  const [copiedId, setCopiedId] = useState<number | null>(null)
  const {
    control,
    handleSubmit,
    register,
    reset,
    watch,
    formState: { errors },
  } = useForm<KeyFormValues>({ defaultValues })
  const mode = watch('mode')

  // 引用数决定删除的破坏力，直接摆在卡片与确认弹层里，比事后翻主机页可靠。
  const usageOf = (keyId: number) =>
    (hosts.data ?? []).filter((host) => host.key_id === keyId).length

  const openCreate = () => {
    reset(defaultValues)
    setCreateOpen(true)
  }

  const changeCreateOpen = (open: boolean) => {
    setCreateOpen(open)
    if (!open) reset(defaultValues)
  }

  const create = async (values: KeyFormValues) => {
    await createKey.mutateAsync({
      name: values.name,
      mode: values.mode,
      private_key: values.mode === 'import' ? values.private_key : undefined,
      passphrase: values.mode === 'import' && values.passphrase ? values.passphrase : undefined,
    })
    setCreateOpen(false)
    reset(defaultValues)
  }

  const copyPublicKey = async (key: SSHKey) => {
    // 复制的是完整 authorized_keys 行（含 ssh-ed25519 前缀），否则贴进主机或 Git 平台不能用
    if (!(await copyText(publicKeyLine(key.public_key)))) {
      toast.error('复制失败，公钥已可就地选中，请手动选择文本')
      return
    }
    // 图标就地变勾比只弹 toast 更贴近操作发生的位置
    setCopiedId(key.id)
    setTimeout(() => setCopiedId((current) => (current === key.id ? null : current)), 1600)
    toast.success('公钥已复制')
  }

  return (
    <PageTransition>
      <PageHeader
        title="密钥"
        subtitle="OpenSSH ed25519 生成与私钥导入"
        actions={
          <Button variant="primary" onClick={openCreate}>
            <Plus size={15} />
            新建密钥
          </Button>
        }
      />

      {keys.isLoading ? (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 3 }, (_, index) => (
            <Skeleton key={index} className="h-[173px] rounded-[12px]" />
          ))}
        </div>
      ) : keys.data?.length ? (
        <motion.div
          className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3"
          variants={staggerContainer}
          initial="hidden"
          animate="visible"
        >
          {keys.data.map((key) => {
            // 公钥按完整行拆成「算法标识 + base64」，前缀着色区分；展示与复制共用同一份文本
            const line = publicKeyLine(key.public_key)
            const spaceAt = line.indexOf(' ')
            const algorithm = spaceAt > 0 ? line.slice(0, spaceAt) : 'ssh-ed25519'
            const material = spaceAt > 0 ? line.slice(spaceAt + 1) : line
            const usage = usageOf(key.id)
            return (
              <motion.div key={key.id} variants={staggerItem}>
                <Card
                  className={cn(
                    'flex h-full flex-col p-4',
                    selected.has(key.id) && 'border-accent',
                  )}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 items-start gap-2.5">
                      <Checkbox
                        className="mt-0.5"
                        checked={selected.has(key.id)}
                        onCheckedChange={() =>
                          setSelected((prev) => {
                            const next = new Set(prev)
                            if (next.has(key.id)) next.delete(key.id)
                            else next.add(key.id)
                            return next
                          })
                        }
                        aria-label={`选择密钥 ${key.name}`}
                      />
                      <div className="min-w-0">
                        <p className="truncate leading-5 font-medium text-text">{key.name}</p>
                        <p className="mt-1 truncate text-[12px] text-muted">
                          <span className="tabular-nums">{formatTime(key.created_at)}</span>
                          <span className="px-1.5">·</span>
                          {usage > 0 ? `${usage} 台主机在用` : '暂无主机使用'}
                        </p>
                      </div>
                    </div>
                    <div className="-mt-1 -mr-1 flex shrink-0 items-start gap-1">
                      <Button
                        variant="ghost"
                        size="icon"
                        className="text-muted hover:bg-surface-2 hover:text-accent"
                        aria-label={`复制私钥 ${key.name}`}
                        title="复制私钥"
                        onClick={() => setRevealing(key)}
                      >
                        <Key size={16} />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="text-muted hover:bg-danger/10 hover:text-danger"
                        aria-label={`删除密钥 ${key.name}`}
                        title="删除密钥"
                        onClick={() => setDeleting(key)}
                      >
                        <Trash size={16} />
                      </Button>
                    </div>
                  </div>
                  <div className="relative mt-3 grow rounded-[8px] bg-surface-2 p-3 pr-11">
                    {/* select-all：单击即可整段选中。算法前缀与 base64 同处一行，
                        手动复制也直接得到能粘进 authorized_keys 的完整条目 */}
                    <p className="line-clamp-3 leading-[1.7] font-mono text-[12px] break-all select-all">
                      <span className="text-muted">{algorithm}</span>
                      <span className="text-text"> {material}</span>
                    </p>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="absolute top-1.5 right-1.5 h-8 w-8"
                      aria-label={`复制公钥 ${key.name}`}
                      title="复制公钥"
                      onClick={() => void copyPublicKey(key)}
                    >
                      {copiedId === key.id ? (
                        <Check size={14} className="text-success" />
                      ) : (
                        <Copy size={14} />
                      )}
                    </Button>
                  </div>
                </Card>
              </motion.div>
            )
          })}
        </motion.div>
      ) : (
        <EmptyState
          icon={<Key size={22} />}
          title="还没有密钥"
          description="生成一把 ed25519 密钥，或导入已有的 OpenSSH 私钥。"
          action={
            <Button variant="primary" onClick={openCreate}>
              <Plus size={15} />
              生成第一把密钥
            </Button>
          }
        />
      )}

      <Dialog
        open={createOpen}
        onOpenChange={changeCreateOpen}
        size="md"
        title="新建密钥"
        footer={
          <>
            <Button variant="ghost" type="button" onClick={() => changeCreateOpen(false)}>
              取消
            </Button>
            <Button
              variant="primary"
              type="submit"
              form="create-key-form"
              loading={createKey.isPending}
            >
              创建
            </Button>
          </>
        }
      >
        <form id="create-key-form" onSubmit={handleSubmit(create)}>
          <div className="space-y-4">
            <Field label="名称" required error={errors.name?.message}>
              {(id) => (
                <Input
                  id={id}
                  autoFocus
                  placeholder="例如 deploy-ed25519"
                  invalid={Boolean(errors.name)}
                  {...register('name', { required: '请输入名称' })}
                />
              )}
            </Field>
            <Field
              label="模式"
              required
              error={errors.mode?.message}
              hint={mode === 'generate' ? '服务端生成私钥并只回传公钥' : undefined}
            >
              {(id) => (
                <Controller
                  name="mode"
                  control={control}
                  rules={{ required: '请选择模式' }}
                  render={({ field }) => (
                    <Select
                      id={id}
                      value={field.value}
                      onChange={field.onChange}
                      invalid={Boolean(errors.mode)}
                      options={[
                        { value: 'generate', label: '生成 ed25519' },
                        { value: 'import', label: '导入 OpenSSH 私钥' },
                      ]}
                    />
                  )}
                />
              )}
            </Field>
          </div>
          {/* 私钥框随模式展开而不是瞬间弹出：弹层高度跟着一起长，切换时不会突然跳一大截 */}
          <AnimatePresence initial={false}>
            {mode === 'import' && (
              <motion.div
                key="private-key"
                className="overflow-hidden"
                initial={reduceMotion ? false : { height: 0, opacity: 0 }}
                animate={{ height: 'auto', opacity: 1 }}
                exit={reduceMotion ? { opacity: 0 } : { height: 0, opacity: 0 }}
                transition={{ duration: reduceMotion ? 0 : 0.22, ease: 'easeOut' }}
              >
                {/* 负外边距补回 overflow-hidden 裁掉的焦点环空间，同时保持与上方字段左右对齐 */}
                <div className="-m-0.5 space-y-4 p-0.5 pt-[18px]">
                  <Field label="私钥" required error={errors.private_key?.message}>
                    {(id) => (
                      <Textarea
                        id={id}
                        rows={8}
                        placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                        invalid={Boolean(errors.private_key)}
                        {...register('private_key', {
                          required: mode === 'import' ? '请输入私钥' : false,
                        })}
                      />
                    )}
                  </Field>
                  <Field label="私钥口令" hint="私钥受口令保护时填写；仅用于本次解密，不会保存">
                    {(id) => (
                      <Input
                        id={id}
                        type="password"
                        autoComplete="new-password"
                        {...register('passphrase')}
                      />
                    )}
                  </Field>
                </div>
              </motion.div>
            )}
          </AnimatePresence>
        </form>
      </Dialog>

      <SelectionBar count={selected.size} onClear={() => setSelected(new Set())}>
        <Button variant="danger" size="sm" onClick={() => setBatchDeleting(true)}>
          删除
        </Button>
      </SelectionBar>

      <ConfirmDialog
        open={revealing !== null}
        onOpenChange={(open) => !open && setRevealing(null)}
        title="复制私钥？"
        description={`${revealing?.name ?? ''} 的私钥会以明文返回并写入剪贴板。请确认当前环境可信，用完及时清理剪贴板，不要粘贴到聊天记录或工单里。`}
        confirmText="复制私钥"
        onConfirm={async () => {
          if (!revealing) return
          try {
            const result = await revealPrivateKey.mutateAsync(revealing.id)
            if (await copyText(result.private_key)) {
              toast.success('私钥已复制到剪贴板')
            } else {
              toast.error('复制失败，请重试')
            }
          } catch (error) {
            toast.error((error as Error).message)
          }
        }}
      />

      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => !open && setDeleting(null)}
        title="删除密钥？"
        description={
          deleting && usageOf(deleting.id) > 0
            ? `${deleting.name} 正被 ${usageOf(deleting.id)} 台主机使用，删除后这些主机将无法连接。`
            : `${deleting?.name ?? ''} 删除后无法恢复，私钥不会留有备份。`
        }
        confirmText="删除"
        danger
        onConfirm={async () => {
          if (!deleting) return
          await deleteKey.mutateAsync(deleting.id)
          // 删成功才摘掉选中项：失败时保留，批量条上还能看到它并重试
          setSelected((prev) => {
            if (!prev.has(deleting.id)) return prev
            const next = new Set(prev)
            next.delete(deleting.id)
            return next
          })
        }}
      />

      <ConfirmDialog
        open={batchDeleting}
        onOpenChange={setBatchDeleting}
        title={`批量删除 ${selected.size} 把密钥？`}
        description="所选密钥删除后无法恢复，正使用它们的主机将无法连接。"
        confirmText="删除"
        danger
        onConfirm={async () => {
          // 失败的留在选中态，方便对照着重试
          const { failedIds } = await deleteKeys.mutateAsync([...selected])
          setSelected(new Set(failedIds))
        }}
      />
    </PageTransition>
  )
}
