import { FileCode, PencilSimple, Plus, Trash } from '@phosphor-icons/react'
import { useEffect, useState } from 'react'
import { useDeleteScript, useSaveScript, useScript, useScripts } from '@/api/queries'
import type { ScriptPayload, ScriptSummary } from '@/api/types'
import { ConfirmDialog } from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { DataTable, type Column } from '@/components/ui/data-table'
import { Dialog } from '@/components/ui/dialog'
import { EmptyState } from '@/components/ui/empty-state'
import { Field } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { PageHeader } from '@/components/ui/page-header'
import { PageTransition } from '@/components/ui/page-transition'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import { formatBytes, formatTime } from '@/lib/format'

const EMPTY: ScriptPayload = { name: '', description: '', content: '' }

/** 与后端 store.ValidateScriptName 保持一致：name 是唯一键，也是 script_run 的调用凭据 */
const NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/

export function ScriptsPage() {
  const scripts = useScripts()
  const [open, setOpen] = useState(false)
  const [editingId, setEditingId] = useState<number | null>(null)
  const [form, setForm] = useState<ScriptPayload>(EMPTY)
  const [error, setError] = useState('')
  const [deleting, setDeleting] = useState<ScriptSummary | null>(null)

  const detail = useScript(editingId ?? undefined)
  const save = useSaveScript(editingId ?? undefined)
  const remove = useDeleteScript()

  // 编辑时正文按 id 单独拉取，到了再回填；新建则直接清空表单
  useEffect(() => {
    if (!open || editingId == null || !detail.data) return
    setForm({
      name: detail.data.name,
      description: detail.data.description,
      content: detail.data.content,
    })
  }, [open, editingId, detail.data])

  const openCreate = () => {
    setEditingId(null)
    setForm(EMPTY)
    setError('')
    setOpen(true)
  }

  const openEdit = (script: ScriptSummary) => {
    setEditingId(script.id)
    setForm({ name: script.name, description: script.description, content: '' })
    setError('')
    setOpen(true)
  }

  const submit = async () => {
    const name = form.name.trim()
    if (!name) {
      setError('请输入脚本名')
      return
    }
    if (!NAME_PATTERN.test(name)) {
      setError('脚本名只允许 1-64 位字母、数字与 _ . -，且不能以符号开头')
      return
    }
    if (!form.content.trim()) {
      setError('脚本正文不能为空')
      return
    }
    setError('')
    try {
      await save.mutateAsync({ name, description: form.description.trim(), content: form.content })
      setOpen(false)
    } catch {
      /* 失败提示已由 mutation 的统一 onError 弹出，这里只负责别关弹窗 */
    }
  }

  const columns: Column<ScriptSummary>[] = [
    {
      key: 'name',
      title: '名称',
      className: 'w-[1%] whitespace-nowrap',
      render: (script) => (
        <span className="font-mono text-[13px] text-text" title={script.name}>
          {script.name}
        </span>
      ),
    },
    {
      key: 'description',
      title: '说明',
      render: (script) => (
        <p className="line-clamp-2 max-w-[420px] text-[13px] text-muted" title={script.description}>
          {script.description || '—'}
        </p>
      ),
    },
    {
      key: 'bytes',
      title: '大小',
      className: 'hidden w-[1%] whitespace-nowrap text-muted tabular-nums sm:table-cell',
      render: (script) => formatBytes(script.bytes),
    },
    {
      key: 'updated_at',
      title: '更新时间',
      className: 'hidden w-[1%] whitespace-nowrap text-muted tabular-nums md:table-cell',
      render: (script) => (
        <>
          <span>{formatTime(script.updated_at)}</span>
          {script.created_at !== script.updated_at && (
            <span className="block text-[11px] text-faint">
              创建 {formatTime(script.created_at)}
            </span>
          )}
        </>
      ),
    },
    {
      key: 'actions',
      title: '操作',
      className: 'w-24 text-right',
      render: (script) => (
        <div className="flex justify-end gap-1">
          <Button
            variant="ghost"
            size="icon"
            aria-label={`编辑脚本 ${script.name}`}
            title="编辑"
            onClick={() => openEdit(script)}
          >
            <PencilSimple size={16} />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="text-muted hover:bg-danger/10 hover:text-danger"
            aria-label={`删除脚本 ${script.name}`}
            title="删除"
            onClick={() => setDeleting(script)}
          >
            <Trash size={16} />
          </Button>
        </div>
      ),
    },
  ]

  const editing = editingId != null

  return (
    <PageTransition>
      <PageHeader
        title="脚本"
        subtitle="Agent 保存的运维脚本 · script_run 按名字取出并执行，正文走 stdin，不落远端磁盘"
        actions={
          <Button variant="primary" onClick={openCreate}>
            <Plus size={15} />
            新建脚本
          </Button>
        }
      />

      {scripts.isLoading ? (
        <Card className="space-y-3 p-4">
          {Array.from({ length: 4 }, (_, index) => (
            <Skeleton key={index} className="h-10" />
          ))}
        </Card>
      ) : scripts.data?.scripts.length ? (
        <Card className="overflow-hidden">
          <DataTable
            columns={columns}
            rows={scripts.data.scripts}
            rowKey={(script) => script.id}
            onRowClick={openEdit}
          />
        </Card>
      ) : (
        <Card className="flex min-h-[320px] items-center justify-center">
          <EmptyState
            icon={<FileCode size={22} />}
            title="还没有保存的脚本"
            description="Agent 调用 script_save 存下的运维脚本会出现在这里；也可以在这里直接新建，之后让 Agent 用 script_run 执行。"
            action={
              <Button variant="primary" onClick={openCreate}>
                <Plus size={15} />
                新建第一个脚本
              </Button>
            }
          />
        </Card>
      )}

      <Dialog
        open={open}
        onOpenChange={setOpen}
        size="lg"
        title={editing ? '编辑脚本' : '新建脚本'}
        description={
          editing
            ? '脚本名是 script_run 的调用凭据，创建后不能修改；需要改名请删除后重建。'
            : '保存后 Agent 可以用 script_run 按名字执行；脚本库明文存储，不要写不可轮换的密码。'
        }
        footer={
          <>
            <Button variant="ghost" type="button" onClick={() => setOpen(false)}>
              取消
            </Button>
            <Button
              variant="primary"
              type="submit"
              form="script-form"
              loading={save.isPending}
            >
              保存
            </Button>
          </>
        }
      >
        <form
          id="script-form"
          onSubmit={(event) => {
            event.preventDefault()
            void submit()
          }}
        >
          <div className="space-y-4">
            <Field label="名称" required hint="1-64 位字母、数字与 _ . -，不能以符号开头">
              {(id) => (
                <Input
                  id={id}
                  autoFocus={!editing}
                  value={form.name}
                  disabled={editing}
                  placeholder="例如 disk-usage"
                  invalid={Boolean(error) && !form.name.trim()}
                  onChange={(event) => setForm((prev) => ({ ...prev, name: event.target.value }))}
                />
              )}
            </Field>
            <Field label="说明">
              {(id) => (
                <Input
                  id={id}
                  value={form.description}
                  placeholder="一句话说明用途，例如：检查各挂载点使用率"
                  onChange={(event) =>
                    setForm((prev) => ({ ...prev, description: event.target.value }))
                  }
                />
              )}
            </Field>
            <Field
              label="正文"
              required
              hint="由 script_run 通过 stdin 交给解释器执行；支持 {{参数}} 占位，解释器按 shebang 推断，没有则 bash"
              error={error || undefined}
            >
              {(id) =>
                detail.isLoading && editing ? (
                  <Skeleton className="h-64 rounded-[8px]" />
                ) : (
                  <Textarea
                    id={id}
                    rows={16}
                    spellCheck={false}
                    value={form.content}
                    placeholder={'#!/usr/bin/env bash\nset -euo pipefail\n\ndf -h\n'}
                    onChange={(event) =>
                      setForm((prev) => ({ ...prev, content: event.target.value }))
                    }
                  />
                )
              }
            </Field>
          </div>
        </form>
      </Dialog>

      <ConfirmDialog
        open={deleting != null}
        onOpenChange={(next) => {
          if (!next) setDeleting(null)
        }}
        title={`删除脚本 ${deleting?.name ?? ''}`}
        description="删除后无法恢复；需要时只能重新 script_save。"
        confirmText="删除"
        danger
        onConfirm={async () => {
          if (!deleting) return
          try {
            await remove.mutateAsync(deleting.id)
          } catch {
            /* 失败提示由 mutation 统一处理 */
          }
        }}
      />
    </PageTransition>
  )
}
