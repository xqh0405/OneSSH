import {
  keepPreviousData,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import { toast } from 'sonner'
import { api, del, post, put, uploadFile } from './client'
import type {
  Audit,
  CommandOutputChunk,
  CommandRun,
  DestructiveApproval,
  DestructiveGrant,
  DestructiveGrantPayload,
  FileEntry,
  Host,
  HostPayload,
  JobStatus,
  KeyPayload,
  KeyPrivateKey,
  KeyRotation,
  Metric,
  RotateKeyPayload,
  RotateKeyResult,
  Script,
  ScriptPayload,
  ScriptSummary,
  SSHKey,
  Token,
  TokenPayload,
  ToolGroup,
} from './types'

export const queryKeys = {
  hosts: ['hosts'] as const,
  keys: ['keys'] as const,
  tokens: ['tokens'] as const,
  toolGroups: ['tool-groups'] as const,
  jobs: ['jobs'] as const,
  jobLogs: (id: string) => ['jobs', id, 'logs'] as const,
  audit: (filter: AuditFilter) => ['audit', filter] as const,
  auditTools: ['audit', 'tools'] as const,
  commandRun: (id: string) => ['command-runs', 'detail', id] as const,
  commandOutput: (id: string, stream: string) => ['command-runs', 'output', id, stream] as const,
  metrics: (hostId: number, hours: number) => ['metrics', hostId, hours] as const,
  sftp: (hostId: number, path: string) => ['sftp', hostId, path] as const,
  /** 脚本列表、详情共用 ['scripts'] 前缀：增删改后一次前缀失效覆盖全部缓存 */
  destructiveGrants: ['destructive-grants'] as const,
  destructiveApprovals: ['destructive-approvals'] as const,
  scripts: ['scripts'] as const,
  script: (id: number) => ['scripts', 'detail', id] as const,
}

/** 所有 mutation 的统一失败提示；成功提示由调用方按语义给 */
const onError = (e: unknown) => toast.error((e as Error).message)

/** mutation 收敛：成功后失效指定 key + 弹成功 toast */
function useInvalidatingMutation<TVars, TData>(
  fn: (vars: TVars) => Promise<TData>,
  key: readonly unknown[],
  successText?: string,
) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      if (successText) toast.success(successText)
      void qc.invalidateQueries({ queryKey: key })
    },
    onError,
  })
}

/**
 * 批量操作收敛：后端没有批量端点，循环单条接口。逐条顺序执行而不是 allSettled 并发——
 * 这些都是破坏性写操作，一次打满并发会给网关和远端造成尖峰，出错时也说不清做到了哪一步；
 * 顺序执行下失败列表与实际执行顺序一致。resolve 值是失败的 id 列表，调用方可据此保留选中项以便重试。
 */
function useBatchMutation<TId>(
  fn: (id: TId) => Promise<unknown>,
  key: readonly unknown[],
  verb: string,
) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (ids: TId[]) => {
      const failedIds: TId[] = []
      let firstError: unknown
      for (const id of ids) {
        try {
          await fn(id)
        } catch (error) {
          failedIds.push(id)
          firstError ??= error
        }
      }
      return { failedIds, firstError }
    },
    onSuccess: ({ failedIds, firstError }, ids) => {
      const ok = ids.length - failedIds.length
      if (failedIds.length === 0) toast.success(`已${verb} ${ok} 项`)
      else if (ok === 0) toast.error(`${verb}失败：${(firstError as Error)?.message ?? '未知错误'}`)
      else toast.warning(`已${verb} ${ok} 项，${failedIds.length} 项失败`)
      void qc.invalidateQueries({ queryKey: key })
    },
    onError,
  })
}

/* ── 查询 ───────────────────────────────────────────────────────── */

export const useHosts = () =>
  useQuery({ queryKey: queryKeys.hosts, queryFn: () => api<Host[]>('/hosts') })

export const useKeys = () =>
  useQuery({ queryKey: queryKeys.keys, queryFn: () => api<SSHKey[]>('/keys') })

export const useTokens = () =>
  useQuery({ queryKey: queryKeys.tokens, queryFn: () => api<Token[]>('/tokens') })

export const useJobs = () =>
  useQuery({
    queryKey: queryKeys.jobs,
    queryFn: () => api<JobStatus[]>('/jobs'),
    refetchInterval: 4000,
  })

export const useJobLogs = (id: string, running: boolean) =>
  useInfiniteQuery({
    queryKey: queryKeys.jobLogs(id),
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams({
        offset_bytes: String(pageParam),
        limit_bytes: String(128 << 10),
      })
      return api<CommandOutputChunk>(`/jobs/${id}/logs?${params}`)
    },
    initialPageParam: 0,
    getNextPageParam: (last) => (last.complete ? undefined : last.next_offset_bytes),
    enabled: id !== '',
    retry: false,
    refetchInterval: running ? 2000 : false,
  })

/** 审计筛选：缺省即不过滤；tool/token/host 支持多值（OR），ok 单值 */
export type AuditFilter = { tool?: string[]; token?: number[]; host?: string[]; ok?: boolean }

export const useAudit = (filter: AuditFilter = {}) =>
  useQuery({
    queryKey: queryKeys.audit(filter),
    queryFn: () => {
      // 重复参数而不是逗号拼接：主机名允许含逗号，拼起来后端拆不回来
      const params = new URLSearchParams({ limit: '100' })
      for (const tool of filter.tool ?? []) params.append('tool', tool)
      for (const token of filter.token ?? []) params.append('token', String(token))
      for (const host of filter.host ?? []) params.append('host', host)
      if (filter.ok != null) params.set('ok', String(filter.ok))
      return api<Audit[]>(`/audit?${params}`)
    },
    // 切换筛选时旧数据留在原位渐隐，避免每改一个条件表格就塌成骨架屏
    placeholderData: keepPreviousData,
    // 活动页是盯梢用的：新的工具调用几秒内要出现，不能等用户改筛选才重拉
    refetchInterval: 4000,
  })

/**
 * 工具名全集：审计列表只回最近 100 条，从中累积出的选项会漏掉更早出现过的工具，
 * 于是有了独立端点。工具集合是部署期固定的，缓存久一点避免每次进页面都拉。
 */
export const useAuditTools = () =>
  useQuery({
    queryKey: queryKeys.auditTools,
    queryFn: () => api<string[]>('/audit/tools'),
    staleTime: 5 * 60_000,
  })

export const useCommandRun = (id: string | null) =>
  useQuery({
    queryKey: queryKeys.commandRun(id ?? ''),
    queryFn: () => api<CommandRun>(`/command-runs/${id}`),
    enabled: id != null,
    refetchInterval: (query) =>
      (query.state.data as CommandRun | undefined)?.status === 'running' ? 2000 : false,
  })

export const useCommandOutput = (
  id: string,
  stream: 'stdout' | 'stderr' | 'combined',
  enabled: boolean,
  running: boolean,
) =>
  useInfiniteQuery({
    queryKey: queryKeys.commandOutput(id, stream),
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams({
        stream,
        offset_bytes: String(pageParam),
        limit_bytes: String(128 << 10),
      })
      return api<CommandOutputChunk>(`/command-runs/${id}/output?${params}`)
    },
    initialPageParam: 0,
    getNextPageParam: (last) => (last.complete ? undefined : last.next_offset_bytes),
    enabled,
    retry: false,
    refetchInterval: running ? 2000 : false,
  })

export const useMetrics = (hostId: number | undefined, hours: number) =>
  useQuery({
    queryKey: queryKeys.metrics(hostId ?? 0, hours),
    queryFn: () => api<Metric[]>(`/metrics/${hostId}?hours=${hours}`),
    enabled: hostId != null,
  })

export const useSftpList = (hostId: number | undefined, path: string) =>
  useQuery({
    queryKey: queryKeys.sftp(hostId ?? 0, path),
    queryFn: () => api<FileEntry[]>(`/sftp/${hostId}/list?path=${encodeURIComponent(path)}`),
    enabled: hostId != null,
    retry: false,
  })

/* ── 主机 ───────────────────────────────────────────────────────── */

export const useSaveHost = (id?: number) =>
  useInvalidatingMutation<HostPayload, Host>(
    (v) => (id ? put<Host>(`/hosts/${id}`, v) : post<Host>('/hosts', v)),
    queryKeys.hosts,
    '主机已保存',
  )

export const useDeleteHost = () =>
  useInvalidatingMutation<number, void>((id) => del(`/hosts/${id}`), queryKeys.hosts, '主机已删除')

export const useDeleteHosts = () =>
  useBatchMutation<number>((id) => del(`/hosts/${id}`), queryKeys.hosts, '删除')

export const useResetFingerprint = () =>
  useInvalidatingMutation<number, unknown>(
    (id) => post(`/hosts/${id}/reset-fingerprint`, {}),
    queryKeys.hosts,
    '指纹已重置',
  )

export const useArchiveHost = () =>
  useInvalidatingMutation<number, Host>(
    (id) => post<Host>(`/hosts/${id}/archive`, {}),
    queryKeys.hosts,
    '主机已归档',
  )

export const useUnarchiveHost = () =>
  useInvalidatingMutation<number, Host>(
    (id) => post<Host>(`/hosts/${id}/unarchive`, {}),
    queryKeys.hosts,
    '主机已取消归档',
  )

/** 测试连接不改数据，失败提示由 toast.promise 承担，故不走统一 onError */
export const useTestHost = () =>
  useMutation({ mutationFn: (id: number) => post<{ output?: string }>(`/hosts/${id}/test`, {}) })

/**
 * 轮换会同时改动主机与密钥列表（生成新钥时），且失败响应里带步骤清单要展示给用户，
 * 所以不走统一 toast，由弹窗自己处理成功与失败。
 */
export const useRotateHostKey = () => {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, payload }: { id: number; payload: RotateKeyPayload }) =>
      post<RotateKeyResult>(`/hosts/${id}/rotate-key`, payload),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: queryKeys.hosts })
      void qc.invalidateQueries({ queryKey: queryKeys.keys })
    },
  })
}

/** 轮换历史：只在对应的弹窗打开时请求 */
export const useHostRotations = (hostId: number | null) =>
  useQuery({
    queryKey: ['hosts', hostId, 'rotations'] as const,
    queryFn: () => api<KeyRotation[]>(`/hosts/${hostId}/rotations?limit=20`),
    enabled: hostId !== null,
  })

/* ── 密钥 / 令牌 / 任务 ─────────────────────────────────────────── */

export const useCreateKey = () =>
  useInvalidatingMutation<KeyPayload, SSHKey>((v) => post<SSHKey>('/keys', v), queryKeys.keys, '密钥已创建')

/** 取私钥明文：只在确认弹窗里按需调用，不缓存、不自动重试 */
export const useKeyPrivateKey = () =>
  useMutation({
    mutationFn: (id: number) => post<KeyPrivateKey>(`/keys/${id}/private-key`, {}),
    retry: false,
  })

export const useDeleteKey = () =>
  useInvalidatingMutation<number, void>((id) => del(`/keys/${id}`), queryKeys.keys, '密钥已删除')

export const useDeleteKeys = () =>
  useBatchMutation<number>((id) => del(`/keys/${id}`), queryKeys.keys, '删除')

export const useCreateToken = () =>
  useInvalidatingMutation<TokenPayload, Token>((v) => post<Token>('/tokens', v), queryKeys.tokens)

export const useUpdateToken = () =>
  useInvalidatingMutation<{ id: number; payload: TokenPayload }, Token>(
    ({ id, payload }) => put<Token>(`/tokens/${id}`, payload),
    queryKeys.tokens,
    '令牌已更新',
  )

export const useToolGroups = () =>
  useQuery({ queryKey: queryKeys.toolGroups, queryFn: () => api<ToolGroup[]>('/tool-groups'), staleTime: Infinity })

export const useDeleteToken = () =>
  useInvalidatingMutation<number, void>((id) => del(`/tokens/${id}`), queryKeys.tokens, '令牌已删除')

export const useDeleteTokens = () =>
  useBatchMutation<number>((id) => del(`/tokens/${id}`), queryKeys.tokens, '删除')

export const useKillJob = () =>
  useInvalidatingMutation<string, unknown>(
    (id) => post(`/jobs/${id}/kill`, {}),
    queryKeys.jobs,
    '已发送终止信号',
  )

export const useKillJobs = () =>
  useBatchMutation<string>((id) => post(`/jobs/${id}/kill`, {}), queryKeys.jobs, '终止')

/* ── 临时放行（破坏性命令） ─────────────────────────────────────── */

export const useDestructiveGrants = () =>
  useQuery({
    queryKey: queryKeys.destructiveGrants,
    queryFn: () => api<DestructiveGrant[]>('/destructive-grants'),
    // 列表里带倒计时：过期条目靠定时刷新退场，倒计时数字由页面本地每秒推进
    refetchInterval: 5000,
  })

export const useCreateDestructiveGrant = () =>
  useInvalidatingMutation<DestructiveGrantPayload, DestructiveGrant>(
    (payload) => post<DestructiveGrant>('/destructive-grants', payload),
    queryKeys.destructiveGrants,
    '已放行 15 分钟',
  )

export const useExtendDestructiveGrant = () =>
  useInvalidatingMutation<number, DestructiveGrant>(
    (id) => post<DestructiveGrant>(`/destructive-grants/${id}/extend`, {}),
    queryKeys.destructiveGrants,
    '已延长 15 分钟',
  )

export const useRevokeDestructiveGrant = () =>
  useInvalidatingMutation<number, void>(
    (id) => del(`/destructive-grants/${id}`),
    queryKeys.destructiveGrants,
    '已撤销放行',
  )

/* ── 临时放行审批 ───────────────────────────────────────────────── */

export const useDestructiveApprovals = () =>
  useQuery({
    queryKey: queryKeys.destructiveApprovals,
    queryFn: () => api<DestructiveApproval[]>('/destructive-approvals'),
    // 待审批列表要尽快出现：命令被拦后管理员需要马上看到
    refetchInterval: 3000,
  })

export const useApproveDestructiveApproval = () => {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, minutes }: { id: number; minutes: number }) =>
      post<{ approval: DestructiveApproval; grant: DestructiveGrant }>(
        `/destructive-approvals/${id}/approve`,
        { minutes },
      ),
    onSuccess: () => {
      toast.success('已批准并签发放行')
      void qc.invalidateQueries({ queryKey: queryKeys.destructiveApprovals })
      void qc.invalidateQueries({ queryKey: queryKeys.destructiveGrants })
    },
    onError,
  })
}

export const useRejectDestructiveApproval = () => {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) => post<DestructiveApproval>(`/destructive-approvals/${id}/reject`, {}),
    onSuccess: () => {
      toast.success('已拒绝审批')
      void qc.invalidateQueries({ queryKey: queryKeys.destructiveApprovals })
    },
    onError,
  })
}

/* ── 脚本库 ─────────────────────────────────────────────────────── */

/** 列表只取概览：正文按需再拉，避免一屏几百个脚本把正文全量传下来 */
export const useScripts = () =>
  useQuery({
    queryKey: queryKeys.scripts,
    queryFn: () => api<{ scripts: ScriptSummary[]; total: number }>('/scripts?limit=200'),
  })

/** 编辑弹窗按 id 拉正文；id 为空时不发请求 */
export const useScript = (id: number | undefined) =>
  useQuery({
    queryKey: queryKeys.script(id ?? 0),
    queryFn: () => api<Script>(`/scripts/${id}`),
    enabled: id != null,
  })

export const useSaveScript = (id?: number) =>
  useInvalidatingMutation<ScriptPayload, Script>(
    (payload) => (id ? put<Script>(`/scripts/${id}`, payload) : post<Script>('/scripts', payload)),
    queryKeys.scripts,
    id ? '脚本已更新' : '脚本已保存',
  )

export const useDeleteScript = () =>
  useInvalidatingMutation<number, void>(
    (id) => del(`/scripts/${id}`),
    queryKeys.scripts,
    '脚本已删除',
  )

/* ── SFTP 上传 ──────────────────────────────────────────────────── */

export function useUpload(hostId: number | undefined, path: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (file: File) => {
      if (hostId == null) throw new Error('请先选择主机')
      return uploadFile(hostId, path.replace(/\/$/, '') + '/', file)
    },
    onSuccess: () => {
      toast.success('上传完成')
      void qc.invalidateQueries({ queryKey: queryKeys.sftp(hostId ?? 0, path) })
    },
    onError,
  })
}
