/** 后端契约类型：字段名与 Go 侧 JSON tag 一一对应，禁止改名 */

export type Host = {
  id: number
  name: string
  addr: string
  port: number
  username: string
  auth_type: 'key' | 'password'
  key_id?: number
  hostkey_fp?: string
  /** 跳板主机 id；缺省表示直连 */
  jump_host_id?: number
  monitor_enabled: boolean
  /** 已归档：保留配置与历史，但退出监控与 MCP 访问；列表接口照常返回 */
  archived: boolean
  /** 分组标签，后端保证非 null */
  tags: string[]
  created_at: number
}

export type SSHKey = {
  id: number
  name: string
  public_key: string
  created_at: number
}

/** 私钥明文只在这条响应里出现一次，调用方写完剪贴板即丢弃 */
export type KeyPrivateKey = {
  private_key: string
}

/** 轮换过程中的一步；失败时 detail 给出原因 */
export type KeyRotationStep = {
  name: string
  ok: boolean
  detail?: string
}

/** 一次密钥轮换的历史记录，主机名与密钥名都是当时的快照 */
export type KeyRotation = {
  id: number
  host_id: number
  host_name: string
  old_key_id: number | null
  old_key_name: string | null
  new_key_id: number
  new_key_name: string
  ok: boolean
  steps: KeyRotationStep[]
  error?: string
  warnings: string[]
  created_at: number
}

export type RotateKeyPayload = {
  key_id?: number
  generate?: boolean
  remove_old?: boolean
}

export type RotateKeyResult = {
  host: Host
  new_key: { id: number; name: string }
  steps: KeyRotationStep[]
  rolled_back: boolean
  warnings: string[]
}

export type Token = {
  id: number
  name: string
  all_hosts: boolean
  manage_hosts: boolean
  /** MCP 工具组 denylist，取值与 toolgroups.All / ONESSH_DISABLED_TOOLS 相同 */
  disabled_tools: string[]
  host_ids?: number[]
  created_at: number
  /** 仅创建响应携带的一次性明文 */
  token?: string
}

/** 破坏性命令限时放行条：一放 15 分钟，可每次延长 15 分钟，自首次放行起最长 1 小时 */
export type DestructiveGrant = {
  id: number
  token_id: number
  host_id: number
  verbs: string[]
  reason: string
  created_at: number
  /** 首次放行时刻，1 小时上限从它起算 */
  first_at: number
  expires_at: number
  revoked_at?: number
}

/** 破坏性命令审批单：命令被拦截时生成，管理员批准后为对应令牌+主机+动词签发限时放行 */
export type DestructiveApproval = {
  id: number
  token_id: number
  host_id: number
  verbs: string[]
  command_preview: string
  tool: string
  status: 'pending' | 'approved' | 'rejected' | 'expired' | string
  created_at: number
  last_seen_at: number
  seen_count: number
  expires_at: number
  decided_at?: number
  grant_id?: number
}

export type DestructiveGrantPayload = {
  token_id: number
  host_id: number
  verbs: string[]
  reason: string
}

export type JobStatus = {
  job: {
    id: string
    host_id: number
    command: string
    cwd: string
    status: string
    exit_code: number | null
    started_at: number
    finished_at: number | null
  }
  log_bytes: number
  /** 本次没能登录主机确认状态时出现，此时 job.status 只是数据库里的上次快照 */
  refresh_error?: string
}

export type Metric = {
  host_id: number
  ts: number
  cpu_pct?: number
  mem_used_kb?: number
  mem_total_kb?: number
  load1?: number
  disks: Array<{ mount: string; used_kb: number; total_kb: number }>
}

export type FileEntry = {
  name: string
  size: number
  mode: string
  mtime: number
  directory: boolean
  symlink_target?: string
}

export type Audit = {
  ID: number
  Ts: number
  TokenID: { Int64: number; Valid: boolean }
  TokenName: { String: string; Valid: boolean }
  /** 审计来源：mcp = Agent 工具调用，admin = 管理员会话，token = 令牌走管理面端点 */
  Source?: 'mcp' | 'admin' | 'token' | string
  Tool: string
  Host: { String: string; Valid: boolean }
  ParamsJSON: string
  RunIDs?: string[]
  OK: boolean
  DurationMS: number
  BytesOut: number
}

export type CommandRunStatus =
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'timeout'
  | 'cancelled'
  | 'lost'

export type CommandRun = {
  seq: number
  id: string
  token_id: number | null
  token_name: string | null
  tool: 'exec' | 'exec_many' | 'job_start' | string
  host_id: number | null
  host: string
  command: string
  cwd: string
  session: string | null
  job_id: string | null
  status: CommandRunStatus
  exit_code: number | null
  stdout_preview?: string
  stderr_preview?: string
  stdout_bytes: number
  stderr_bytes: number
  output_available: boolean
  output_expired: boolean
  output_error: string | null
  error: string | null
  started_at: number
  finished_at: number | null
  duration_ms: number
}

export type CommandOutputChunk = {
  content: string
  offset_bytes: number
  next_offset_bytes: number
  total_bytes: number
  complete: boolean
}

/** SSE 事件流载荷 */
export type StreamEvent = {
  type: string
  ts: number
  data: unknown
}

/** 主机表单载荷（创建/编辑共用） */
export type HostPayload = {
  name: string
  username: string
  addr: string
  port: number
  auth_type: 'key' | 'password'
  key_id?: number
  password?: string
  /** 跳板主机名；空/省略表示直连 */
  jump_host?: string
  monitor_enabled: boolean
  tags?: string[]
}

export type KeyPayload = {
  name: string
  mode: 'generate' | 'import'
  private_key?: string
  /** 仅导入受口令保护的私钥时提交；服务端解密后丢弃，不落库。 */
  passphrase?: string
}

export type TokenPayload = {
  name: string
  all_hosts: boolean
  manage_hosts: boolean
  host_ids?: number[]
  disabled_tools?: string[]
}

export type ToolGroup = {
  name: string
  tools: string[]
}

/** OAuth 授权页上下文：GET /oauth/authorization?<浏览器入口的原始查询串> */
export type OAuthAuthorizationInfo = {
  client_name: string
  client_uri?: string
  /** 客户端注册时间（Unix 秒）：动态注册匿名开放，新注册的客户端值得多看一眼 */
  client_created_at?: number
  redirect_uri: string
  requested_scopes: string[]
  hosts: Host[]
  tool_groups: ToolGroup[]
}

/** 授权决定：POST /oauth/authorization，query 必须是未经改写的原始查询串 */
export type OAuthDecisionPayload = {
  query: string
  decision: 'approve' | 'deny'
  all_hosts: boolean
  manage_hosts: boolean
  host_ids?: number[]
  disabled_tools?: string[]
}

/** 无论批准还是拒绝，后端都给出下一跳；拒绝时带 error=access_denied */
export type OAuthDecisionResult = { redirect_uri: string }

/** 脚本库列表项：正文不随列表返回，编辑时按 id 单独取 */
export type ScriptSummary = {
  id: number
  name: string
  description: string
  bytes: number
  created_at: number
  updated_at: number
}

/** 脚本详情；name 是唯一键，更新时不可改 */
export type Script = {
  id: number
  name: string
  description: string
  content: string
  created_at: number
  updated_at: number
}

/** 脚本表单载荷（创建/编辑共用，编辑时 name 被服务端忽略） */
export type ScriptPayload = {
  name: string
  description: string
  content: string
}
