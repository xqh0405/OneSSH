package store

import "database/sql"

type Key struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	PrivateKeyEnc []byte `json:"-"`
	PublicKey     string `json:"public_key"`
	CreatedAt     int64  `json:"created_at"`
}

type Host struct {
	ID             int64          `json:"id"`
	Name           string         `json:"name"`
	Addr           string         `json:"addr"`
	Port           int            `json:"port"`
	Username       string         `json:"username"`
	AuthType       string         `json:"auth_type"`
	KeyID          sql.NullInt64  `json:"-"`
	PasswordEnc    []byte         `json:"-"`
	HostKeyFP      sql.NullString `json:"-"`
	JumpHostID     sql.NullInt64  `json:"-"`
	MonitorEnabled bool           `json:"monitor_enabled"`
	Tags           []string       `json:"tags"`
	CreatedAt      int64          `json:"created_at"`
	// ArchivedAt 非空表示已归档：保留配置与历史，但不监控、不对 MCP 令牌可见。
	ArchivedAt sql.NullInt64 `json:"-"`
}

type HostView struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Addr           string   `json:"addr"`
	Port           int      `json:"port"`
	Username       string   `json:"username"`
	AuthType       string   `json:"auth_type"`
	KeyID          *int64   `json:"key_id"`
	HostKeyFP      *string  `json:"hostkey_fp"`
	JumpHostID     *int64   `json:"jump_host_id"`
	MonitorEnabled bool     `json:"monitor_enabled"`
	Tags           []string `json:"tags"`
	CreatedAt      int64    `json:"created_at"`
	Archived       bool     `json:"archived"`
	ArchivedAt     *int64   `json:"archived_at"`
}

func (h Host) View() HostView {
	v := HostView{ID: h.ID, Name: h.Name, Addr: h.Addr, Port: h.Port, Username: h.Username, AuthType: h.AuthType, MonitorEnabled: h.MonitorEnabled, Tags: h.Tags, CreatedAt: h.CreatedAt}
	if v.Tags == nil {
		v.Tags = []string{}
	}
	if h.KeyID.Valid {
		x := h.KeyID.Int64
		v.KeyID = &x
	}
	if h.JumpHostID.Valid {
		x := h.JumpHostID.Int64
		v.JumpHostID = &x
	}
	if h.HostKeyFP.Valid {
		x := h.HostKeyFP.String
		v.HostKeyFP = &x
	}
	if h.ArchivedAt.Valid {
		x := h.ArchivedAt.Int64
		v.Archived = true
		v.ArchivedAt = &x
	}
	return v
}

type Token struct {
	ID            int64          `json:"id"`
	Name          string         `json:"name"`
	AllHosts      bool           `json:"all_hosts"`
	ManageHosts   bool           `json:"manage_hosts"`
	DisabledTools []string       `json:"disabled_tools"`
	Source        string         `json:"source"`
	CreatedAt     int64          `json:"created_at"`
	LastUsedAt    sql.NullInt64  `json:"-"`
	ExpiresAt     sql.NullInt64  `json:"-"`
	Resource      sql.NullString `json:"-"`
	ClientID      sql.NullString `json:"-"`
}

type Session struct {
	ID, TokenID, HostID int64
	Label, Cwd          string
	Env                 map[string]string
	UpdatedAt           int64
}

type Job struct {
	ID         string        `json:"id"`
	HostID     int64         `json:"host_id"`
	TokenID    sql.NullInt64 `json:"-"`
	Command    string        `json:"command"`
	Cwd        string        `json:"cwd"`
	PID        sql.NullInt64 `json:"pid"`
	UsedSetsid bool          `json:"used_setsid"`
	Status     string        `json:"status"`
	ExitCode   sql.NullInt64 `json:"-"`
	LogBytes   int64         `json:"log_bytes"`
	StartedAt  int64         `json:"started_at"`
	FinishedAt sql.NullInt64 `json:"-"`
}

type Audit struct {
	ID, Ts    int64
	TokenID   sql.NullInt64
	TokenName sql.NullString
	// Source 区分审计来源：mcp = Agent 工具调用，admin = 管理员会话，token = 令牌走管理面端点。
	Source               string
	Tool                 string
	Host                 sql.NullString
	ParamsJSON           string
	RunIDs               []string `json:"RunIDs,omitempty"`
	OK                   bool
	ExitCode             sql.NullInt64
	DurationMS, BytesOut int64
}

// 审计来源常量。写审计时按调用方选择，读审计时前端据此区分「人」与「Agent」。
const (
	AuditSourceMCP   = "mcp"
	AuditSourceAdmin = "admin"
	AuditSourceToken = "token"
)

// CommandRun 是一条用户可见的远程命令执行记录。host/token 名称与 ID 同时快照，
// 避免主机或令牌删除、ID 复用后历史归属发生漂移。
type CommandRun struct {
	Seq             int64
	ID              string
	TokenID         sql.NullInt64
	TokenName       sql.NullString
	Tool            string
	HostID          sql.NullInt64
	Host            string
	Command         string
	Cwd             string
	Session         sql.NullString
	JobID           sql.NullString
	Status          string
	ExitCode        sql.NullInt64
	StdoutPreview   string
	StderrPreview   string
	StdoutBytes     int64
	StderrBytes     int64
	OutputAvailable bool
	OutputExpired   bool
	OutputError     sql.NullString
	ErrorText       sql.NullString
	StartedAt       int64
	FinishedAt      sql.NullInt64
}

type CommandRunFinish struct {
	Status          string
	ExitCode        sql.NullInt64
	StdoutPreview   string
	StderrPreview   string
	StdoutBytes     int64
	StderrBytes     int64
	OutputAvailable bool
	OutputError     sql.NullString
	ErrorText       sql.NullString
	FinishedAt      int64
}

type CommandRunFilter struct {
	TokenIDs []int64
	Hosts    []string
	Tools    []string
	Statuses []string
	Query    string
	Before   int64
	Limit    int
}

type Metric struct {
	HostID, Ts            int64
	CPUPct                sql.NullFloat64
	MemUsedKB, MemTotalKB sql.NullInt64
	Load1                 sql.NullFloat64
	DisksJSON             string
}

type Memory struct {
	ID             int64          `json:"id"`
	HostID         sql.NullInt64  `json:"-"`
	Content        string         `json:"content"`
	Source         string         `json:"source"`
	Importance     float64        `json:"importance"`
	Veracity       string         `json:"veracity"`
	TokenID        sql.NullInt64  `json:"-"`
	CreatedAt      int64          `json:"created_at"`
	UpdatedAt      int64          `json:"updated_at"`
	RecallCount    int64          `json:"recall_count"`
	LastRecalled   sql.NullInt64  `json:"-"`
	Embedding      []byte         `json:"-"`
	EmbeddingModel sql.NullString `json:"-"`
}

// Script 是网关侧保存的运维脚本：按 name 唯一，内容由 MCP 的 script_run 通过 stdin 执行。
// 正文与记忆一样明文存放，因此禁止在脚本里写不可轮换的明文密码。
type Script struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
	// OwnerTokenID 非空表示由某个 MCP 令牌创建：只有它能覆盖或删除，管理员不受限。
	// 不出现在 JSON 里，避免把内部令牌 id 暴露给脚本的读取方。
	OwnerTokenID sql.NullInt64 `json:"-"`
	CreatedAt    int64         `json:"created_at"`
	UpdatedAt    int64         `json:"updated_at"`
}

// ScriptSummary 是列表用的轻量视图：不带正文，避免 script_list 把整个脚本库一次塞给模型。
type ScriptSummary struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Bytes       int64  `json:"bytes"`
	// OwnerTokenID 同 Script，只用于让 MCP 侧算出「这个令牌能不能改」。
	OwnerTokenID sql.NullInt64 `json:"-"`
	CreatedAt    int64         `json:"created_at"`
	UpdatedAt    int64         `json:"updated_at"`
}

type MemoryWithRank struct {
	Memory
	Rank float64
}

type MemoryVector struct {
	ID        int64
	Embedding []byte
}

type MemoryAdminRow struct {
	ID           int64         `json:"id"`
	HostID       *int64        `json:"host_id"`
	HostName     *string       `json:"host_name"`
	Content      string        `json:"content"`
	Source       string        `json:"source"`
	Importance   float64       `json:"importance"`
	Veracity     string        `json:"veracity"`
	CreatedAt    int64         `json:"created_at"`
	UpdatedAt    int64         `json:"updated_at"`
	RecallCount  int64         `json:"recall_count"`
	LastRecalled sql.NullInt64 `json:"-"`
}

type MemoryBankStat struct {
	HostID      sql.NullInt64 `json:"-"`
	Count       int64         `json:"count"`
	Embedded    int64         `json:"embedded"`
	LastWritten sql.NullInt64 `json:"-"`
}

// KeyRotationStep 是轮换过程中的一步结果，API 返回与历史存档共用同一结构。
type KeyRotationStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// KeyRotation 是一次主机密钥轮换的历史记录。主机名与密钥名都是当时的快照，
// 主机改名、密钥删除后历史仍然可读。
type KeyRotation struct {
	ID         int64             `json:"id"`
	HostID     int64             `json:"host_id"`
	HostName   string            `json:"host_name"`
	OldKeyID   *int64            `json:"old_key_id"`
	OldKeyName *string           `json:"old_key_name"`
	NewKeyID   int64             `json:"new_key_id"`
	NewKeyName string            `json:"new_key_name"`
	OK         bool              `json:"ok"`
	Steps      []KeyRotationStep `json:"steps"`
	Error      string            `json:"error,omitempty"`
	Warnings   []string          `json:"warnings"`
	CreatedAt  int64             `json:"created_at"`
}
