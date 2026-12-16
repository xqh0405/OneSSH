package mcpserver

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"reflect"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"onessh/internal/events"
	"onessh/internal/execx"
	"onessh/internal/files"
	"onessh/internal/hostmanager"
	"onessh/internal/jobs"
	"onessh/internal/monitor"
	"onessh/internal/searchx"
	"onessh/internal/sshpool"
	"onessh/internal/store"
	"onessh/internal/toolgroups"
)

type Server struct {
	MCP           *mcp.Server
	Store         *store.Store
	Pool          *sshpool.Pool
	Events        *events.Bus
	HostManager   *hostmanager.Manager
	Exec          *execx.Runner
	Files         *files.Manager
	Jobs          *jobs.Manager
	Monitor       *monitor.Manager
	apps          *appCatalog
	disabledTools toolgroups.Disabled
	// globalTools 记录用 registerGlobal 注册（不受执行范围约束）的工具名，
	// 只用于测试把「放宽授权的清单」钉住。
	globalTools []string
	// publicURL 是网关对外来源地址，upload_ticket 用它拼出可直接 curl 的绝对 URL。
	publicURL string
}

// Options 收拢 New 的可调参数：按组关闭工具属于实例级配置，再往位置参数上堆会让调用点
// 变成一串没有名字的字面量。
type Options struct {
	DataDir string
	// PublicURL 必须是已规范化的来源地址（无尾斜杠、无路径），由 oauthserver.New 校验后传入；
	// 这里不再做第二次归一，避免同一份规则出现两套实现。
	PublicURL    string
	PollInterval time.Duration
	SearchHelper bool
	// MCPApps 控制是否发布 MCP Apps 卡片资源。
	MCPApps bool
	// DisabledTools 列出不对外暴露的工具组，同时决定服务器提示词里能提到哪些工具。
	DisabledTools toolgroups.Disabled
	// AllowDestructive 关闭破坏性命令护栏（默认拦截）。只应由运维显式打开。
	AllowDestructive bool
	// AuditRetention 是审计保留时长；0 表示永久保留。
	AuditRetention time.Duration
}

func New(st *store.Store, pool *sshpool.Pool, bus *events.Bus, hosts *hostmanager.Manager, opts Options) *Server {
	// 限时放行条按「令牌 + 主机」查，只在命令命中破坏性动词时才会落到这里查询；
	// 查询失败按拦截处理（fail-closed），不能因为存储出错就变成全部放行。
	allowVerb := func(ctx context.Context, verb string) bool {
		scope, ok := execx.GrantScopeFromContext(ctx)
		if !ok {
			return false
		}
		allowed, err := st.DestructiveGrantAllows(ctx, scope.TokenID, scope.HostID, verb, time.Now().Unix())
		if err != nil {
			log.Printf("查询破坏性命令限时放行失败: %v", err)
			return false
		}
		return allowed
	}
	// 被拦截时生成待审批单：同一「令牌 + 主机 + 动词组」复用同一条待审批记录。
	// 没有调用方作用域的内部维护命令不发审批单，保持直接拦截。
	onBlocked := func(ctx context.Context, command string, verbs []string) error {
		fallback := execx.DeniedCommandError{Verb: verbs[0], Verbs: verbs}
		scope, ok := execx.GrantScopeFromContext(ctx)
		if !ok {
			return fallback
		}
		approval, err := st.CreateOrReuseDestructiveApproval(ctx, scope.TokenID, scope.HostID, verbs, commandPreview(command), scope.Tool, time.Now().Unix())
		if err != nil {
			log.Printf("创建破坏性命令审批单失败: %v", err)
			return fallback
		}
		return execx.ApprovalRequiredError{ApprovalID: approval.ID, Verbs: verbs}
	}
	s := &Server{Store: st, Pool: pool, Events: bus, HostManager: hosts, Exec: execx.New(opts.DataDir, execx.CommandPolicy{AllowDestructive: opts.AllowDestructive, AllowVerb: allowVerb, OnBlocked: onBlocked}), disabledTools: opts.DisabledTools, publicURL: opts.PublicURL}
	if err := st.RecoverInterruptedCommandRuns(context.Background(), time.Now().UnixMilli()); err != nil {
		log.Printf("恢复中断的命令执行记录失败: %v", err)
	}
	s.Jobs = jobs.New(st, pool, s.Exec, bus)
	s.Files = files.New(pool, s.Exec)
	s.Monitor = monitor.New(st, pool, s.Exec, opts.PollInterval, opts.AuditRetention)
	s.MCP = newProtocolServer(opts.PublicURL, serverInstructions(opts.DisabledTools))
	// 卡片资产在编译期内嵌，组装失败只可能是资产本身有问题，属于必须立刻暴露的构建错误。
	apps, err := newAppCatalog(opts.MCPApps, opts.DisabledTools)
	if err != nil {
		log.Fatalf("组装 MCP Apps 卡片失败: %v", err)
	}
	s.apps = apps
	// 监控采集、文件与任务管理器始终构建：WebUI 的 REST 接口依赖它们，关闭的只是 MCP 暴露面。
	on := opts.DisabledTools.Enabled
	if on(toolgroups.Hosts) {
		s.registerHosts()
	}
	if on(toolgroups.Exec) {
		s.registerExec(s.Exec)
	}
	if on(toolgroups.Jobs) {
		s.registerJobs(s.Jobs)
	}
	if on(toolgroups.Files) {
		s.registerFiles(s.Files)
		s.registerUpload()
	}
	if on(toolgroups.Search) {
		s.registerSearch(searchx.New(pool, s.Files.Clients, opts.SearchHelper))
	}
	if on(toolgroups.Scripts) {
		s.registerScripts()
	}
	if on(toolgroups.Image) {
		s.registerImage(s.Files)
	}
	if on(toolgroups.Monitor) {
		s.registerMonitor(s.Monitor)
	}
	if on(toolgroups.Fanout) {
		s.registerFanout()
	}
	s.apps.registerResources(s.MCP)
	s.installTokenDenylist()
	if names := opts.DisabledTools.Names(); len(names) > 0 {
		log.Printf("已禁用 MCP 工具组: %s", strings.Join(names, ","))
	}
	s.Monitor.Start(context.Background())
	s.Jobs.StartMaintenance(context.Background())
	return s
}

// serverInfo 组装 initialize 回给客户端的 serverInfo。
//
// 图标走 spec 2025-11-25 起的 Implementation.icons。选 PNG 不是因为 SVG 不合规——服务器发 SVG
// 完全合法——而是互操作性：规范只要求「支持渲染图标的客户端」必须认 image/png 和 image/jpeg，
// SVG 与 WebP 仅为 SHOULD，且 SVG 可内嵌可执行脚本，客户端有理由拒绝渲染。
//
// src 要求是绝对 URI，而 initialize 时拿不到 http.Request，无法像 OAuth 元数据那样按请求推导；
// 因此未配置 ONESSH_PUBLIC_URL 时宁可不发图标，也不发一个客户端解析不了的相对路径。
// 该地址与 /mcp 同源，满足规范「图标 URL 应来自同域或可信域」的建议。
func serverInfo(publicURL string) *mcp.Implementation {
	info := &mcp.Implementation{Name: "OneSSH", Version: "dev"}
	if publicURL != "" {
		info.Icons = []mcp.Icon{{
			Source:   publicURL + "/logo.png",
			MIMEType: "image/png",
			Sizes:    []string{"256x256"},
		}}
	}
	return info
}

func newProtocolServer(publicURL, instructions string) *mcp.Server {
	return mcp.NewServer(serverInfo(publicURL), &mcp.ServerOptions{Instructions: instructions})
}

func (s *Server) Close() {
	s.Monitor.Stop()
	s.Jobs.StopMaintenance()
	s.Files.Clients.Close()
}

type Empty struct{}

func errorResult(message string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: message}}, IsError: true}
}

// register 注册工具，并统一校验入参里出现的主机是否在当前令牌的执行范围内。
//
// 各 handler 里那句 AuthorizedHost 仍然保留（纵深），但即使将来有人漏写，
// 这里也会拦住——把「漏一次校验就完整越权」从纪律问题变成结构问题。
//
// 配置管理类工具（要维护全部目标）用 registerGlobal 注册：放宽的执行范围必须
// 在注册处显式写出来，才看得见、审得到。
func register[In, Out any](s *Server, tool *mcp.Tool, handler mcp.ToolHandlerFor[In, Out]) {
	registerTool(s, tool, handler, true)
}

// registerGlobal 注册不受执行范围约束的工具，仅用于主机/密钥这类全局配置管理。
func registerGlobal[In, Out any](s *Server, tool *mcp.Tool, handler mcp.ToolHandlerFor[In, Out]) {
	registerTool(s, tool, handler, false)
}

func registerTool[In, Out any](s *Server, tool *mcp.Tool, handler mcp.ToolHandlerFor[In, Out], scoped bool) {
	if !scoped {
		s.globalTools = append(s.globalTools, tool.Name)
	}
	s.apps.decorate(tool)
	mcp.AddTool(s.MCP, tool, func(ctx context.Context, req *mcp.CallToolRequest, in In) (result *mcp.CallToolResult, out Out, err error) {
		started := time.Now()
		if scoped {
			if scopeErr := requireHostScope(ctx, in); scopeErr != nil {
				// 仍然走下面的审计：被拒的调用要留痕，否则越权尝试反而是唯一没有记录的。
				result = errorResult(scopeErr.Error())
			} else {
				result, out, err = handler(ctx, req, in)
			}
		} else {
			result, out, err = handler(ctx, req, in)
		}
		ok := err == nil && (result == nil || !result.IsError)
		var exitCode *int64
		if outcome, found := any(out).(auditOutcome); found && ok {
			ok, exitCode = outcome.auditOutcome()
		}
		params := redactedJSON(in)
		host := hostOf(in)
		p, _ := FromContext(ctx)
		a := store.Audit{Ts: store.NowAudit(), Tool: tool.Name, ParamsJSON: params, OK: ok, DurationMS: time.Since(started).Milliseconds()}
		if p.Token.ID != 0 {
			a.TokenID = sql.NullInt64{Int64: p.Token.ID, Valid: true}
			a.TokenName = sql.NullString{String: p.Token.Name, Valid: true}
		}
		if host != "" {
			a.Host = sql.NullString{String: host, Valid: true}
		}
		if exitCode != nil {
			a.ExitCode = sql.NullInt64{Int64: *exitCode, Valid: true}
		}
		if linked, found := any(out).(auditCommandRuns); found {
			a.RunIDs = linked.auditCommandRunIDs()
		}
		if raw, e := json.Marshal(out); e == nil {
			a.BytesOut = int64(len(raw))
		}
		_ = s.Store.AddAudit(context.Background(), a)
		event := map[string]any{"tool": tool.Name, "host": host, "ok": ok, "duration_ms": a.DurationMS}
		if summary := callSummary(in); summary != "" {
			event["summary"] = summary
		}
		s.Events.Publish("tool_call", event)
		return
	})
}

type auditOutcome interface {
	auditOutcome() (ok bool, exitCode *int64)
}

type auditCommandRuns interface {
	auditCommandRunIDs() []string
}

func redactedJSON(v any) string {
	var raw any
	b, _ := json.Marshal(v)
	_ = json.Unmarshal(b, &raw)
	redact(raw)
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(raw)
	return string(bytes.TrimSuffix(out.Bytes(), []byte("\n")))
}
func redact(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			switch k {
			case "password":
				x[k] = "<redacted>"
			// stdin 是数据通道，承载脚本、证书、私钥；与正文一样只记长度，
			// 不让 4MiB 的正文以明文落进持久审计表。
			case "content", "edits", "stdin":
				b, _ := json.Marshal(val)
				x[k] = fmt.Sprintf("<len=%d>", len(b))
			// 环境变量、会话变量、脚本参数的值是凭证的常见落点（README 也提醒过）。
			// 键保留：审计要能回答「动了哪些维度」，但值不必留在库里。
			// command 故意不脱敏：命令记录的全部意义就是回答「到底跑了什么」，
			// 把命令打成 <redacted> 等于把审计做废；内联凭证靠调用方自律，README 已写明。
			case "env", "set", "params":
				if values, ok := val.(map[string]any); ok {
					for key := range values {
						values[key] = "<redacted>"
					}
					continue
				}
				b, _ := json.Marshal(val)
				x[k] = fmt.Sprintf("<len=%d>", len(b))
			default:
				redact(val)
			}
		}
	case []any:
		for _, v := range x {
			redact(v)
		}
	}
}

// hostRefTags 是「这个字段指向一台已存在的主机」的 json 标签白名单。
// 不含 jump_host：那是配置值，由 hostmanager 自己校验，不代表要执行的目标。
var hostRefTags = map[string]bool{"host": true, "src_host": true, "dst_host": true}

// requireHostScope 校验入参里所有主机引用都在当前令牌的执行范围内。
//
// 用反射按 json 标签取字段，而不是要求每个 handler 自己记得调用：漏写一次就是
// 完整越权（host_test 就是这么漏的）。单主机字段是 string，exec_many 用的是
// []string 的 hosts，两者都覆盖。
func requireHostScope(ctx context.Context, in any) error {
	for _, name := range hostRefs(in) {
		if _, err := AuthorizedHost(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

// hostRefs 取出入参里所有需要校验的主机名。
func hostRefs(in any) []string {
	value := reflect.Indirect(reflect.ValueOf(in))
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return nil
	}
	typ := value.Type()
	var names []string
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		tag := strings.Split(field.Tag.Get("json"), ",")[0]
		switch {
		case hostRefTags[tag] && field.Type.Kind() == reflect.String:
			if name := strings.TrimSpace(value.Field(i).String()); name != "" {
				names = append(names, name)
			}
		case tag == "hosts" && field.Type.Kind() == reflect.Slice && field.Type.Elem().Kind() == reflect.String:
			for _, item := range value.Field(i).Interface().([]string) {
				if name := strings.TrimSpace(item); name != "" {
					names = append(names, name)
				}
			}
		}
	}
	return names
}

func hostOf(v any) string {
	rv := reflect.Indirect(reflect.ValueOf(v))
	if rv.IsValid() && rv.Kind() == reflect.Struct {
		for _, name := range []string{"Host", "Name"} {
			f := rv.FieldByName(name)
			if f.IsValid() && f.Kind() == reflect.String && f.String() != "" {
				return f.String()
			}
		}
	}
	return ""
}

// callSummary 从工具入参抽出活动流上一眼能看懂的摘要。优先 command，其次 path / 搜索式 / 传输路径。
// 实时事件只带这段短文本，完整参数仍在审计的 params_json 里。
func callSummary(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	var raw any
	if err = json.Unmarshal(b, &raw); err != nil {
		return ""
	}
	return truncateSummary(summarizeParams(raw))
}

func summarizeParams(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	if command := stringField(m, "command"); command != "" {
		return command
	}
	path := stringField(m, "path")
	pattern := stringField(m, "pattern")
	if path != "" && pattern != "" {
		return pattern + "  " + path
	}
	if path != "" {
		return path
	}
	src := stringField(m, "src_path")
	dst := stringField(m, "dst_path")
	if src != "" && dst != "" {
		return src + " → " + dst
	}
	if src != "" {
		return src
	}
	for _, key := range []string{"query", "pattern", "job_id", "artifact_id"} {
		if value := stringField(m, key); value != "" {
			return value
		}
	}
	return ""
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

func truncateSummary(s string) string {
	const max = 240
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "…"
}
