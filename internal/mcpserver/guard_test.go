package mcpserver

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"onessh/internal/store"
)

// job_start 的命令会被包进 sh -c 再交给 execx，Run 看到的是包装脚本，
// 所以工具层对原始命令单独查一次。这条验证那次检查确实在。
func TestJobStartBlocksDestructiveCommand(t *testing.T) {
	newServer := func(t *testing.T, allow bool) (*mcp.ClientSession, context.CancelFunc) {
		t.Helper()
		server, st, _ := newTestServerDeps(t, Options{AllowDestructive: allow})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		// 指向一个不会有人监听的端口：护栏放行时会走到建连并立刻被拒，不会真的执行。
		host, err := st.CreateHost(ctx, store.Host{Name: "web", Addr: "127.0.0.1", Port: 65000, Username: "root", AuthType: "password"})
		if err != nil {
			t.Fatal(err)
		}
		principal := Principal{Token: store.Token{ID: 1, Name: "agent"}, Hosts: map[string]store.Host{"web": host}, Store: st}
		server.MCP.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				return next(context.WithValue(ctx, principalKey{}, principal), method, req)
			}
		})
		return connectClient(t, ctx, server), cancel
	}

	call := func(t *testing.T, session *mcp.ClientSession, ctx context.Context) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "job_start", Arguments: map[string]any{
			"host":    "web",
			"command": "rm -rf /tmp/x",
		}})
		if err != nil {
			t.Fatalf("调用失败: %v", err)
		}
		return result
	}

	session, cancel := newServer(t, false)
	defer cancel()
	result := call(t, session, context.Background())
	if !result.IsError || !strings.Contains(textOf(result), "破坏性") {
		t.Fatalf("默认应拦截破坏性命令: %+v", result.Content)
	}

	// 放开护栏后不该再由护栏拒绝（会因为连不上而失败，错误内容不同）
	allowed, cancel2 := newServer(t, true)
	defer cancel2()
	result = call(t, allowed, context.Background())
	if result.IsError && strings.Contains(textOf(result), "破坏性") {
		t.Fatalf("放开后仍被护栏拦截: %s", textOf(result))
	}
}

// 限时放行条生效时，job_start 的原始命令检查与后续 execx.Run 检查都应放行；
// 放行条只覆盖指定令牌、主机与动词，换主机或换动词仍然拦截。
func TestJobStartHonorsDestructiveGrant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, st, _ := newTestServerDeps(t, Options{})
	host, err := st.CreateHost(ctx, store.Host{Name: "web", Addr: "127.0.0.1", Port: 65000, Username: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := st.CreateHost(ctx, store.Host{Name: "other", Addr: "127.0.0.1", Port: 65000, Username: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{Token: store.Token{ID: 1, Name: "agent"}, Hosts: map[string]store.Host{"web": host, "other": other}, Store: st}
	server.MCP.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			return next(context.WithValue(ctx, principalKey{}, principal), method, req)
		}
	})
	session := connectClient(t, ctx, server)

	if _, err := st.CreateDestructiveGrant(ctx, 1, host.ID, []string{"rm"}, "测试放行", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	call := func(t *testing.T, hostName, command string) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "job_start", Arguments: map[string]any{
			"host":    hostName,
			"command": command,
		}})
		if err != nil {
			t.Fatalf("调用失败: %v", err)
		}
		return result
	}

	// 放行 rm 后不该再被护栏拒绝：目标端口没人监听，错误来自建连而不是护栏
	result := call(t, "web", "rm -rf /tmp/x")
	if result.IsError && strings.Contains(textOf(result), "破坏性") {
		t.Fatalf("已签发放行条仍被拦截: %s", textOf(result))
	}
	// 未放行的动词仍然拦截
	result = call(t, "web", "dd if=/dev/zero of=/dev/sda")
	if !result.IsError || !strings.Contains(textOf(result), "破坏性") {
		t.Fatalf("未放行的动词应被拦截: %+v", result.Content)
	}
	// 放行条不跨主机
	result = call(t, "other", "rm -rf /tmp/x")
	if !result.IsError || !strings.Contains(textOf(result), "破坏性") {
		t.Fatalf("换主机仍应拦截: %+v", result.Content)
	}
}

// 被拦截的调用应自动生成待审批单；批准后签发对应时长的放行条，重新发起即可通过护栏。
func TestDestructiveApprovalFlow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, st, _ := newTestServerDeps(t, Options{})
	host, err := st.CreateHost(ctx, store.Host{Name: "web", Addr: "127.0.0.1", Port: 65000, Username: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{Token: store.Token{ID: 1, Name: "agent"}, Hosts: map[string]store.Host{"web": host}, Store: st}
	server.MCP.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			return next(context.WithValue(ctx, principalKey{}, principal), method, req)
		}
	})
	session := connectClient(t, ctx, server)
	call := func(command string) *mcp.CallToolResult {
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "job_start", Arguments: map[string]any{
			"host":    "web",
			"command": command,
		}})
		if err != nil {
			t.Fatalf("调用失败: %v", err)
		}
		return result
	}

	result := call("rm -rf /tmp/x && shutdown -h now")
	if !result.IsError || !strings.Contains(textOf(result), "审批单") {
		t.Fatalf("拦截应生成审批单并返回编号: %+v", result.Content)
	}
	pending, err := st.ListPendingDestructiveApprovals(ctx, time.Now().Unix())
	if err != nil || len(pending) != 1 {
		t.Fatalf("应生成 1 条待审批单: %+v %v", pending, err)
	}
	if len(pending[0].Verbs) != 2 || pending[0].Tool != "job_start" {
		t.Fatalf("审批单应记录全部动词与工具: %+v", pending[0])
	}
	if _, _, err := st.ApproveDestructiveApproval(ctx, pending[0].ID, 30, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	// 批准后重新发起：不再被护栏拦截（端口没人监听，错误来自建连）
	result = call("rm -rf /tmp/x && shutdown -h now")
	if result.IsError && strings.Contains(textOf(result), "破坏性") {
		t.Fatalf("批准后仍被护栏拦截: %s", textOf(result))
	}
}
