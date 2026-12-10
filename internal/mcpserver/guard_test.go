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
