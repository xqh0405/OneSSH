//go:build integration

package mcpserver

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"onessh/internal/store"
)

// script_run 的端到端接线：脚本库里的正文经 {{参数}} 渲染后走 stdin 交给远端解释器。
// 这条链横跨 store、mcpserver 与 execx，任何一环接错（比如忘了传 Stdin）都会让脚本读到空。
func TestScriptRunExecutesStoredScriptWithParams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	server, st, box := newTestServerDeps(t, Options{})
	enc, err := box.Seal([]byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.CreateHost(ctx, store.Host{Name: "ssh", Addr: "127.0.0.1", Port: 2222, Username: "test", AuthType: "password", PasswordEnc: enc, MonitorEnabled: false, KeyID: sql.NullInt64{}})
	if err != nil {
		t.Fatal(err)
	}

	// 令牌与主机权限由 HTTP 层的 Bearer 中间件注入；in-memory 会话没有这一层，直接放进去。
	principal := Principal{Token: store.Token{Name: "it"}, Hosts: map[string]store.Host{host.Name: host}, Store: st}
	callCtx := context.WithValue(ctx, principalKey{}, principal)
	session := connectClient(t, callCtx, server)

	script := "#!/bin/bash\nprintf '{{greeting}}, %s!\\n' \"$1\"\n"
	if result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "script_save", Arguments: map[string]any{
		"name": "greet", "content": script, "description": "打印问候",
	}}); err != nil || result.IsError {
		t.Fatalf("保存脚本失败: %v %+v", err, result)
	}

	result, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: "script_run", Arguments: map[string]any{
		"host": "ssh", "name": "greet", "params": map[string]any{"greeting": "hi"}, "args": []any{"world"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("执行失败: %+v", result.Content)
	}
	text := textOf(result)
	if !strings.Contains(text, "hi, world!") {
		t.Fatalf("脚本输出不符: %s", text)
	}
	if !strings.Contains(text, `"exit_code":0`) {
		t.Fatalf("退出码非 0: %s", text)
	}

	// 缺参数必须在真正连远端之前就失败，不能带着 {{x}} 去跑
	missing, err := session.CallTool(callCtx, &mcp.CallToolParams{Name: "script_run", Arguments: map[string]any{
		"host": "ssh", "name": "greet",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !missing.IsError {
		t.Fatalf("缺参数应报错: %+v", missing.Content)
	}
}
