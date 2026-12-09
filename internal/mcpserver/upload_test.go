package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"onessh/internal/store"
	"onessh/internal/toolgroups"
)

func TestUploadTicketURLAndTicketFormat(t *testing.T) {
	withURL := &Server{publicURL: "https://gw.example"}
	if got := withURL.ticketURL(context.Background(), "ut_abc"); got != "https://gw.example/upload/ut_abc" {
		t.Fatalf("带来源地址的票据 URL = %q", got)
	}
	// 未配置 ONESSH_PUBLIC_URL 时只能给相对路径，不能编造主机名。
	noURL := &Server{}
	if got := noURL.ticketURL(context.Background(), "ut_abc"); got != "/upload/ut_abc" {
		t.Fatalf("无来源地址的票据 URL = %q", got)
	}
	raw, err := newUploadTicket()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(raw, "ut_") || len(raw) < 20 {
		t.Fatalf("票据格式异常: %q", raw)
	}
	if another, err := newUploadTicket(); err != nil || another == raw {
		t.Fatalf("两次签发的票据不应相同: %q / %q (%v)", raw, another, err)
	}
}

// 提示词必须与 tools/list 对齐：files 组关掉时，大文件上传那一段也要一起消失，
// 否则模型会去调一个不存在的工具。
func TestUploadInstructionsFollowGroupToggle(t *testing.T) {
	enabled := serverInstructions(nil)
	if !strings.Contains(enabled, "upload_ticket") || !strings.Contains(enabled, "【大文件上传】") {
		t.Fatal("files 组启用时提示词应包含大文件上传说明")
	}
	disabled := serverInstructions(toolgroups.Disabled{toolgroups.Files: true})
	if strings.Contains(disabled, "upload_ticket") || strings.Contains(disabled, "【大文件上传】") {
		t.Fatal("files 组禁用时提示词不应再提上传票据")
	}
}

// 未配置 ONESSH_PUBLIC_URL 的部署不该把相对路径丢给 Agent：票据 URL 应回落到
// 这次 MCP 请求自己的来源地址，否则 Agent 拿到 /upload/ut_… 根本拼不出可执行命令。
func TestUploadTicketFallsBackToRequestOrigin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	server, st, _ := newTestServerDeps(t, Options{})
	const raw = "secret-origin"
	if _, err := st.CreateToken(ctx, store.TokenCreate{Name: "agent", Hash: store.TokenHash(raw), AllHosts: true, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateHost(ctx, store.Host{Name: "web", Addr: "127.0.0.1", Port: 22, Username: "u", AuthType: "password"}); err != nil {
		t.Fatal(err)
	}
	resolve := func(*http.Request) (string, string) { return "", "" }
	httpServer := httptest.NewServer(Handler(st, server, resolve))
	t.Cleanup(httpServer.Close)
	client := mcp.NewClient(&mcp.Implementation{Name: "origin-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   httpServer.URL,
		HTTPClient: &http.Client{Transport: bearerTransport{token: raw}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "upload_ticket", Arguments: map[string]any{"host": "web"}})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("工具报错: %s", toolText(result))
	}
	encoded, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var out UploadTicketOutput
	if err = json.Unmarshal(encoded, &out); err != nil {
		t.Fatal(err)
	}
	if want := httpServer.URL + "/upload/"; !strings.HasPrefix(out.URL, want) {
		t.Fatalf("票据 URL = %q，期望以 %q 开头", out.URL, want)
	}
}
