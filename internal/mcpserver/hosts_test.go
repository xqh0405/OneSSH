package mcpserver

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"onessh/internal/cryptox"
	"onessh/internal/sshpool"
	"onessh/internal/store"
)

func TestHostsListReturnsTagsForAuthorizedHosts(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err = st.CreateHost(ctx, store.Host{
		Name: "web-01", Addr: "10.0.0.1", Port: 22, Username: "root", AuthType: "password",
		Tags: []string{"prod", "web"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = st.CreateHost(ctx, store.Host{
		Name: "db-01", Addr: "10.0.0.2", Port: 22, Username: "root", AuthType: "password",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = st.CreateToken(ctx, store.TokenCreate{Name: "agent", Hash: store.TokenHash("secret"), AllHosts: true}); err != nil {
		t.Fatal(err)
	}

	_, hosts, err := st.FindTokenForResource(ctx, store.TokenHash("secret"), "")
	if err != nil {
		t.Fatal(err)
	}
	allowed := make(map[string]store.Host, len(hosts))
	for _, host := range hosts {
		allowed[host.Name] = host
	}

	box, err := cryptox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pool := sshpool.New(st, box)
	defer pool.Close()
	server := &Server{Pool: pool}
	_, out, err := server.hostsList(context.WithValue(ctx, principalKey{}, Principal{Hosts: allowed, Store: st}), nil, Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Hosts) != 2 {
		t.Fatalf("主机数量 = %d", len(out.Hosts))
	}

	got := map[string]HostItem{}
	for _, item := range out.Hosts {
		got[item.Name] = item
	}
	if !reflect.DeepEqual(got["web-01"].Tags, []string{"prod", "web"}) {
		t.Fatalf("带标签主机 tags = %#v", got["web-01"].Tags)
	}
	if got["db-01"].Tags == nil || len(got["db-01"].Tags) != 0 {
		t.Fatalf("无标签主机 tags = %#v，期望空数组", got["db-01"].Tags)
	}
}

// hosts_list 的 tags 是加法契约：无标签必须序列化成 []，不能是 null，否则严格 schema 的客户端会解析失败。
// Principal.Hosts 由调用方构造，这里直接注入 Tags 为 nil 的主机，覆盖 store 路径无法触达的分支。
func TestHostsListSerializesMissingTagsAsEmptyArray(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := cryptox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pool := sshpool.New(st, box)
	defer pool.Close()
	server := &Server{Pool: pool}
	ctx := context.WithValue(context.Background(), principalKey{}, Principal{
		Hosts: map[string]store.Host{"legacy": {Name: "legacy", Addr: "10.0.0.9", Port: 22, Username: "root", Tags: nil}},
		Store: st,
	})
	_, out, err := server.hostsList(ctx, nil, Empty{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"tags":[]`) {
		t.Fatalf("无标签主机序列化结果 = %s，期望 \"tags\":[]", raw)
	}
}

// 这条测试是 SA-08 的核心：注册一个**故意不做任何授权检查**的工具，
// 证明「handler 忘了写 AuthorizedHost」不再是越权。
func TestRegisterEnforcesHostScopeBeforeHandler(t *testing.T) {
	server, st, _ := newTestServerDeps(t, Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	allowed, err := st.CreateHost(ctx, store.Host{Name: "allowed", Addr: "127.0.0.1", Port: 22, Username: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.CreateHost(ctx, store.Host{Name: "denied", Addr: "127.0.0.2", Port: 22, Username: "root", AuthType: "password"}); err != nil {
		t.Fatal(err)
	}
	principal := Principal{
		Token: store.Token{ID: 1, Name: "scoped-agent"},
		Hosts: map[string]store.Host{"allowed": allowed},
		Store: st,
	}
	server.MCP.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			return next(context.WithValue(ctx, principalKey{}, principal), method, req)
		}
	})

	// 与真实工具一致用 omitempty：SDK 会把没有 omitempty 的字段算成必填。
	type probeInput struct {
		Host  string   `json:"host,omitempty"`
		Src   string   `json:"src_host,omitempty"`
		Dst   string   `json:"dst_host,omitempty"`
		Hosts []string `json:"hosts,omitempty"`
	}
	register[probeInput, Empty](server, &mcp.Tool{Name: "probe"}, func(context.Context, *mcp.CallToolRequest, probeInput) (*mcp.CallToolResult, Empty, error) {
		// 故意不校验：安全性完全依赖注册层的统一检查
		return nil, Empty{}, nil
	})
	session := connectClient(t, ctx, server)

	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "probe", Arguments: args})
		if err != nil {
			t.Fatalf("调用失败: %v", err)
		}
		return result
	}
	if result := call(map[string]any{"host": "allowed"}); result.IsError {
		t.Fatalf("授权主机被误拒: %s", textOf(result))
	}
	for _, test := range []struct {
		name string
		args map[string]any
	}{
		{name: "host 字段", args: map[string]any{"host": "denied"}},
		{name: "src_host 字段", args: map[string]any{"src_host": "denied"}},
		{name: "dst_host 字段", args: map[string]any{"dst_host": "denied"}},
		{name: "hosts 数组里的单个越权项", args: map[string]any{"hosts": []string{"allowed", "denied"}}},
		{name: "不存在的主机", args: map[string]any{"host": "nope"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := call(test.args)
			if !result.IsError {
				t.Fatal("越权主机未被拦下")
			}
			if text := textOf(result); !strings.Contains(text, "not authorized") && !strings.Contains(text, "unknown host") {
				t.Fatalf("拒绝理由异常: %s", text)
			}
		})
	}
}

// host_test 会在目标机上执行 uptime，属于「使用」而不是「配置」：
// manage_hosts 只扩大配置面，不能靠它去测令牌执行范围外的主机。
func TestHostTestRequiresExecutionScope(t *testing.T) {
	server, st, _ := newTestServerDeps(t, Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	allowed, err := st.CreateHost(ctx, store.Host{Name: "allowed", Addr: "127.0.0.1", Port: 22, Username: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	// 指向 127.0.0.2 的 denied 主机：真去连会超时，所以断言必须发生在建连之前。
	if _, err = st.CreateHost(ctx, store.Host{Name: "denied", Addr: "127.0.0.2", Port: 64999, Username: "root", AuthType: "password"}); err != nil {
		t.Fatal(err)
	}
	principal := Principal{
		Token: store.Token{ID: 2, Name: "admin-agent", ManageHosts: true},
		Hosts: map[string]store.Host{"allowed": allowed},
		Store: st,
	}
	server.MCP.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			return next(context.WithValue(ctx, principalKey{}, principal), method, req)
		}
	})
	session := connectClient(t, ctx, server)
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "host_test", Arguments: map[string]any{"host": "denied"}})
	if err != nil {
		t.Fatalf("调用失败: %v", err)
	}
	if !result.IsError || !strings.Contains(textOf(result), "not authorized") {
		t.Fatalf("manage_hosts 不应绕过执行范围: %+v", result.Content)
	}
}

// 绊线：允许绕过执行范围校验的工具只能是「主机配置管理」这四个。
// 谁把执行类工具改成 registerGlobal，这条会立刻红——放宽授权必须是有意识的一步。
func TestOnlyConfigToolsBypassHostScope(t *testing.T) {
	server := newTestServer(t, Options{})
	got := append([]string(nil), server.globalTools...)
	sort.Strings(got)
	want := []string{"host_create", "host_delete", "host_reset_fingerprint", "host_update"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("放宽执行范围校验的工具 = %v，期望 %v", got, want)
	}
}
