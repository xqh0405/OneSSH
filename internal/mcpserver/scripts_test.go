package mcpserver

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestDecodeStdin(t *testing.T) {
	if got, err := decodeStdin("", ""); err != nil || got != nil {
		t.Fatalf("空输入应返回 nil, %v, %v", got, err)
	}
	if got, err := decodeStdin("echo 你好", ""); err != nil || string(got) != "echo 你好" {
		t.Fatalf("plain 解码错误: %q %v", got, err)
	}
	// 模型分行写 base64 很常见，解码前必须剔除换行与空白
	encoded := base64.StdEncoding.EncodeToString([]byte("#!/bin/bash\necho ok\n"))
	wrapped := encoded[:10] + "\n" + encoded[10:20] + " \n" + encoded[20:]
	got, err := decodeStdin(wrapped, "base64")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "#!/bin/bash\necho ok\n" {
		t.Fatalf("base64 解码错误: %q", got)
	}
	if _, err = decodeStdin("!!!!", "base64"); err == nil {
		t.Fatal("非法 base64 应报错")
	}
	if _, err = decodeStdin("x", "hex"); err == nil {
		t.Fatal("未知编码应报错")
	}
	oversized := strings.Repeat("a", maxStdin+1)
	if _, err = decodeStdin(oversized, "plain"); err == nil {
		t.Fatal("超过上限应报错")
	}
}

func TestRenderScript(t *testing.T) {
	body, err := renderScript("df -h {{mount}} && echo {{label}}", map[string]string{"mount": "/data", "label": "磁盘"})
	if err != nil {
		t.Fatal(err)
	}
	if body != "df -h /data && echo 磁盘" {
		t.Fatalf("替换结果 %q", body)
	}
	if body, err = renderScript("echo static", nil); err != nil || body != "echo static" {
		t.Fatalf("无占位应原样返回: %q %v", body, err)
	}
	// 缺参数必须报错并去重排序，而不是带着 {{x}} 跑出错误行为
	_, err = renderScript("echo {{b}} {{a}} {{a}}", map[string]string{})
	if err == nil {
		t.Fatal("缺参数应报错")
	}
	if !strings.Contains(err.Error(), "a、b") {
		t.Fatalf("错误信息应列出并排序缺失参数: %v", err)
	}
	// 参数值原样插入，不转义：脚本自己负责引号
	body, _ = renderScript("echo {{msg}}", map[string]string{"msg": "$HOME `x`"})
	if body != "echo $HOME `x`" {
		t.Fatalf("参数不应被转义: %q", body)
	}
}

func TestScriptInterpreter(t *testing.T) {
	cases := []struct {
		name    string
		content string
		expect  string
	}{
		{"无 shebang 默认 bash", "echo hi\n", "bash"},
		// 绝对路径必须原样保留：/opt/venv/bin/python3 变成 python3 就会在系统解释器上跑
		{"bash shebang", "#!/bin/bash\nset -e\n", "/bin/bash"},
		{"venv shebang 保留完整路径", "#!/opt/venv/bin/python3\nprint(1)\n", "/opt/venv/bin/python3"},
		{"env 形式取下一个词", "#!/usr/bin/env python3 -u\nprint(1)\n", "python3"},
		// env -S 是把多个参数拼成一条命令的写法，-S 不能当解释器
		{"env -S 跳过选项", "#!/usr/bin/env -S python3 -u\nprint(1)\n", "python3"},
	}
	for _, c := range cases {
		got, err := scriptInterpreter(c.content, "")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.expect {
			t.Fatalf("%s: 得到 %q，期望 %q", c.name, got, c.expect)
		}
	}
	if got, _ := scriptInterpreter("#!/bin/bash\n", "sh"); got != "sh" {
		t.Fatalf("显式解释器应优先，得到 %q", got)
	}
	if _, err := scriptInterpreter("echo", "bash -c"); err == nil {
		t.Fatal("含空格的解释器应被拒绝")
	}
}

func TestScriptCommand(t *testing.T) {
	if got := scriptCommand("bash", []string{"one", "two words"}); got != "bash -s -- 'one' 'two words'" {
		t.Fatalf("bash 命令 %q", got)
	}
	if got := scriptCommand("/usr/bin/python3", []string{"a"}); got != "/usr/bin/python3 - 'a'" {
		t.Fatalf("python 命令 %q", got)
	}
	// 位置参数必须转义，否则一个带分号的参数就能在远端追加命令
	if got := scriptCommand("bash", []string{"a; rm -rf /"}); !strings.Contains(got, `'a; rm -rf /'`) {
		t.Fatalf("参数未转义: %q", got)
	}
}

// 脚本库的四个管理工具不需要连远端主机，直接用 in-memory MCP 会话走一遍存取删。
func TestScriptToolsRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session := connectClient(t, ctx, newTestServer(t, Options{}))

	call := func(name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatalf("%s 调用失败: %v", name, err)
		}
		return result
	}

	if result := call("script_save", map[string]any{"name": "disk-usage", "content": "#!/bin/bash\ndf -h\n", "description": "检查挂载点"}); result.IsError {
		t.Fatalf("保存失败: %+v", result.Content)
	}
	// 非法名字应在工具层被挡住，而不是写进库
	if result := call("script_save", map[string]any{"name": "bad name", "content": "echo"}); !result.IsError {
		t.Fatal("非法脚本名应报错")
	}

	list := call("script_list", map[string]any{})
	if list.IsError || !strings.Contains(textOf(list), "disk-usage") {
		t.Fatalf("列表未包含脚本: %+v", list.Content)
	}

	got := call("script_get", map[string]any{"name": "disk-usage"})
	if got.IsError || !strings.Contains(textOf(got), "df -h") {
		t.Fatalf("读取正文失败: %+v", got.Content)
	}

	if result := call("script_delete", map[string]any{"name": "disk-usage"}); result.IsError {
		t.Fatalf("删除失败: %+v", result.Content)
	}
	if result := call("script_get", map[string]any{"name": "disk-usage"}); !result.IsError {
		t.Fatal("删除后仍能读到脚本")
	}
}

func textOf(result *mcp.CallToolResult) string {
	var b strings.Builder
	for _, content := range result.Content {
		if text, ok := content.(*mcp.TextContent); ok {
			b.WriteString(text.Text)
		}
	}
	return b.String()
}

// stdin 与 content 一样是数据通道：脚本、证书、私钥不能以明文落进持久审计。
func TestRedactHidesStdinBody(t *testing.T) {
	audited := redactedJSON(ExecInput{
		Host:    "ssh",
		Command: "bash -s",
		Stdin:   "#!/bin/bash\nSECRET_TOKEN=abc123\n",
	})
	if strings.Contains(audited, "SECRET_TOKEN") {
		t.Fatalf("审计参数泄漏了 stdin 正文: %s", audited)
	}
	if !strings.Contains(audited, "<len=") {
		t.Fatalf("stdin 应被记成长度摘要: %s", audited)
	}
	// command 本身仍要保留：命令记录就是要能回答「跑了什么」
	if !strings.Contains(audited, "bash -s") {
		t.Fatalf("command 不应被脱敏: %s", audited)
	}
}
