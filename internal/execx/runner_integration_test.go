//go:build integration

package execx_test

import (
	"bytes"
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"onessh/internal/cryptox"
	"onessh/internal/execx"
	"onessh/internal/sshpool"
	"onessh/internal/store"
)

// openSSH 连到 e2e/docker-compose.test.yml 起的 sshd（127.0.0.1:2222）。
func openSSH(t *testing.T) (*execx.Runner, *sshpool.Pool) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := cryptox.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := box.Seal([]byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.CreateHost(ctx, store.Host{Name: "ssh", Addr: "127.0.0.1", Port: 2222, Username: "test", AuthType: "password", PasswordEnc: enc, MonitorEnabled: true, KeyID: sql.NullInt64{}}); err != nil {
		t.Fatal(err)
	}
	pool := sshpool.New(st, box)
	t.Cleanup(pool.Close)
	return execx.New(dir, execx.CommandPolicy{}), pool
}

// stdin 走 SSH 数据通道的语义必须与「拼进 command」不同：脚本里的 $ 与引号由远端解释，
// 二进制也不会被 shell 的文本处理破坏。
func TestStdinFeedsScriptAndRawBytes(t *testing.T) {
	ctx := context.Background()
	runner, pool := openSSH(t)
	client, err := pool.Get(ctx, "ssh")
	if err != nil {
		t.Fatal(err)
	}
	options := func(stdin []byte) execx.Options {
		return execx.Options{Stdin: stdin, Timeout: 15 * time.Second, MaxLines: 50}
	}

	home, err := runner.Run(ctx, client, `printf %s "$HOME"`, "~", nil, options(nil))
	if err != nil {
		t.Fatal(err)
	}
	homePath := strings.TrimSpace(home.Stdout)

	// 脚本里的 "$HOME" 必须由远端展开；若被工具侧或本地 shell 抢先展开，结果就不再是远端家目录。
	script := "printf 'a b\\n'\nprintf 'H=%s\\n' \"$HOME\"\nprintf '%s\\n' \"$1\"\n"
	res, err := runner.Run(ctx, client, `bash -s -- "hello world"`, "~", nil, options([]byte(script)))
	if err != nil {
		t.Fatalf("执行脚本失败: %v (%s)", err, res.Stderr)
	}
	if res.ExitCode != 0 {
		t.Fatalf("退出码 = %d, stderr=%s", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "a b") || !strings.Contains(res.Stdout, "H="+homePath) {
		t.Fatalf("脚本输出不符: %q（期望包含 H=%s）", res.Stdout, homePath)
	}
	// 位置参数里的空格在 command 字符串里已加引号，这里确认它作为一个参数到达
	if !strings.Contains(res.Stdout, "hello world") {
		t.Fatalf("位置参数没有完整送达: %q", res.Stdout)
	}

	// 含 NUL 与 0xff 的二进制经 stdin 落盘：文本拼接做不到这一点
	payload := []byte{0x00, 0x01, 0x02, 0xff, 0x0a}
	target := homePath + "/onessh-stdin-test.bin"
	if _, err = runner.Run(ctx, client, "cat > "+target, "~", nil, options(payload)); err != nil {
		t.Fatal(err)
	}
	size, err := runner.Run(ctx, client, "wc -c < "+target+" && rm -f "+target, "~", nil, options(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(size.Stdout); got != "5" {
		t.Fatalf("落盘字节数 = %q，期望 5", got)
	}
}
