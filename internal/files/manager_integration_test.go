//go:build integration

package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"onessh/internal/cryptox"
	"onessh/internal/execx"
	"onessh/internal/sshpool"
	"onessh/internal/store"
)

// openRealManager 连到 e2e/docker-compose.test.yml 起的 sshd（127.0.0.1:2222），
// 两个用例共用建连与清理，避免各自维护一份容易漂移的初始化。
func openRealManager(t *testing.T) *Manager {
	t.Helper()
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := cryptox.New(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := box.Seal([]byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.CreateHost(ctx, store.Host{Name: "ssh", Addr: "127.0.0.1", Port: 2222, Username: "test", AuthType: "password", PasswordEnc: enc, MonitorEnabled: true, KeyID: sql.NullInt64{}})
	if err != nil {
		t.Fatal(err)
	}
	pool := sshpool.New(st, box)
	t.Cleanup(pool.Close)
	m := New(pool, execx.New(data, execx.CommandPolicy{}))
	t.Cleanup(m.Clients.Close)
	return m
}

func TestRealSFTPWriteEditReadTransfer(t *testing.T) {
	ctx := context.Background()
	m := openRealManager(t)
	wr, err := m.Write(ctx, "ssh", "~/onessh-file-test/a.txt", []byte("one\ntwo\n"), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	edited, err := m.Edit(ctx, "ssh", "~/onessh-file-test/a.txt", []Edit{{OldText: "two", NewText: "second"}}, wr.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(edited.Diff, "+second") {
		t.Fatalf("diff %q", edited.Diff)
	}
	got, err := m.Read(ctx, "ssh", "~/onessh-file-test/a.txt", 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Content, "2:second") {
		t.Fatalf("内容 %q", got.Content)
	}
	if _, err = m.Edit(ctx, "ssh", "~/onessh-file-test/a.txt", []Edit{{OldText: "one", NewText: "1"}}, "bad"); err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("未检测冲突: %v", err)
	}
	tr, err := m.Transfer(ctx, "ssh", "~/onessh-file-test/a.txt", "ssh", "~/onessh-file-test/b.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.Verified || tr.SourceSHA256 != tr.DestinationSHA256 {
		t.Fatalf("传输校验 %+v", tr)
	}
}

// 编辑脚本后执行位必须还在（改之前固定写回 0644，./backup.sh 会 permission denied）；
// Append 必须追加而不是覆盖，且不动已存在文件的权限。
func TestRealSFTPEditKeepsModeAndAppend(t *testing.T) {
	ctx := context.Background()
	m := openRealManager(t)
	path := "~/onessh-file-test/backup.sh"

	if _, err := m.Write(ctx, "ssh", path, []byte("#!/bin/bash\necho one\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if mode, err := m.fileMode(ctx, "ssh", path); err != nil || mode != 0o755 {
		t.Fatalf("写入后 mode = %o，期望 0755", mode)
	}
	if _, err := m.Edit(ctx, "ssh", path, []Edit{{OldText: "one", NewText: "two"}}, ""); err != nil {
		t.Fatal(err)
	}
	if mode, err := m.fileMode(ctx, "ssh", path); err != nil || mode != 0o755 {
		t.Fatalf("编辑后 mode = %o，执行位被改掉了", mode)
	}

	appended, err := m.Append(ctx, "ssh", path, []byte("echo three\n"), 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if !appended.Appended || appended.Created {
		t.Fatalf("追加结果异常: %+v", appended)
	}
	got, err := m.Read(ctx, "ssh", path, 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Content, "two") || !strings.Contains(got.Content, "three") {
		t.Fatalf("追加后内容不完整: %q", got.Content)
	}
	if mode, err := m.fileMode(ctx, "ssh", path); err != nil || mode != 0o755 {
		t.Fatalf("追加改了已存在文件权限: %o", mode)
	}

	// 文件名带时间戳：集成测试会被重复执行，上一轮留下的同名文件会让「新建」判断失效
	fresh := fmt.Sprintf("~/onessh-file-test/new-%d.sh", time.Now().UnixNano())
	created, err := m.Append(ctx, "ssh", fresh, []byte("x\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if !created.Created {
		t.Fatalf("新建追加应标记 created: %+v", created)
	}
	if mode, err := m.fileMode(ctx, "ssh", fresh); err != nil || mode != 0o600 {
		t.Fatalf("新建文件 mode = %o，期望 0600", mode)
	}
}

// WriteStream 是上传大文件走的路径：内容从 reader 流式落到远端，不经过内存整块缓冲。
// 这里校验字节数、摘要与改写后的权限，确保它和 Write 的原子语义一致。
func TestRealSFTPWriteStream(t *testing.T) {
	ctx := context.Background()
	m := openRealManager(t)
	// 内容带 0 字节，避免被误当成文本处理；大小越过 4MiB 的 MCP 参数上限。
	payload := make([]byte, 5<<20)
	for i := range payload {
		payload[i] = byte(i * 7 % 251)
	}
	target := fmt.Sprintf("~/onessh-file-test/stream-%d.bin", time.Now().UnixNano())
	wr, err := m.WriteStream(ctx, "ssh", target, bytes.NewReader(payload), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if wr.Bytes != int64(len(payload)) || wr.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("写入结果 %+v，期望 %d 字节", wr, len(payload))
	}
	if mode, err := m.fileMode(ctx, "ssh", target); err != nil || mode != 0o600 {
		t.Fatalf("流式写入 mode = %o，期望 0600", mode)
	}
	got, err := m.RawRead(ctx, "ssh", target, int64(len(payload))+1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("流式写入内容与源数据不一致")
	}
	// 覆盖同名文件仍然走临时文件 + rename：旧内容不能残留。
	second := []byte("short")
	wr, err = m.WriteStream(ctx, "ssh", target, bytes.NewReader(second), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if wr.Bytes != int64(len(second)) {
		t.Fatalf("覆盖写入 %+v", wr)
	}
	got, err = m.RawRead(ctx, "ssh", target, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, second) {
		t.Fatalf("覆盖后残留旧内容: %q", got)
	}
}
