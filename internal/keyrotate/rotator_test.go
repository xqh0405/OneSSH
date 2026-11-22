package keyrotate

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"onessh/internal/cryptox"
	"onessh/internal/keygen"
	"onessh/internal/store"
)

type fakeFiles struct {
	content  map[string][]byte
	readErr  error
	writeErr error
}

func newFakeFiles() *fakeFiles { return &fakeFiles{content: map[string][]byte{}} }

func (f *fakeFiles) Read(_ context.Context, _ string, path string) ([]byte, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	data, ok := f.content[path]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeFiles) Write(_ context.Context, _ string, path string, data []byte, _ os.FileMode) error {
	if f.writeErr != nil {
		return f.writeErr
	}
	f.content[path] = append([]byte(nil), data...)
	return nil
}

func (f *fakeFiles) Chmod(context.Context, string, string, os.FileMode) error { return nil }

type fakeVerifier struct {
	err   error
	calls int
}

func (v *fakeVerifier) Verify(context.Context, string, string, ssh.Signer, string) error {
	v.calls++
	return v.err
}

type fakePool struct{ invalidated []string }

func (p *fakePool) Invalidate(name string) { p.invalidated = append(p.invalidated, name) }

type fixture struct {
	rotator  *Rotator
	store    *store.Store
	files    *fakeFiles
	verifier *fakeVerifier
	pool     *fakePool
	host     store.Host
	oldKey   store.Key
}

func newFixture(t *testing.T, authorizedKeys string) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("打开测试库: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	box, err := cryptox.New(make([]byte, 32))
	if err != nil {
		t.Fatalf("构造主密钥: %v", err)
	}
	oldPair, err := keygen.Ed25519("onessh:web-1")
	if err != nil {
		t.Fatalf("生成旧密钥: %v", err)
	}
	sealed, err := box.Seal(oldPair.PrivatePEM)
	if err != nil {
		t.Fatalf("加密旧密钥: %v", err)
	}
	oldKey, err := st.CreateKey(ctx, "old-key", sealed, oldPair.PublicKey)
	if err != nil {
		t.Fatalf("写入旧密钥: %v", err)
	}
	host, err := st.CreateHost(ctx, store.Host{
		Name: "web-1", Addr: "192.0.2.10", Port: 22, Username: "root", AuthType: "key",
		KeyID: sql.NullInt64{Int64: oldKey.ID, Valid: true}, MonitorEnabled: true,
	})
	if err != nil {
		t.Fatalf("写入主机: %v", err)
	}

	ff := newFakeFiles()
	if authorizedKeys != "" {
		ff.content[authorizedKeysPath] = []byte(authorizedKeys)
	}
	fv := &fakeVerifier{}
	fp := &fakePool{}
	return &fixture{
		rotator: &Rotator{
			Store: st, Box: box, Files: ff, Verifier: fv, Pool: fp,
			generate: keygen.Ed25519,
		},
		store: st, files: ff, verifier: fv, pool: fp, host: host, oldKey: oldKey,
	}
}

func TestRotateGeneratesKeyAndRemovesOld(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "")
	if _, err := f.rotator.Rotate(ctx, f.host.ID, Request{Generate: true}); err != nil {
		t.Fatalf("轮换失败: %v", err)
	}

	host, err := f.store.GetHost(ctx, f.host.ID)
	if err != nil {
		t.Fatalf("读主机: %v", err)
	}
	if host.KeyID.Int64 == f.oldKey.ID {
		t.Fatalf("主机密钥引用未切换")
	}
	keys, err := f.store.ListKeys(ctx)
	if err != nil {
		t.Fatalf("列密钥: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("密钥数量 = %d，期望旧钥 + 新钥共 2 把", len(keys))
	}
	content := string(f.files.content[authorizedKeysPath])
	newKey := keyByID(t, keys, host.KeyID.Int64)
	if !strings.Contains(content, strings.TrimSpace(newKey.PublicKey)) {
		t.Fatalf("authorized_keys 缺少新公钥: %q", content)
	}
	if strings.Contains(content, strings.TrimSpace(f.oldKey.PublicKey)) {
		t.Fatalf("authorized_keys 仍含旧公钥: %q", content)
	}
	if len(f.pool.invalidated) != 1 || f.pool.invalidated[0] != f.host.Name {
		t.Fatalf("连接池未按主机名断开: %v", f.pool.invalidated)
	}
	history, err := f.store.ListKeyRotations(ctx, f.host.ID, 10)
	if err != nil {
		t.Fatalf("读历史: %v", err)
	}
	if len(history) != 1 || !history[0].OK {
		t.Fatalf("历史 = %+v，期望一条成功记录", history)
	}
	if history[0].OldKeyID == nil || *history[0].OldKeyID != f.oldKey.ID {
		t.Fatalf("历史里的旧钥 = %v，期望 %d", history[0].OldKeyID, f.oldKey.ID)
	}
}

func TestRotateRollsBackWhenVerifyFails(t *testing.T) {
	ctx := context.Background()
	original := "ssh-ed25519 AAAAORIGINAL comment\n"
	f := newFixture(t, original)
	f.verifier.err = errors.New("permission denied")

	result, err := f.rotator.Rotate(ctx, f.host.ID, Request{Generate: true})
	if err == nil {
		t.Fatalf("验证失败时应当返回错误")
	}
	if !result.RolledBack {
		t.Fatalf("结果未标记已回滚: %+v", result)
	}
	if got := string(f.files.content[authorizedKeysPath]); got != original {
		t.Fatalf("authorized_keys 未还原: %q", got)
	}
	host, _ := f.store.GetHost(ctx, f.host.ID)
	if host.KeyID.Int64 != f.oldKey.ID {
		t.Fatalf("验证失败仍切换了密钥引用")
	}
	keys, _ := f.store.ListKeys(ctx)
	if len(keys) != 1 {
		t.Fatalf("失败后新建密钥未清理，剩余 %d 把", len(keys))
	}
	history, _ := f.store.ListKeyRotations(ctx, f.host.ID, 10)
	if len(history) != 1 || history[0].OK {
		t.Fatalf("失败没有留下历史: %+v", history)
	}
	if history[0].Error == "" {
		t.Fatalf("失败历史缺少原因")
	}
}

func TestRotateKeepsExistingKeyOnFailure(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "")
	other := mustKey(t, f, "spare-key")
	f.verifier.err = errors.New("denied")

	if _, err := f.rotator.Rotate(ctx, f.host.ID, Request{KeyID: &other.ID}); err == nil {
		t.Fatalf("验证失败时应当返回错误")
	}
	if _, err := f.store.GetKey(ctx, other.ID); err != nil {
		t.Fatalf("失败时删除了用户已有的密钥: %v", err)
	}
}

func TestRotateSkipsDuplicatePublicKey(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "")
	other := mustKey(t, f, "spare-key")
	f.files.content[authorizedKeysPath] = []byte(strings.TrimSpace(other.PublicKey) + "\n")

	if _, err := f.rotator.Rotate(ctx, f.host.ID, Request{KeyID: &other.ID}); err != nil {
		t.Fatalf("轮换失败: %v", err)
	}
	content := string(f.files.content[authorizedKeysPath])
	if strings.Count(content, keyBody(other.PublicKey)) != 1 {
		t.Fatalf("同一公钥被重复写入: %q", content)
	}
}

func TestRotateRejectsInvalidTargets(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "")
	if _, err := f.rotator.Rotate(ctx, f.host.ID, Request{KeyID: &f.oldKey.ID}); errorStatus(err) != 409 {
		t.Fatalf("同钥轮换状态码 = %d，期望 409", errorStatus(err))
	}
	if _, err := f.rotator.Rotate(ctx, f.host.ID, Request{}); errorStatus(err) != 400 {
		t.Fatalf("缺少参数状态码 = %d，期望 400", errorStatus(err))
	}

	if err := f.store.ArchiveHost(ctx, f.host.ID, 1); err != nil {
		t.Fatalf("归档主机: %v", err)
	}
	if _, err := f.rotator.Rotate(ctx, f.host.ID, Request{Generate: true}); errorStatus(err) != 409 {
		t.Fatalf("归档主机状态码 = %d，期望 409", errorStatus(err))
	}
}

func keyByID(t *testing.T, keys []store.Key, id int64) store.Key {
	t.Helper()
	for _, k := range keys {
		if k.ID == id {
			return k
		}
	}
	t.Fatalf("找不到密钥 %d", id)
	return store.Key{}
}

func mustKey(t *testing.T, f *fixture, name string) store.Key {
	t.Helper()
	pair, err := keygen.Ed25519("onessh:test")
	if err != nil {
		t.Fatalf("生成密钥: %v", err)
	}
	sealed, err := f.rotator.Box.Seal(pair.PrivatePEM)
	if err != nil {
		t.Fatalf("加密密钥: %v", err)
	}
	key, err := f.store.CreateKey(context.Background(), name, sealed, pair.PublicKey)
	if err != nil {
		t.Fatalf("写入密钥: %v", err)
	}
	return key
}

func errorStatus(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}
