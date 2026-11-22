// Package keyrotate 实现主机密钥的原子轮换：写新公钥、验证新钥、切换引用、清理旧公钥。
//
// 顺序不可调换——任何时刻目标机上至少有一把能用的钥匙。写文件与验证失败都会把
// authorized_keys 还原到轮换前的原文，主机记录保持不变。
package keyrotate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"onessh/internal/cryptox"
	"onessh/internal/execx"
	"onessh/internal/files"
	"onessh/internal/keygen"
	"onessh/internal/sshpool"
	"onessh/internal/store"
)

// authorizedKeysPath 是轮换的唯一目标文件；不接受自定义路径。
const authorizedKeysPath = "~/.ssh/authorized_keys"

// maxAuthorizedKeys 与 files 包的单文件上限一致，正常文件只有几 KiB。
const maxAuthorizedKeys = 4 << 20

// FileOps 是轮换需要的远端文件能力，便于单测替换。
type FileOps interface {
	Read(ctx context.Context, host, path string) ([]byte, error)
	Write(ctx context.Context, host, path string, data []byte, mode os.FileMode) error
	Chmod(ctx context.Context, host, path string, mode os.FileMode) error
}

// Verifier 用指定密钥真实登录一次目标机，确认这把钥匙可用。
type Verifier interface {
	Verify(ctx context.Context, host, keyName string, signer ssh.Signer, wantUser string) error
}

// Pool 只需要断连能力：切换 key_id 后旧连接必须作废。
type Pool interface {
	Invalidate(name string)
}

// Request 是轮换入参，key_id 与 generate 二选一。
type Request struct {
	KeyID     *int64 `json:"key_id,omitempty"`
	Generate  bool   `json:"generate,omitempty"`
	RemoveOld *bool  `json:"remove_old,omitempty"`
}

// KeyRef 是结果里对新密钥的最小描述。
type KeyRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// Result 描述一次轮换的结果；失败时同样返回结构，便于前端展示每步状态。
type Result struct {
	Host       store.HostView          `json:"host"`
	NewKey     KeyRef                  `json:"new_key"`
	Steps      []store.KeyRotationStep `json:"steps"`
	RolledBack bool                    `json:"rolled_back"`
	Warnings   []string                `json:"warnings"`
}

// Error 携带 HTTP 状态码，由 webapi 直接映射。
type Error struct {
	Status int
	Err    error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// 可预期的业务失败。
var (
	ErrBadRequest   = errors.New("key_id 与 generate 只能二选一")
	ErrHostArchived = errors.New("主机已归档，请先取消归档")
	ErrNotKeyAuth   = errors.New("密码认证主机不支持轮换密钥，请先改为密钥认证")
	ErrMissingKey   = errors.New("主机没有关联密钥")
	ErrSameKey      = errors.New("新密钥与主机当前密钥相同")
	ErrBusy         = errors.New("该主机正在轮换密钥，请稍后再试")
	ErrKeyUnusable  = errors.New("新密钥无法解析，请检查密钥记录")
)

// Rotator 编排一次轮换。
type Rotator struct {
	Store    *store.Store
	Box      *cryptox.Box
	Files    FileOps
	Verifier Verifier
	Pool     Pool
	// generate 可在测试里替换，默认生成 ed25519。
	generate func(comment string) (keygen.Pair, error)
	locks    sync.Map
}

// New 组装生产环境的轮换器。
func New(st *store.Store, box *cryptox.Box, pool *sshpool.Pool, fm *files.Manager, exec *execx.Runner) *Rotator {
	return &Rotator{
		Store: st,
		Box:   box,
		Files: FileManager{M: fm},
		Verifier: SSHVerifier{
			Pool: pool,
			Exec: exec,
		},
		Pool:     pool,
		generate: keygen.Ed25519,
	}
}

// FileManager 把 files.Manager 适配成轮换需要的窄接口。
type FileManager struct{ M *files.Manager }

func (f FileManager) Read(ctx context.Context, host, path string) ([]byte, error) {
	return f.M.RawRead(ctx, host, path, maxAuthorizedKeys)
}

func (f FileManager) Write(ctx context.Context, host, path string, data []byte, mode os.FileMode) error {
	_, err := f.M.Write(ctx, host, path, data, mode)
	return err
}

func (f FileManager) Chmod(ctx context.Context, host, path string, mode os.FileMode) error {
	return f.M.Chmod(ctx, host, path, mode)
}

// SSHVerifier 用一次性连接确认新钥真的能登录，并核对登录用户。
type SSHVerifier struct {
	Pool *sshpool.Pool
	Exec *execx.Runner
}

func (v SSHVerifier) Verify(ctx context.Context, host, keyName string, signer ssh.Signer, wantUser string) error {
	client, err := v.Pool.DialWithSigner(ctx, host, signer)
	if err != nil {
		return fmt.Errorf("用新密钥连接失败: %w", err)
	}
	defer client.Close()
	res, err := v.Exec.Run(ctx, client, "id -un", "~", nil, execx.Options{Timeout: 15 * time.Second, MaxLines: 5})
	if err != nil {
		return fmt.Errorf("新密钥连接后执行 id -un 失败: %w", err)
	}
	got := strings.TrimSpace(res.Stdout)
	if res.ExitCode != 0 {
		return fmt.Errorf("新密钥连接后 id -un 返回 %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	if got != wantUser {
		return fmt.Errorf("新密钥登录用户是 %q，期望 %q", got, wantUser)
	}
	return nil
}

// Rotate 执行一次完整轮换。返回的结果与错误同时可用：失败时 steps 里记录了做到哪一步。
func (r *Rotator) Rotate(ctx context.Context, hostID int64, in Request) (Result, error) {
	if (in.KeyID != nil) == in.Generate {
		return Result{}, &Error{Status: 400, Err: ErrBadRequest}
	}
	removeOld := true
	if in.RemoveOld != nil {
		removeOld = *in.RemoveOld
	}

	unlock, ok := r.tryLock(hostID)
	if !ok {
		return Result{}, &Error{Status: 409, Err: ErrBusy}
	}
	defer unlock()

	host, err := r.Store.GetHost(ctx, hostID)
	if err != nil {
		return Result{}, &Error{Status: 404, Err: fmt.Errorf("主机不存在")}
	}
	if host.ArchivedAt.Valid {
		return Result{}, &Error{Status: 409, Err: ErrHostArchived}
	}
	if host.AuthType != "key" {
		return Result{}, &Error{Status: 409, Err: ErrNotKeyAuth}
	}
	if !host.KeyID.Valid {
		return Result{}, &Error{Status: 409, Err: ErrMissingKey}
	}
	if in.KeyID != nil && *in.KeyID == host.KeyID.Int64 {
		return Result{}, &Error{Status: 409, Err: ErrSameKey}
	}

	oldKey, oldKeyErr := r.Store.GetKey(ctx, host.KeyID.Int64)
	var oldKeyName *string
	if oldKeyErr == nil {
		name := oldKey.Name
		oldKeyName = &name
	}

	result := Result{Host: host.View(), Warnings: []string{}}
	steps := []store.KeyRotationStep{}

	// 新建的密钥在失败时回删；用户选的已有密钥一律不动。
	var (
		newKey    store.Key
		generated bool
	)
	if in.Generate {
		pair, err := r.generate(commentFor(host.Name))
		if err != nil {
			return result, &Error{Status: 500, Err: err}
		}
		sealed, err := r.Box.Seal(pair.PrivatePEM)
		for i := range pair.PrivatePEM {
			pair.PrivatePEM[i] = 0
		}
		if err != nil {
			return result, &Error{Status: 500, Err: fmt.Errorf("加密新私钥: %w", err)}
		}
		newKey, err = r.createKey(ctx, defaultKeyName(host.Name), sealed, pair.PublicKey)
		if err != nil {
			return result, &Error{Status: 500, Err: fmt.Errorf("保存新密钥: %w", err)}
		}
		generated = true
	} else {
		newKey, err = r.Store.GetKey(ctx, *in.KeyID)
		if err != nil {
			return result, &Error{Status: 404, Err: fmt.Errorf("密钥不存在")}
		}
	}
	result.NewKey = KeyRef{ID: newKey.ID, Name: newKey.Name}

	fail := func(status int, cause error, rollback func() error) (Result, error) {
		record := store.KeyRotation{
			HostID: host.ID, HostName: host.Name,
			OldKeyID: keyIDPtr(host.KeyID.Int64), OldKeyName: oldKeyName,
			NewKeyID: newKey.ID, NewKeyName: newKey.Name,
			OK: false, Steps: steps, Error: cause.Error(), Warnings: result.Warnings,
		}
		if rollback != nil {
			if rbErr := rollback(); rbErr != nil {
				result.Warnings = append(result.Warnings, "远端回滚失败："+rbErr.Error())
				record.Warnings = result.Warnings
			} else {
				result.RolledBack = true
				record.OK = false
			}
		}
		if generated && newKey.ID != 0 {
			if delErr := r.Store.DeleteKey(ctx, newKey.ID); delErr != nil {
				result.Warnings = append(result.Warnings, "删除新密钥记录失败："+delErr.Error())
				record.Warnings = result.Warnings
			}
		}
		record.Steps = steps
		_, _ = r.Store.AddKeyRotation(ctx, record)
		return result, &Error{Status: status, Err: cause}
	}

	// P1 读原文：同时确认当前凭据能连上目标机。
	original, readErr := r.Files.Read(ctx, host.Name, authorizedKeysPath)
	if readErr != nil {
		if !isNotExist(readErr) {
			steps = append(steps, store.KeyRotationStep{Name: "读取 authorized_keys", OK: false, Detail: readErr.Error()})
			return fail(502, fmt.Errorf("读取目标机 authorized_keys 失败: %w", readErr), nil)
		}
		original = nil
	}
	steps = append(steps, store.KeyRotationStep{Name: "备份 authorized_keys", OK: true})

	signer, err := r.signerFor(newKey)
	if err != nil {
		steps = append(steps, store.KeyRotationStep{Name: "解析新私钥", OK: false, Detail: err.Error()})
		return fail(500, ErrKeyUnusable, nil)
	}

	// P2 追加新公钥（幂等）。
	updated, added := appendKeyLine(string(original), newKey.PublicKey)
	if added {
		if err := r.Files.Write(ctx, host.Name, authorizedKeysPath, []byte(updated), 0o600); err != nil {
			steps = append(steps, store.KeyRotationStep{Name: "写入新公钥", OK: false, Detail: err.Error()})
			return fail(502, fmt.Errorf("写入新公钥失败: %w", err), nil)
		}
		// 目录权限收不紧不算失败：authorized_keys 本身已是 0600。
		if err := r.Files.Chmod(ctx, host.Name, "~/.ssh", 0o700); err != nil {
			result.Warnings = append(result.Warnings, "收紧 ~/.ssh 权限失败："+err.Error())
		}
	}
	steps = append(steps, store.KeyRotationStep{Name: "写入新公钥", OK: true, Detail: skipDetail(added)})

	restore := func() error {
		if original == nil {
			return r.Files.Write(ctx, host.Name, authorizedKeysPath, nil, 0o600)
		}
		return r.Files.Write(ctx, host.Name, authorizedKeysPath, original, 0o600)
	}

	// P3 用新钥真实登录一次。
	if err := r.Verifier.Verify(ctx, host.Name, newKey.Name, signer, host.Username); err != nil {
		steps = append(steps, store.KeyRotationStep{Name: "新密钥验证登录", OK: false, Detail: err.Error()})
		hint := fmt.Errorf("新密钥验证失败: %w；请确认目标机 AuthorizedKeysFile 为默认的 ~/.ssh/authorized_keys，且家目录权限允许登录", err)
		return fail(502, hint, restore)
	}
	steps = append(steps, store.KeyRotationStep{Name: "新密钥验证登录", OK: true})

	// P4 切换主机引用并断开旧连接。
	if err := r.Store.UpdateHostKeyID(ctx, host.ID, newKey.ID); err != nil {
		steps = append(steps, store.KeyRotationStep{Name: "切换主机密钥引用", OK: false, Detail: err.Error()})
		return fail(500, fmt.Errorf("更新主机密钥引用失败: %w", err), restore)
	}
	host.KeyID.Int64 = newKey.ID
	r.Pool.Invalidate(host.Name)
	steps = append(steps, store.KeyRotationStep{Name: "切换主机密钥引用", OK: true})

	// P5 清理旧公钥：失败不影响结果，新钥已经生效。
	if removeOld && oldKeyErr == nil && oldKey.ID != newKey.ID {
		content, err := r.Files.Read(ctx, host.Name, authorizedKeysPath)
		if err != nil {
			result.Warnings = append(result.Warnings, "读取 authorized_keys 失败，旧公钥未清理："+err.Error())
			steps = append(steps, store.KeyRotationStep{Name: "移除旧公钥", OK: false, Detail: err.Error()})
		} else if trimmed, removed := removeKeyLine(string(content), oldKey.PublicKey); !removed {
			steps = append(steps, store.KeyRotationStep{Name: "移除旧公钥", OK: false, Detail: "旧公钥行未找到，可能已被手工清理"})
		} else if err := r.Files.Write(ctx, host.Name, authorizedKeysPath, []byte(trimmed), 0o600); err != nil {
			result.Warnings = append(result.Warnings, "写回 authorized_keys 失败，旧公钥未清理："+err.Error())
			steps = append(steps, store.KeyRotationStep{Name: "移除旧公钥", OK: false, Detail: err.Error()})
		} else {
			steps = append(steps, store.KeyRotationStep{Name: "移除旧公钥", OK: true})
		}
	}

	result.Steps = steps
	if refreshed, err := r.Store.GetHost(ctx, host.ID); err == nil {
		result.Host = refreshed.View()
	}
	record := store.KeyRotation{
		HostID: host.ID, HostName: host.Name,
		OldKeyName: oldKeyName,
		NewKeyID:   newKey.ID, NewKeyName: newKey.Name,
		OK: true, Steps: steps, Warnings: result.Warnings,
	}
	// 历史里的旧钥记录轮换前那把；旧钥记录缺失时保持为空，不能填成新 ID。
	if oldKeyErr == nil {
		record.OldKeyID = keyIDPtr(oldKey.ID)
	}
	if _, err := r.Store.AddKeyRotation(ctx, record); err != nil {
		result.Warnings = append(result.Warnings, "轮换历史写入失败："+err.Error())
	}
	return result, nil
}

// List 返回主机轮换历史。
func (r *Rotator) List(ctx context.Context, hostID int64, limit int) ([]store.KeyRotation, error) {
	if _, err := r.Store.GetHost(ctx, hostID); err != nil {
		return nil, &Error{Status: 404, Err: fmt.Errorf("主机不存在")}
	}
	return r.Store.ListKeyRotations(ctx, hostID, limit)
}

func (r *Rotator) signerFor(k store.Key) (ssh.Signer, error) {
	plain, err := r.Box.Open(k.PrivateKeyEnc)
	if err != nil {
		return nil, fmt.Errorf("解密私钥: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(plain)
	for i := range plain {
		plain[i] = 0
	}
	if err != nil {
		return nil, fmt.Errorf("解析私钥: %w", err)
	}
	return signer, nil
}

// createKey 落库新密钥；名称撞车时补 6 位随机后缀再试一次。
func (r *Rotator) createKey(ctx context.Context, name string, sealed []byte, public string) (store.Key, error) {
	key, err := r.Store.CreateKey(ctx, name, sealed, public)
	if err == nil {
		return key, nil
	}
	var b [3]byte
	if _, readErr := rand.Read(b[:]); readErr != nil {
		return store.Key{}, err
	}
	return r.Store.CreateKey(ctx, name+"-"+hex.EncodeToString(b[:]), sealed, public)
}

func (r *Rotator) tryLock(hostID int64) (func(), bool) {
	if _, loaded := r.locks.LoadOrStore(hostID, struct{}{}); loaded {
		return func() {}, false
	}
	return func() { r.locks.Delete(hostID) }, true
}

// appendKeyLine 在内容末尾追加公钥行；同一 key 主体已存在时不重复写入。
func appendKeyLine(content, line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return content, false
	}
	body := keyBody(line)
	for _, existing := range strings.Split(content, "\n") {
		if body != "" && keyBody(existing) == body {
			return content, false
		}
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	return content + line + "\n", true
}

// removeKeyLine 按 key 主体删除对应行，忽略行尾注释差异。
func removeKeyLine(content, line string) (string, bool) {
	body := keyBody(line)
	if body == "" {
		return content, false
	}
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	removed := false
	for _, l := range lines {
		if keyBody(l) == body {
			removed = true
			continue
		}
		out = append(out, l)
	}
	if !removed {
		return content, false
	}
	trimmed := strings.TrimRight(strings.Join(out, "\n"), "\n")
	if trimmed == "" {
		return "", true
	}
	return trimmed + "\n", true
}

// keyBody 取一行里的「算法 + base64」主体，忽略注释与行首 options。
func keyBody(line string) string {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if isKeyAlgorithm(fields[i]) {
			return fields[i] + " " + fields[i+1]
		}
	}
	return ""
}

func isKeyAlgorithm(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-") || strings.HasPrefix(s, "sk-")
}

func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "no such file") || strings.Contains(err.Error(), "does not exist")
}

func keyIDPtr(id int64) *int64 { return &id }

func skipDetail(added bool) string {
	if added {
		return ""
	}
	return "目标机已有同一公钥，跳过写入"
}

func commentFor(hostName string) string {
	return fmt.Sprintf("onessh:%s:%s", hostName, time.Now().Format("20060102"))
}

func defaultKeyName(hostName string) string {
	return fmt.Sprintf("%s-%s", hostName, time.Now().Format("20060102-150405"))
}
