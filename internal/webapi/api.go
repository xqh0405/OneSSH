package webapi

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"onessh/internal/cryptox"
	"onessh/internal/events"
	"onessh/internal/execx"
	"onessh/internal/files"
	"onessh/internal/hostmanager"
	"onessh/internal/jobs"
	"onessh/internal/keygen"
	"onessh/internal/keyrotate"
	"onessh/internal/memoryx"
	"onessh/internal/monitor"
	"onessh/internal/sshpool"
	"onessh/internal/store"
	"onessh/internal/toolgroups"
)

type API struct {
	Store   *store.Store
	Box     *cryptox.Box
	Pool    *sshpool.Pool
	Hosts   *hostmanager.Manager
	Exec    *execx.Runner
	Files   *files.Manager
	Jobs    *jobs.Manager
	Monitor *monitor.Manager
	Memory  *memoryx.Engine
	Events  *events.Bus
	Rotator *keyrotate.Rotator
	// AdminAuth 只用于注册登出：它必须和其余管理接口一样经过审计中间件，
	// 所以路由挂在这个 mux 里，而不是在 main 单独 mount。
	AdminAuth *AdminAuth
}

func NewAPI(st *store.Store, box *cryptox.Box, pool *sshpool.Pool, hosts *hostmanager.Manager, exec *execx.Runner, files *files.Manager, jobs *jobs.Manager, mon *monitor.Manager, memory *memoryx.Engine, bus *events.Bus, rotator *keyrotate.Rotator) *API {
	return &API{Store: st, Box: box, Pool: pool, Hosts: hosts, Exec: exec, Files: files, Jobs: jobs, Monitor: mon, Memory: memory, Events: bus, Rotator: rotator}
}
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /hosts", a.hosts)
	mux.HandleFunc("POST /hosts", a.hosts)
	mux.HandleFunc("PUT /hosts/{id}", a.host)
	mux.HandleFunc("DELETE /hosts/{id}", a.host)
	mux.HandleFunc("POST /hosts/{id}/test", a.hostTest)
	mux.HandleFunc("POST /hosts/{id}/rotate-key", a.hostRotateKey)
	mux.HandleFunc("GET /hosts/{id}/rotations", a.hostRotations)
	mux.HandleFunc("POST /hosts/{id}/reset-fingerprint", a.resetFingerprint)
	mux.HandleFunc("POST /hosts/{id}/archive", a.hostArchive)
	mux.HandleFunc("POST /hosts/{id}/unarchive", a.hostArchive)
	mux.HandleFunc("GET /keys", a.keys)
	mux.HandleFunc("POST /keys", a.keys)
	mux.HandleFunc("POST /keys/{id}/private-key", a.keyPrivate)
	mux.HandleFunc("DELETE /keys/{id}", a.key)
	mux.HandleFunc("GET /tokens", a.tokens)
	mux.HandleFunc("POST /tokens", a.tokens)
	mux.HandleFunc("PUT /tokens/{id}", a.token)
	mux.HandleFunc("DELETE /tokens/{id}", a.token)
	mux.HandleFunc("GET /tool-groups", a.toolGroups)
	mux.HandleFunc("GET /jobs", a.jobsList)
	mux.HandleFunc("POST /jobs/{id}/kill", a.jobKill)
	mux.HandleFunc("GET /jobs/{id}/logs", a.jobLogs)
	mux.HandleFunc("GET /command-runs", a.commandRuns)
	mux.HandleFunc("GET /command-runs/{id}", a.commandRun)
	mux.HandleFunc("GET /command-runs/{id}/output", a.commandRunOutput)
	mux.HandleFunc("GET /audit", a.audit)
	mux.HandleFunc("GET /audit/tools", a.auditTools)
	mux.HandleFunc("GET /memories", a.memories)
	mux.HandleFunc("GET /memories/stats", a.memoryStats)
	mux.HandleFunc("DELETE /memories/{id}", a.memory)
	mux.HandleFunc("GET /scripts", a.scripts)
	mux.HandleFunc("POST /scripts", a.scripts)
	mux.HandleFunc("GET /scripts/{id}", a.script)
	mux.HandleFunc("PUT /scripts/{id}", a.script)
	mux.HandleFunc("DELETE /scripts/{id}", a.script)
	mux.HandleFunc("GET /metrics/{hostID}", a.metrics)
	mux.HandleFunc("GET /sftp/{hostID}/list", a.sftpList)
	mux.HandleFunc("HEAD /sftp/{hostID}/download", a.sftpDownload)
	mux.HandleFunc("GET /sftp/{hostID}/download", a.sftpDownload)
	mux.HandleFunc("POST /sftp/{hostID}/upload", a.sftpUpload)
	mux.HandleFunc("GET /events", a.sse)
	mux.HandleFunc("GET /ws/terminal", a.terminal)
	if a.AdminAuth != nil {
		mux.HandleFunc("POST /logout", a.AdminAuth.Logout)
	}
	// 审计包在最外层，覆盖这里注册的全部接口；新增路由不必再记得单独写审计。
	return a.auditMutations(mux)
}
func jsonOut(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func apiError(w http.ResponseWriter, status int, err error) {
	jsonOut(w, status, map[string]string{"error": err.Error()})
}
func parseID(r *http.Request, name string) (int64, error) {
	return strconv.ParseInt(r.PathValue(name), 10, 64)
}
func hostErrorStatus(err error) int {
	switch hostmanager.KindOf(err) {
	case hostmanager.ErrorInvalid:
		return http.StatusBadRequest
	case hostmanager.ErrorNotFound:
		return http.StatusNotFound
	case hostmanager.ErrorConflict:
		return http.StatusConflict
	case hostmanager.ErrorConnection:
		return http.StatusBadGateway
	default:
		return http.StatusInternalServerError
	}
}

type hostInput = hostmanager.Input

func (a *API) hosts(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		list, err := a.Store.ListHosts(r.Context())
		if err != nil {
			apiError(w, 500, err)
			return
		}
		out := make([]store.HostView, 0, len(list))
		for _, h := range list {
			out = append(out, h.View())
		}
		jsonOut(w, 200, out)
		return
	}
	var in hostInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, 400, err)
		return
	}
	h, err := a.Hosts.Create(r.Context(), in)
	if err != nil {
		apiError(w, hostErrorStatus(err), err)
		return
	}
	jsonOut(w, 201, h.View())
}
func (a *API) host(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, 400, err)
		return
	}
	if r.Method == http.MethodDelete {
		if err = a.Hosts.Delete(r.Context(), id); err != nil {
			apiError(w, hostErrorStatus(err), err)
			return
		}
		w.WriteHeader(204)
		return
	}
	var in hostInput
	if err = json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, 400, err)
		return
	}
	h, err := a.Hosts.Update(r.Context(), id, in)
	if err != nil {
		apiError(w, hostErrorStatus(err), err)
		return
	}
	jsonOut(w, 200, h.View())
}
func (a *API) hostTest(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, 400, err)
		return
	}
	result, err := a.Hosts.Test(r.Context(), id, a.Exec)
	if err != nil {
		apiError(w, hostErrorStatus(err), err)
		return
	}
	jsonOut(w, 200, result)
}

// hostRotateKey 执行密钥轮换。失败时也返回完整的步骤清单，前端才能显示卡在哪一步、远端是否已回滚。
func (a *API) hostRotateKey(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	var in keyrotate.Request
	if err = json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	if a.Rotator == nil {
		apiError(w, http.StatusServiceUnavailable, errors.New("密钥轮换不可用"))
		return
	}
	result, err := a.Rotator.Rotate(r.Context(), id, in)
	if err != nil {
		status := http.StatusInternalServerError
		var re *keyrotate.Error
		if errors.As(err, &re) {
			status = re.Status
		}
		jsonOut(w, status, map[string]any{
			"error":       err.Error(),
			"host":        result.Host,
			"new_key":     result.NewKey,
			"steps":       nonNilSteps(result.Steps),
			"rolled_back": result.RolledBack,
			"warnings":    nonNilStrings(result.Warnings),
		})
		return
	}
	jsonOut(w, http.StatusOK, result)
}

// hostRotations 返回主机的轮换历史，归档主机同样可查。
func (a *API) hostRotations(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	limit := 20
	if raw := r.URL.Query().Get("limit"); raw != "" {
		limit, err = strconv.Atoi(raw)
		if err != nil || limit <= 0 {
			apiError(w, http.StatusBadRequest, errors.New("limit 必须是正整数"))
			return
		}
	}
	if a.Rotator == nil {
		apiError(w, http.StatusServiceUnavailable, errors.New("密钥轮换不可用"))
		return
	}
	list, err := a.Rotator.List(r.Context(), id, limit)
	if err != nil {
		status := http.StatusInternalServerError
		var re *keyrotate.Error
		if errors.As(err, &re) {
			status = re.Status
		}
		apiError(w, status, err)
		return
	}
	jsonOut(w, http.StatusOK, list)
}

func nonNilSteps(steps []store.KeyRotationStep) []store.KeyRotationStep {
	if steps == nil {
		return []store.KeyRotationStep{}
	}
	return steps
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func (a *API) resetFingerprint(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, 400, err)
		return
	}
	if err = a.Hosts.ResetFingerprint(r.Context(), id); err != nil {
		apiError(w, hostErrorStatus(err), err)
		return
	}
	jsonOut(w, 200, map[string]bool{"ok": true})
}

// hostArchive 处理归档与取消归档，按路由末段区分，返回更新后的主机。
func (a *API) hostArchive(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, 400, err)
		return
	}
	archive := a.Hosts.Archive
	if strings.HasSuffix(r.URL.Path, "/unarchive") {
		archive = a.Hosts.Unarchive
	}
	h, err := archive(r.Context(), id)
	if err != nil {
		apiError(w, hostErrorStatus(err), err)
		return
	}
	jsonOut(w, 200, h.View())
}

type keyInput struct {
	Name       string `json:"name"`
	Mode       string `json:"mode"`
	PrivateKey string `json:"private_key"`
	// Passphrase 只在导入受口令保护的私钥时使用，仅存在于本次请求内存，不落库。
	Passphrase string `json:"passphrase"`
}

func (a *API) keys(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		list, err := a.Store.ListKeys(r.Context())
		if err != nil {
			apiError(w, 500, err)
			return
		}
		jsonOut(w, 200, list)
		return
	}
	var in keyInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, 400, err)
		return
	}
	var private []byte
	var public string
	switch in.Mode {
	case "generate":
		pair, err := keygen.Ed25519(in.Name)
		if err != nil {
			apiError(w, 500, err)
			return
		}
		private = pair.PrivatePEM
		public = pair.PublicKey
	case "import":
		var err error
		private, public, err = importPrivateKey([]byte(in.PrivateKey), []byte(in.Passphrase), in.Name)
		if err != nil {
			apiError(w, 400, err)
			return
		}
	default:
		apiError(w, 400, fmt.Errorf("mode 必须是 generate 或 import"))
		return
	}
	enc, err := a.Box.Seal(private)
	for i := range private {
		private[i] = 0
	}
	if err != nil {
		apiError(w, 500, err)
		return
	}
	key, err := a.Store.CreateKey(r.Context(), in.Name, enc, public)
	if err != nil {
		apiError(w, 409, err)
		return
	}
	jsonOut(w, 201, key)
}

// importPrivateKey 解析导入的私钥，返回待加密入库的私钥与 authorized_keys 格式公钥。
// 未加密私钥原样保存，此时 passphrase 被忽略；受口令保护的私钥在这里解密并重新编码为
// 无口令 OpenSSH 格式：静态保护交给 OneSSH 主密钥，连接阶段仍走 ssh.ParsePrivateKey，口令不落库。
func importPrivateKey(pemBytes, passphrase []byte, comment string) ([]byte, string, error) {
	defer clear(passphrase)
	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err == nil {
		return pemBytes, string(ssh.MarshalAuthorizedKey(signer.PublicKey())), nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return nil, "", fmt.Errorf("解析私钥: %w", err)
	}
	if len(passphrase) == 0 {
		return nil, "", errors.New("该私钥受口令保护，请填写口令")
	}
	raw, err := ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase)
	if errors.Is(err, x509.IncorrectPasswordError) {
		return nil, "", errors.New("私钥口令错误")
	}
	if err != nil {
		return nil, "", fmt.Errorf("解密私钥: %w", err)
	}
	signer, err = ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, "", fmt.Errorf("解析私钥: %w", err)
	}
	// DSA 等 OpenSSH 新格式不支持的类型会在这里失败，不能退回保存加密原文，否则连接阶段无法使用。
	block, err := ssh.MarshalPrivateKey(raw, comment)
	if err != nil {
		return nil, "", fmt.Errorf("该私钥类型不支持口令导入: %w", err)
	}
	plain := pem.EncodeToMemory(block)
	clear(block.Bytes)
	return plain, string(ssh.MarshalAuthorizedKey(signer.PublicKey())), nil
}

// keyPrivate 返回一次解密的私钥明文，供管理员复制到别处使用。
// 用 POST 而不是 GET：这是一次取明文的动作，不该被当成可缓存的资源；
// 明文只在本次响应里出现，不写日志、不落审计参数。
func (a *API) keyPrivate(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		apiError(w, http.StatusMethodNotAllowed, errors.New("请使用 POST"))
		return
	}
	k, err := a.Store.GetKey(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			apiError(w, http.StatusNotFound, errors.New("密钥不存在"))
			return
		}
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	plain, err := a.Box.Open(k.PrivateKeyEnc)
	if err != nil {
		apiError(w, http.StatusInternalServerError, fmt.Errorf("解密私钥: %w", err))
		return
	}
	defer clear(plain)
	jsonOut(w, http.StatusOK, map[string]string{"private_key": string(plain)})
}

func (a *API) key(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, 400, err)
		return
	}
	if err = a.Store.DeleteKey(r.Context(), id); err != nil {
		apiError(w, 409, err)
		return
	}
	w.WriteHeader(204)
}

type tokenInput struct {
	Name          string   `json:"name"`
	AllHosts      bool     `json:"all_hosts"`
	ManageHosts   bool     `json:"manage_hosts"`
	HostIDs       []int64  `json:"host_ids"`
	DisabledTools []string `json:"disabled_tools"`
}
type tokenView struct {
	store.Token
	HostIDs    []int64 `json:"host_ids,omitempty"`
	PlainToken string  `json:"token,omitempty"`
}

func (a *API) toolGroups(w http.ResponseWriter, r *http.Request) {
	groups := make([]map[string]any, 0, len(toolgroups.All))
	for _, def := range toolgroups.All {
		groups = append(groups, map[string]any{
			"name":  string(def.Group),
			"tools": def.Tools,
		})
	}
	jsonOut(w, 200, groups)
}

func normalizeTokenDisabledTools(names []string) ([]string, error) {
	normalized, err := toolgroups.NormalizeList(names)
	if err != nil {
		return nil, err
	}
	if normalized == nil {
		normalized = []string{}
	}
	return normalized, nil
}

func (a *API) tokens(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		list, err := a.Store.ListTokens(r.Context())
		if err != nil {
			apiError(w, 500, err)
			return
		}
		out := make([]tokenView, 0, len(list))
		for _, t := range list {
			ids, _ := a.Store.TokenHostIDs(r.Context(), t.ID)
			out = append(out, tokenView{Token: t, HostIDs: ids})
		}
		jsonOut(w, 200, out)
		return
	}
	var in tokenInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, 400, err)
		return
	}
	disabled, err := normalizeTokenDisabledTools(in.DisabledTools)
	if err != nil {
		apiError(w, 400, err)
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		apiError(w, 500, err)
		return
	}
	plain := "osh_" + base64.RawURLEncoding.EncodeToString(raw)
	t, err := a.Store.CreateToken(r.Context(), store.TokenCreate{
		Name: in.Name, Hash: store.TokenHash(plain), AllHosts: in.AllHosts, ManageHosts: in.ManageHosts,
		DisabledTools: disabled, HostIDs: in.HostIDs,
	})
	if err != nil {
		apiError(w, 409, err)
		return
	}
	jsonOut(w, 201, tokenView{Token: t, HostIDs: in.HostIDs, PlainToken: plain})
}
func (a *API) token(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, 400, err)
		return
	}
	switch r.Method {
	case http.MethodPut:
		var in tokenInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			apiError(w, 400, err)
			return
		}
		disabled, err := normalizeTokenDisabledTools(in.DisabledTools)
		if err != nil {
			apiError(w, 400, err)
			return
		}
		hostIDs := in.HostIDs
		if in.AllHosts {
			hostIDs = nil
		} else {
			hostIDs, err = a.Store.ValidateHostIDs(r.Context(), hostIDs)
			if err != nil {
				apiError(w, 400, err)
				return
			}
		}
		t, err := a.Store.UpdateToken(r.Context(), id, store.TokenUpdate{
			Name: in.Name, AllHosts: in.AllHosts, ManageHosts: in.ManageHosts,
			HostIDs: hostIDs, DisabledTools: disabled,
		})
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				apiError(w, 404, err)
				return
			}
			apiError(w, 409, err)
			return
		}
		ids, _ := a.Store.TokenHostIDs(r.Context(), t.ID)
		jsonOut(w, 200, tokenView{Token: t, HostIDs: ids})
	case http.MethodDelete:
		if err = a.Store.DeleteToken(r.Context(), id); err != nil {
			apiError(w, 500, err)
			return
		}
		w.WriteHeader(204)
	default:
		apiError(w, 405, fmt.Errorf("method not allowed"))
	}
}
func (a *API) jobsList(w http.ResponseWriter, r *http.Request) {
	var hostID *int64
	if name := r.URL.Query().Get("host"); name != "" {
		h, err := a.Store.GetHostByName(r.Context(), name)
		if err != nil {
			apiError(w, 404, err)
			return
		}
		hostID = &h.ID
	}
	list, err := a.Store.ListJobs(r.Context(), nil, hostID)
	if err != nil {
		apiError(w, 500, err)
		return
	}
	jsonOut(w, 200, a.Jobs.RefreshAll(r.Context(), list))
}
func (a *API) jobKill(w http.ResponseWriter, r *http.Request) {
	j, err := a.Store.GetJob(r.Context(), r.PathValue("id"))
	if err != nil {
		apiError(w, 404, err)
		return
	}
	if err = a.Jobs.Kill(r.Context(), j, "TERM"); err != nil {
		apiError(w, 502, err)
		return
	}
	jsonOut(w, 200, map[string]bool{"ok": true})
}
func auditFilterValues(name string, raw []string) ([]string, error) {
	values := make([]string, 0, len(raw))
	for _, value := range raw {
		if value = strings.TrimSpace(value); value != "" {
			values = append(values, value)
		}
	}
	if len(values) > store.MaxAuditFilterValues {
		return nil, fmt.Errorf("审计%s筛选最多 %d 项", name, store.MaxAuditFilterValues)
	}
	return values, nil
}

func (a *API) audit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tokenValues, err := auditFilterValues("令牌", q["token"])
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	tids := make([]int64, 0, len(tokenValues))
	for _, value := range tokenValues {
		id, parseErr := strconv.ParseInt(value, 10, 64)
		if parseErr != nil {
			apiError(w, http.StatusBadRequest, parseErr)
			return
		}
		tids = append(tids, id)
	}
	hosts, err := auditFilterValues("主机", q["host"])
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	tools, err := auditFilterValues("工具", q["tool"])
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	var ok *bool
	if q.Get("ok") != "" {
		value, parseErr := strconv.ParseBool(q.Get("ok"))
		if parseErr != nil {
			apiError(w, http.StatusBadRequest, parseErr)
			return
		}
		ok = &value
	}
	list, err := a.Store.ListAudit(r.Context(), tids, hosts, tools, ok, before, limit)
	if err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	jsonOut(w, http.StatusOK, list)
}

func (a *API) auditTools(w http.ResponseWriter, r *http.Request) {
	tools, err := a.Store.ListAuditTools(r.Context())
	if err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	jsonOut(w, http.StatusOK, tools)
}
func (a *API) metrics(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "hostID")
	if err != nil {
		apiError(w, 400, err)
		return
	}
	hours, _ := strconv.Atoi(r.URL.Query().Get("hours"))
	if hours <= 0 || hours > 24*30 {
		hours = 24
	}
	list, err := a.Store.MetricsSince(r.Context(), id, time.Now().Add(-time.Duration(hours)*time.Hour).UnixMilli())
	if err != nil {
		apiError(w, 500, err)
		return
	}
	out := make([]monitor.Snapshot, 0, len(list))
	for _, m := range list {
		out = append(out, monitor.FromMetric(m))
	}
	jsonOut(w, 200, out)
}

// hostNameByID 解析路径里的主机 id。归档主机一律拒绝：归档的语义是「断开连接、
// 停止监控、对令牌与界面不再可见」，文件浏览与下载不该成为它的后门。
func (a *API) hostNameByID(ctx context.Context, raw string) (string, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return "", err
	}
	h, err := a.Store.GetHost(ctx, id)
	if err != nil {
		return "", err
	}
	if h.ArchivedAt.Valid {
		return "", fmt.Errorf("主机已归档: %s", h.Name)
	}
	return h.Name, nil
}

// hostNameByIDOrName 解析上传端点的主机段：先按 id 查，查不到再当主机名用。
// Agent 手里只有 hosts_list 返回的名字、没有数据库 id，所以上传两种写法都收。
// 归档主机一律拒绝——它已经不对任何令牌可见，不该成为上传的目标。
func (a *API) hostNameByIDOrName(ctx context.Context, raw string) (string, error) {
	var (
		h   store.Host
		err error
	)
	if id, parseErr := strconv.ParseInt(raw, 10, 64); parseErr == nil {
		// 纯数字也可能是主机名（比如叫 "3" 的主机），按 id 查不到再回落到名字。
		if h, err = a.Store.GetHost(ctx, id); err != nil {
			h, err = a.Store.GetHostByName(ctx, raw)
		}
	} else {
		h, err = a.Store.GetHostByName(ctx, raw)
	}
	if err != nil {
		return "", fmt.Errorf("未知主机: %s", raw)
	}
	if h.ArchivedAt.Valid {
		return "", fmt.Errorf("主机已归档: %s", h.Name)
	}
	return h.Name, nil
}
func (a *API) sftpList(w http.ResponseWriter, r *http.Request) {
	name, err := a.hostNameByID(r.Context(), r.PathValue("hostID"))
	if err != nil {
		apiError(w, 404, err)
		return
	}
	items, err := a.Files.List(r.Context(), name, r.URL.Query().Get("path"))
	if err != nil {
		apiError(w, 502, err)
		return
	}
	jsonOut(w, 200, items)
}
func (a *API) sftpDownload(w http.ResponseWriter, r *http.Request) {
	name, err := a.hostNameByID(r.Context(), r.PathValue("hostID"))
	if err != nil {
		apiError(w, 404, err)
		return
	}
	p := r.URL.Query().Get("path")
	file, size, err := a.Files.OpenRead(r.Context(), name, p, 100<<20)
	if err != nil {
		apiError(w, 502, err)
		return
	}
	defer file.Close()
	if typ := mime.TypeByExtension(filepath.Ext(p)); typ != "" {
		w.Header().Set("Content-Type", typ)
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(p)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	if _, err = io.CopyN(w, file, size); err != nil {
		log.Printf("SFTP 下载 %s 中断: %v", p, err)
	}
}

// maxUploadBytes 是单个上传请求体的上限。流式落盘之后，这一项只拦误用与恶意请求，
// 真正能传多大由目标主机的磁盘决定。
const maxUploadBytes = 64 << 30

// maxPathField 是 multipart 里 path 字段的长度上限：目标路径是普通系统路径，
// 再长只可能是构造出来的请求，截断反而会写到意料之外的位置。
const maxPathField = 4096

func (a *API) sftpUpload(w http.ResponseWriter, r *http.Request) {
	name, err := a.hostNameByIDOrName(r.Context(), r.PathValue("hostID"))
	if err != nil {
		apiError(w, 404, err)
		return
	}
	// 用 MCP 令牌上传时先过两道：该令牌是否绑定了这台主机、是否禁用了文件工具组。
	if p, ok := TokenFromRequest(r); ok {
		if err = p.CheckUpload(name); err != nil {
			apiError(w, 403, err)
			return
		}
	}
	out, status, err := a.streamUpload(w, r, name, r.URL.Query().Get("path"))
	if err != nil {
		apiError(w, status, err)
		return
	}
	jsonOut(w, 201, out)
}

// TicketUpload 处理票据上传：URL 本身就是凭据，不需要管理员会话，也不需要 Bearer。
// 票据进函数时已被原子占用；写失败会把票据放回去，Agent 可以用同一张票重试。
// 这个端点在 /api/v1 之外单独挂载，所以它不经过 AdminAuth。
func (a *API) TicketUpload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hash := store.TokenHash(r.PathValue("ticket"))
	ticket, err := a.Store.ConsumeUploadTicket(ctx, hash, time.Now().Unix())
	if err != nil {
		apiError(w, http.StatusGone, err)
		return
	}
	consumed := true
	defer func() {
		if consumed {
			_ = a.Store.ReleaseUploadTicket(ctx, hash)
		}
	}()
	// 票据是签发时的授权快照，但签发它的令牌可能在这 15 分钟里被删或过期。
	// 撤销令牌的人预期的是「立刻失效」，所以这里再确认一次令牌还在。
	token, err := a.Store.GetToken(ctx, ticket.TokenID)
	if err != nil {
		apiError(w, http.StatusGone, store.ErrUploadTicketInvalid)
		return
	}
	if token.ExpiresAt.Valid && token.ExpiresAt.Int64 <= time.Now().Unix() {
		apiError(w, http.StatusGone, store.ErrUploadTicketInvalid)
		return
	}
	host, err := a.Store.GetHost(ctx, ticket.HostID)
	if err != nil {
		apiError(w, http.StatusGone, store.ErrUploadTicketInvalid)
		return
	}
	if host.ArchivedAt.Valid {
		apiError(w, http.StatusGone, fmt.Errorf("主机已归档: %s", host.Name))
		return
	}
	// 票据还带着签发时的权限快照，但管理员可能在这 15 分钟里收紧了令牌：
	// 禁用 files 工具组、或把主机从令牌上摘掉。撤销该立刻生效，所以按令牌当前状态再判一次。
	disabled, err := toolgroups.ParseList(token.DisabledTools)
	if err != nil || !disabled.Enabled(toolgroups.Files) {
		apiError(w, http.StatusGone, store.ErrUploadTicketInvalid)
		return
	}
	allowed, err := a.Store.TokenAllowsHost(ctx, token.ID, host.ID)
	if errors.Is(err, sql.ErrNoRows) {
		// 令牌在 GetToken 与这次复查之间被删掉：与「令牌不存在」同义，按无效票据处理。
		apiError(w, http.StatusGone, store.ErrUploadTicketInvalid)
		return
	}
	if err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	if !allowed {
		apiError(w, http.StatusGone, store.ErrUploadTicketInvalid)
		return
	}
	// 票据写死了路径就以票据为准：拿着票据的一方不能再用 query 把目标挪到别处。
	target := ticket.Path
	if target == "" {
		target = r.URL.Query().Get("path")
	}
	out, status, err := a.streamUpload(w, r, host.Name, target)
	if err != nil {
		apiError(w, status, err)
		return
	}
	consumed = false
	_ = a.Store.RecordUploadTicketResult(ctx, hash, out.Bytes, out.SHA256)
	if a.Events != nil {
		a.Events.Publish("upload", map[string]any{
			"host":   host.Name,
			"bytes":  out.Bytes,
			"sha256": out.SHA256,
			"ticket": ticket.ID,
		})
	}
	jsonOut(w, 201, out)
}

// streamUpload 是上传的公共实现：把 multipart 的 file 字段流式推进目标主机，
// 全程不把内容读进内存。target 非空时不再接受表单里的 path。
// 返回的 status 只在 err 非空时有意义，调用方据此选择响应码。
func (a *API) streamUpload(w http.ResponseWriter, r *http.Request, hostName, target string) (files.WriteResult, int, error) {
	var out files.WriteResult
	// 上传上限 64GiB，可能持续很久；清掉服务端的 ReadTimeout，否则会在 10 分钟处
	// 把正在传输的请求打断。真正的边界是下面的 maxUploadBytes。
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		return out, http.StatusBadRequest, err
	}
	tooLarge := func(err error) bool {
		var limit *http.MaxBytesError
		return errors.As(err, &limit)
	}
	tooLargeErr := func() error { return fmt.Errorf("上传超过 %d 字节上限", int64(maxUploadBytes)) }
	var (
		uploaded bool
		filename string
		spool    *os.File
	)
	defer func() {
		if spool != nil {
			spool.Close()
			os.Remove(spool.Name())
		}
	}()
	for {
		part, partErr := mr.NextPart()
		if errors.Is(partErr, io.EOF) {
			break
		}
		if partErr != nil {
			if tooLarge(partErr) {
				return out, http.StatusRequestEntityTooLarge, tooLargeErr()
			}
			return out, http.StatusBadRequest, partErr
		}
		switch part.FormName() {
		case "path":
			value, readErr := io.ReadAll(io.LimitReader(part, maxPathField+1))
			if readErr != nil {
				return out, http.StatusBadRequest, readErr
			}
			if len(value) > maxPathField {
				return out, http.StatusBadRequest, fmt.Errorf("path 字段超过 %d 字节", maxPathField)
			}
			if target == "" {
				target = string(value)
			}
		case "file":
			if part.FileName() == "" {
				return out, http.StatusBadRequest, fmt.Errorf("缺少上传文件名")
			}
			// 只取第一个 file 字段（与 ParseMultipartForm 的语义一致）。直写分支已经落盘、
			// 无法回滚，所以后来的 file 一律读完丢弃，而不是先写一半再报错。
			if filename != "" {
				_, _ = io.Copy(io.Discard, part)
				continue
			}
			filename = part.FileName()
			if target != "" {
				out, err = a.Files.WriteStream(r.Context(), hostName, uploadTarget(target, filename), part, 0o644)
				if err != nil {
					if tooLarge(err) {
						return out, http.StatusRequestEntityTooLarge, tooLargeErr()
					}
					return out, http.StatusBadGateway, err
				}
				uploaded = true
				// 把剩余 part 读完：客户端可能还在发数据，提前返回会让它收到连接被重置。
				drainMultipart(mr)
				continue
			}
			spool, err = os.CreateTemp("", "onessh-upload-*")
			if err != nil {
				return out, http.StatusInternalServerError, err
			}
			if _, err = io.Copy(spool, part); err != nil {
				if tooLarge(err) {
					return out, http.StatusRequestEntityTooLarge, tooLargeErr()
				}
				return out, http.StatusBadRequest, err
			}
		default:
			_, _ = io.Copy(io.Discard, part)
		}
	}
	if !uploaded {
		if spool == nil {
			return out, http.StatusBadRequest, fmt.Errorf("缺少 file 字段")
		}
		if _, err = spool.Seek(0, io.SeekStart); err != nil {
			return out, http.StatusInternalServerError, err
		}
		out, err = a.Files.WriteStream(r.Context(), hostName, uploadTarget(target, filename), spool, 0o644)
		if err != nil {
			return out, http.StatusBadGateway, err
		}
	}
	return out, 0, nil
}

// uploadTarget 与改造前保持一致：path 为空或以 / 结尾时，把上传文件名接在后面。
func uploadTarget(dir, filename string) string {
	if dir == "" || strings.HasSuffix(dir, "/") {
		return dir + filename
	}
	return dir
}

// drainMultipart 把剩下的 part 读空丢弃。直写分支已经拿到完整文件，
// 但客户端可能还在发包，handler 提前返回会让它看到连接被重置。
func drainMultipart(mr *multipart.Reader) {
	for {
		part, err := mr.NextPart()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, part)
	}
}
func (a *API) sse(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		apiError(w, 500, fmt.Errorf("不支持 SSE"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch, unsubscribe := a.Events.Subscribe()
	defer unsubscribe()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", e.JSON())
			flusher.Flush()
		}
	}
}
