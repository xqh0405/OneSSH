package webapi

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"onessh/internal/store"
)

// adminActorName 是管理员会话在审计里的固定操作者名称。管理面没有多用户模型，
// 但审计里必须能一眼区分「人点的」和「Agent 调的」。
const adminActorName = "管理员"

// auditDetailLimit 限制落库的请求摘要长度：路径与查询串足够还原操作，
// 没必要把整个 URL 原样存进去。
const auditDetailLimit = 1024

// auditedAdminReads 列的是「读」但同样需要留痕的管理面接口：
// 文件下载泄露的是目标机内容，终端会话是一条完整的交互式 shell。
// 其余 GET 属于列表与详情，写审计只会把真正要紧的记录淹掉。
var auditedAdminReads = map[string]struct{}{
	"GET /sftp/{hostID}/download":  {},
	"HEAD /sftp/{hostID}/download": {},
	"GET /ws/terminal":             {},
	"GET /audit/export":            {},
}

func auditedMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// writeAdminAudit 写一条管理面审计。审计写失败只记日志，绝不让它挡住业务操作——
// 这是审计的固有取舍：宁可丢一条记录，也不能因为磁盘满导致改不了主机。
func writeAdminAudit(st *store.Store, actor string, tokenID int64, action, detail string, ok bool, duration time.Duration) {
	if st == nil {
		return
	}
	record := store.Audit{
		Ts:         store.NowAudit(),
		Tool:       action,
		ParamsJSON: detail,
		OK:         ok,
		Source:     store.AuditSourceAdmin,
		DurationMS: duration.Milliseconds(),
	}
	if tokenID != 0 {
		record.Source = store.AuditSourceToken
		record.TokenID = sql.NullInt64{Int64: tokenID, Valid: true}
	}
	if actor != "" {
		record.TokenName = sql.NullString{String: actor, Valid: true}
	}
	if err := st.AddAudit(context.Background(), record); err != nil {
		log.Printf("写管理面审计失败 (%s): %v", action, err)
	}
}

// auditMutations 给挂在这个 mux 上的管理面接口记账，覆盖全部写操作与少数敏感读操作。
//
// 放在 mux 外层而不是逐个 handler 里，是因为「新增接口忘了写审计」和「新增工具忘了校验
// 授权」是同一类问题：靠纪律总会漏，靠结构不会。action 取 ServeMux 的路由模式
// （如 `POST /keys/{id}/private-key`），比裸 URL 稳定——里面的 id 会变，模式不会。
func (a *API) auditMutations(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		recorder := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(recorder, r)
		// ServeMux 把匹配到的模式写回同一个 *Request，所以这里拿得到。
		action := r.Pattern
		if action == "" {
			return
		}
		if _, sensitive := auditedAdminReads[action]; !sensitive && !auditedMethod(r.Method) {
			return
		}
		actor, tokenID := adminActor(r)
		writeAdminAudit(a.Store, actor, tokenID, action, requestDigest(r, recorder.statusOrOK()), recorder.statusOrOK() < 400, time.Since(started))
	})
}

// adminActor 取这次请求的操作者：带 Bearer 令牌（目前只有上传端点）就是令牌，
// 否则是管理员会话。管理面没有多用户，所以管理员只有固定名称。
func adminActor(r *http.Request) (string, int64) {
	if principal, ok := TokenFromRequest(r); ok {
		return principal.Name, principal.ID
	}
	return adminActorName, 0
}

// requestDigest 把方法、路径、查询串与状态码拼成审计参数。
// 路径是 StripPrefix 之后的（相对 /api/v1），与 action 的口径一致。
// 查询串里可能带敏感值（例如口令类参数），按名字打码后再落库。
func requestDigest(r *http.Request, status int) string {
	payload := map[string]any{
		"method": r.Method,
		"path":   r.URL.Path,
		"status": status,
	}
	if query := redactQuery(r.URL.Query()); query != "" {
		payload["query"] = query
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	if len(raw) > auditDetailLimit {
		return string(raw[:auditDetailLimit]) + "…"
	}
	return string(raw)
}

// redactSensitiveKeys 是查询串里需要打码的参数名。
var redactSensitiveKeys = map[string]struct{}{
	"password": {}, "passphrase": {}, "token": {}, "secret": {},
	"private_key": {}, "api_key": {}, "authorization": {},
}

func redactQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	safe := url.Values{}
	for key, list := range values {
		if _, sensitive := redactSensitiveKeys[strings.ToLower(key)]; sensitive {
			safe.Set(key, "<redacted>")
			continue
		}
		safe[key] = list
	}
	return safe.Encode()
}

// statusRecorder 记录响应状态码。必须实现 Unwrap / Flush / Hijack：
// WebSocket 终端靠 `w.(http.Hijacker)` 接管连接，包装器不实现它就会把终端打断。
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusRecorder) statusOrOK() int {
	if w.status == 0 {
		// 没显式写状态又没写正文（如 204 之后直接返回）按 200 记，避免审计里出现 0。
		return http.StatusOK
	}
	return w.status
}

func (w *statusRecorder) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Hijack 让 WebSocket 升级照常工作，并把状态记为 101，审计里能看出这是一次会话升级。
func (w *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("底层 ResponseWriter 不支持 hijack")
	}
	w.status = http.StatusSwitchingProtocols
	return hijacker.Hijack()
}

// Unwrap 供 http.ResponseController 找到底层 writer。
func (w *statusRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }
