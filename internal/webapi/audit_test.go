package webapi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"onessh/internal/store"
)

// newAuditedMux 用最小的路由表驱动中间件：中间件只关心「路由模式 + 方法 + 状态码」，
// 不需要把整个管理面装配起来。
func newAuditedMux(store *store.Store, routes func(*http.ServeMux)) http.Handler {
	api := &API{Store: store}
	mux := http.NewServeMux()
	routes(mux)
	return api.auditMutations(mux)
}

func listAudit(t *testing.T, st *store.Store) []store.Audit {
	t.Helper()
	list, err := st.ListAudit(context.Background(), nil, nil, nil, nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestAuditMutationsRecordsWritesOnly(t *testing.T) {
	st := newTestStore(t)
	handler := newAuditedMux(st, func(mux *http.ServeMux) {
		mux.HandleFunc("POST /hosts", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) })
		mux.HandleFunc("GET /hosts", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	})

	post := httptest.NewRecorder()
	handler.ServeHTTP(post, httptest.NewRequest(http.MethodPost, "/hosts", nil))
	if post.Code != http.StatusCreated {
		t.Fatalf("写操作状态码 = %d", post.Code)
	}
	// 列表这类纯读不记账，否则真正的写操作会被淹没
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/hosts", nil))

	records := listAudit(t, st)
	if len(records) != 1 {
		t.Fatalf("审计条数 = %d，期望 1", len(records))
	}
	record := records[0]
	if record.Tool != "POST /hosts" {
		t.Fatalf("action = %q，期望路由模式 POST /hosts", record.Tool)
	}
	if record.Source != store.AuditSourceAdmin {
		t.Fatalf("source = %q", record.Source)
	}
	if !record.OK {
		t.Fatal("成功的写操作应记为 ok")
	}
	if !record.TokenName.Valid || record.TokenName.String != adminActorName {
		t.Fatalf("操作者 = %+v", record.TokenName)
	}
	if !strings.Contains(record.ParamsJSON, `"status":201`) {
		t.Fatalf("参数摘要缺状态码: %s", record.ParamsJSON)
	}
}

func TestAuditMutationsRecordsFailureStatus(t *testing.T) {
	st := newTestStore(t)
	handler := newAuditedMux(st, func(mux *http.ServeMux) {
		mux.HandleFunc("DELETE /hosts/{id}", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		})
	})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodDelete, "/hosts/7", nil))

	records := listAudit(t, st)
	if len(records) != 1 {
		t.Fatalf("审计条数 = %d", len(records))
	}
	if records[0].OK {
		t.Fatal("500 响应应记为失败")
	}
	// 路由模式保留 {id} 而不是真实 id：模式稳定，id 每天在变
	if records[0].Tool != "DELETE /hosts/{id}" {
		t.Fatalf("action = %q", records[0].Tool)
	}
}

// 读私钥、下载文件、开终端都是「读」但都该留痕：前两个是 POST/GET 敏感操作，
// 终端是一条完整的交互式 shell。
func TestAuditMutationsRecordsSensitiveReads(t *testing.T) {
	st := newTestStore(t)
	handler := newAuditedMux(st, func(mux *http.ServeMux) {
		mux.HandleFunc("GET /ws/terminal", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusSwitchingProtocols) })
		mux.HandleFunc("GET /sftp/{hostID}/download", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
		mux.HandleFunc("GET /memories", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	})
	for _, path := range []string{"/ws/terminal", "/sftp/3/download", "/memories"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
	}

	records := listAudit(t, st)
	if len(records) != 2 {
		t.Fatalf("审计条数 = %d，期望 2（终端与下载，列表不记）", len(records))
	}
}

// Bearer 走管理面上传端点时，操作者应该是令牌而不是管理员。
func TestAuditMutationsAttributesTokenPrincipal(t *testing.T) {
	st := newTestStore(t)
	handler := newAuditedMux(st, func(mux *http.ServeMux) {
		mux.HandleFunc("POST /sftp/{hostID}/upload", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) })
	})
	request := httptest.NewRequest(http.MethodPost, "/sftp/web/upload", nil)
	request = request.WithContext(context.WithValue(request.Context(), tokenPrincipalKey{}, TokenPrincipal{ID: 42, Name: "agent-x"}))
	handler.ServeHTTP(httptest.NewRecorder(), request)

	records := listAudit(t, st)
	if len(records) != 1 {
		t.Fatalf("审计条数 = %d", len(records))
	}
	if records[0].Source != store.AuditSourceToken {
		t.Fatalf("source = %q，期望 %q", records[0].Source, store.AuditSourceToken)
	}
	if !records[0].TokenID.Valid || records[0].TokenID.Int64 != 42 {
		t.Fatalf("令牌 id = %+v", records[0].TokenID)
	}
	if !records[0].TokenName.Valid || records[0].TokenName.String != "agent-x" {
		t.Fatalf("令牌名 = %+v", records[0].TokenName)
	}
}

func TestAuditMutationsRedactsSensitiveQuery(t *testing.T) {
	st := newTestStore(t)
	handler := newAuditedMux(st, func(mux *http.ServeMux) {
		mux.HandleFunc("POST /probe", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	})
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/probe?password=hunter2&path=/tmp/x", nil))

	records := listAudit(t, st)
	if len(records) != 1 {
		t.Fatalf("审计条数 = %d", len(records))
	}
	if strings.Contains(records[0].ParamsJSON, "hunter2") {
		t.Fatalf("口令进了审计: %s", records[0].ParamsJSON)
	}
	if !strings.Contains(records[0].ParamsJSON, "%3Credacted%3E") && !strings.Contains(records[0].ParamsJSON, "<redacted>") {
		t.Fatalf("敏感参数未打码: %s", records[0].ParamsJSON)
	}
}

// WebSocket 终端靠 w.(http.Hijacker) 接管连接；审计的 ResponseWriter 包装器
// 一旦没实现 Hijack，终端会在握手时直接失败。这条测试钉住包装器的接口面。
func TestAuditMutationsKeepsHijackWorking(t *testing.T) {
	st := newTestStore(t)
	handler := newAuditedMux(st, func(mux *http.ServeMux) {
		mux.HandleFunc("GET /ws/terminal", func(w http.ResponseWriter, r *http.Request) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				t.Error("包装后的 ResponseWriter 不再实现 http.Hijacker")
				return
			}
			conn, _, err := hijacker.Hijack()
			if err != nil {
				t.Errorf("hijack 失败: %v", err)
				return
			}
			conn.Close()
		})
	})
	server := httptest.NewServer(handler)
	defer server.Close()

	// 连接被接管后 HTTP 客户端拿不到正常响应，这里关心的是 handler 能拿到 Hijacker。
	resp, err := http.Get(server.URL + "/ws/terminal")
	if err == nil {
		resp.Body.Close()
	}

	// 终端会话本身是一条敏感读操作，审计要记下来，状态应是 101（协议已升级）。
	//
	// 这里要等一下：客户端在连接被 hijack 的瞬间就返回了，而中间件是在 handler
	// 返回之后才写审计，两者存在竞态。轮询到写入为止，别用固定 sleep 赌。
	var records []store.Audit
	deadline := time.Now().Add(2 * time.Second)
	for {
		records = listAudit(t, st)
		if len(records) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(records) != 1 {
		t.Fatalf("终端会话审计条数 = %d，期望 1", len(records))
	}
	if records[0].Tool != "GET /ws/terminal" || !strings.Contains(records[0].ParamsJSON, `"status":101`) {
		t.Fatalf("终端审计记录异常: tool=%q params=%s", records[0].Tool, records[0].ParamsJSON)
	}
}

// 未匹配到任何路由时 r.Pattern 为空，中间件必须安静返回，不能写一条空 action 的记录。
func TestAuditMutationsSkipsUnmatchedRoute(t *testing.T) {
	st := newTestStore(t)
	handler := newAuditedMux(st, func(mux *http.ServeMux) {})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/nope", nil))
	if records := listAudit(t, st); len(records) != 0 {
		t.Fatalf("未匹配路由不应写审计，得到 %d 条", len(records))
	}
}

// 审计写入不能影响业务响应：Store 为 nil 时也必须正常返回。
func TestAuditMutationsToleratesMissingStore(t *testing.T) {
	handler := newAuditedMux(nil, func(mux *http.ServeMux) {
		mux.HandleFunc("POST /hosts", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) })
	})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/hosts", nil))
	if recorder.Code != http.StatusCreated {
		t.Fatalf("状态码 = %d", recorder.Code)
	}
}

func TestTrustedIP(t *testing.T) {
	_, network, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if !trustedIP(net.ParseIP("10.1.2.3"), []*net.IPNet{network}) {
		t.Fatal("网段内的地址应被信任")
	}
	if trustedIP(net.ParseIP("11.1.2.3"), []*net.IPNet{network}) {
		t.Fatal("网段外的地址不应被信任")
	}
	if trustedIP(net.ParseIP("10.1.2.3"), nil) {
		t.Fatal("空列表不应信任任何地址")
	}
}

// 归档的语义是「断开连接、停止监控、对令牌与界面不再可见」，
// 文件浏览、下载与终端都不能成为它的后门。
func TestArchivedHostIsUnreachableFromWebSurfaces(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	host, err := st.CreateHost(ctx, store.Host{Name: "old-box", Addr: "127.0.0.1", Port: 22, Username: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.ArchiveHost(ctx, host.ID, 1700000000); err != nil {
		t.Fatal(err)
	}

	// Pool 传 nil：只要归档检查漏掉，就会走到建连那一步直接 panic，
	// 测试失败得很明显，不会静默放过。
	api := &API{Store: st}

	listRequest := httptest.NewRequest(http.MethodGet, "/sftp/"+strconv.FormatInt(host.ID, 10)+"/list", nil)
	listRequest.SetPathValue("hostID", strconv.FormatInt(host.ID, 10))
	listRecorder := httptest.NewRecorder()
	api.sftpList(listRecorder, listRequest)
	if listRecorder.Code == http.StatusOK {
		t.Fatalf("归档主机仍可列目录，状态码 %d", listRecorder.Code)
	}

	downloadRequest := httptest.NewRequest(http.MethodGet, "/sftp/"+strconv.FormatInt(host.ID, 10)+"/download", nil)
	downloadRequest.SetPathValue("hostID", strconv.FormatInt(host.ID, 10))
	downloadRecorder := httptest.NewRecorder()
	api.sftpDownload(downloadRecorder, downloadRequest)
	if downloadRecorder.Code == http.StatusOK {
		t.Fatal("归档主机仍可下载文件")
	}

	terminalRequest := httptest.NewRequest(http.MethodGet, "/ws/terminal?host=old-box", nil)
	terminalRecorder := httptest.NewRecorder()
	api.terminal(terminalRecorder, terminalRequest)
	if terminalRecorder.Code != http.StatusConflict {
		t.Fatalf("归档主机的终端状态码 = %d，期望 409", terminalRecorder.Code)
	}
}
