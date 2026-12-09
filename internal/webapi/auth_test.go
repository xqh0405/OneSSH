package webapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"onessh/internal/store"
)

func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestAdminLoginCookie(t *testing.T) {
	a := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), nil)
	rr := httptest.NewRecorder()
	a.Login(rr, httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"password":"pw"}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("登录状态码 %d", rr.Code)
	}
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("未设置 cookie")
	}
	if cookies[0].Secure {
		t.Fatal("HTTP 登录不应设置 Secure cookie")
	}
	protected := a.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookies[0])
	ok := httptest.NewRecorder()
	protected.ServeHTTP(ok, req)
	if ok.Code != http.StatusNoContent {
		t.Fatalf("鉴权状态码 %d", ok.Code)
	}
}

func TestAdminLoginCookieSecureForHTTPS(t *testing.T) {
	a := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), nil)
	for _, test := range []struct {
		name           string
		target         string
		forwardedProto string
		wantSecure     bool
	}{
		{name: "direct HTTPS", target: "https://onessh.example/api/v1/login", wantSecure: true},
		{name: "trusted HTTPS proxy", target: "http://onessh.internal/api/v1/login", forwardedProto: "https", wantSecure: true},
		{name: "plain HTTP proxy", target: "http://onessh.internal/api/v1/login", forwardedProto: "http", wantSecure: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, test.target, bytes.NewBufferString(`{"password":"pw"}`))
			if test.forwardedProto != "" {
				request.Header.Set("X-Forwarded-Proto", test.forwardedProto)
			}
			response := httptest.NewRecorder()
			a.Login(response, request)
			cookies := response.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("cookie 数量 = %d", len(cookies))
			}
			if cookies[0].Secure != test.wantSecure {
				t.Fatalf("Secure = %t, want %t", cookies[0].Secure, test.wantSecure)
			}
		})
	}
}

// TestRequireBearerOnlyAllowsUpload 固定住令牌的暴露面：只有上传端点能走 Bearer，
// 管理面其余接口一旦放行，交出去的 Agent 令牌就等于管理员会话。
func TestRequireBearerOnlyAllowsUpload(t *testing.T) {
	st := newTestStore(t)
	const raw = "agent-upload-token"
	if _, err := st.CreateToken(context.Background(), store.TokenCreate{Name: "agent", Hash: store.TokenHash(raw), AllHosts: true, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	a := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), st)
	protected := a.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := TokenFromRequest(r); !ok {
			t.Error("放行时缺少令牌身份")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, test := range []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{name: "上传端点放行", method: http.MethodPost, path: "/sftp/3/upload", want: http.StatusNoContent},
		{name: "主机列表拒绝", method: http.MethodGet, path: "/hosts", want: http.StatusForbidden},
		{name: "主机写入拒绝", method: http.MethodPost, path: "/hosts", want: http.StatusForbidden},
		{name: "下载端点拒绝", method: http.MethodGet, path: "/sftp/3/download", want: http.StatusForbidden},
		{name: "主机名形式的上传放行", method: http.MethodPost, path: "/sftp/web/upload", want: http.StatusNoContent},
		{name: "缺少主机段拒绝", method: http.MethodPost, path: "/sftp/upload", want: http.StatusForbidden},
		{name: "上传路径多一段拒绝", method: http.MethodPost, path: "/sftp/web/upload/extra", want: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, test.path, nil)
			req.Header.Set("Authorization", "Bearer "+raw)
			rr := httptest.NewRecorder()
			protected.ServeHTTP(rr, req)
			if rr.Code != test.want {
				t.Fatalf("状态码 %d, want %d", rr.Code, test.want)
			}
		})
	}
}

func TestRequireRejectsUnknownBearer(t *testing.T) {
	st := newTestStore(t)
	a := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), st)
	protected := a.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	req := httptest.NewRequest(http.MethodPost, "/sftp/1/upload", nil)
	req.Header.Set("Authorization", "Bearer 不存在的令牌")
	rr := httptest.NewRecorder()
	protected.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("状态码 %d, want %d", rr.Code, http.StatusUnauthorized)
	}
}

func TestTokenPrincipalCheckUpload(t *testing.T) {
	for _, test := range []struct {
		name    string
		p       TokenPrincipal
		host    string
		wantErr bool
	}{
		{name: "全主机令牌放行", p: TokenPrincipal{Name: "a", AllHosts: true}, host: "web"},
		{name: "绑定主机放行", p: TokenPrincipal{Name: "a", Hosts: map[string]struct{}{"web": {}}}, host: "web"},
		{name: "未绑定主机拒绝", p: TokenPrincipal{Name: "a", Hosts: map[string]struct{}{"db": {}}}, host: "web", wantErr: true},
		{name: "禁用 files 组拒绝", p: TokenPrincipal{Name: "a", AllHosts: true, DisabledTools: []string{"files"}}, host: "web", wantErr: true},
		{name: "禁用列表非法时拒绝", p: TokenPrincipal{Name: "a", AllHosts: true, DisabledTools: []string{"不存在的组"}}, host: "web", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.p.CheckUpload(test.host)
			if (err != nil) != test.wantErr {
				t.Fatalf("err = %v, wantErr = %t", err, test.wantErr)
			}
		})
	}
}
