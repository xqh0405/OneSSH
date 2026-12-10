package webapi

import (
	"bytes"
	"context"
	"net"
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
	a := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), nil, nil)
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
	a := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), nil, nil)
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
	a := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), st, nil)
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
	a := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), st, nil)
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

// tryLogin 用固定来源与口令打一次登录，返回响应。
func tryLogin(t *testing.T, a *AdminAuth, remote, password string) *httptest.ResponseRecorder {
	t.Helper()
	body := bytes.NewBufferString(`{"password":"` + password + `"}`)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/login", body)
	request.RemoteAddr = remote
	recorder := httptest.NewRecorder()
	a.Login(recorder, request)
	return recorder
}

func TestAdminLoginRateLimitsFailures(t *testing.T) {
	st := newTestStore(t)
	const password = "correct-horse-battery"
	a := NewAdminAuth(password, bytes.Repeat([]byte{1}, 32), st, nil)

	for i := 0; i < loginMaxFailures; i++ {
		if code := tryLogin(t, a, "1.2.3.4:5000", "wrong").Code; code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败的状态码 = %d，期望 401", i+1, code)
		}
	}
	limited := tryLogin(t, a, "1.2.3.4:5000", password)
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("超过失败次数后应返回 429，得到 %d", limited.Code)
	}
	if limited.Header().Get("Retry-After") == "" {
		t.Fatal("429 响应缺少 Retry-After")
	}
	// 限速按来源隔离：换一个地址仍然可以登录，否则攻击者能把你锁在门外
	if code := tryLogin(t, a, "5.6.7.8:6000", password).Code; code != http.StatusOK {
		t.Fatalf("其它来源登录状态码 = %d，期望 200", code)
	}

	// 审计：失败的 5 次都要留痕，被限速的那次不写（否则攻击者能撑爆审计表）
	list, err := st.ListAudit(context.Background(), nil, nil, nil, nil, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	failures := 0
	for _, record := range list {
		if record.Tool != "POST /login" {
			continue
		}
		if record.Source != store.AuditSourceAdmin {
			t.Fatalf("登录审计来源 = %q，期望 %q", record.Source, store.AuditSourceAdmin)
		}
		if !record.OK {
			failures++
		}
	}
	if failures != loginMaxFailures {
		t.Fatalf("失败审计条数 = %d，期望 %d（被限速的请求不应记录）", failures, loginMaxFailures)
	}
}

func TestAdminLoginSuccessResetsLimiter(t *testing.T) {
	a := NewAdminAuth("correct-horse-battery", bytes.Repeat([]byte{1}, 32), nil, nil)
	for i := 1; i < loginMaxFailures; i++ {
		tryLogin(t, a, "9.9.9.9:1000", "wrong")
	}
	if code := tryLogin(t, a, "9.9.9.9:1000", "correct-horse-battery").Code; code != http.StatusOK {
		t.Fatalf("正确口令状态码 = %d，期望 200", code)
	}
	// 成功之后不该残留计数：再错几次仍然享受免费额度
	for i := 1; i < loginMaxFailures; i++ {
		if code := tryLogin(t, a, "9.9.9.9:1000", "wrong").Code; code != http.StatusUnauthorized {
			t.Fatalf("成功登录后第 %d 次失败被误限速，状态码 %d", i+1, code)
		}
	}
}

func TestClientIPHonorsForwardedForOnlyFromTrustedProxy(t *testing.T) {
	_, network, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	trusted := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), nil, []*net.IPNet{network})
	untrusted := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), nil, nil)
	cases := []struct {
		name      string
		auth      *AdminAuth
		remote    string
		forwarded string
		want      string
	}{
		{name: "受信代理透传真实来源", auth: trusted, remote: "10.1.2.3:1000", forwarded: "203.0.113.9, 10.1.2.3", want: "203.0.113.9"},
		{name: "受信代理未带头", auth: trusted, remote: "10.1.2.3:1000", want: "10.1.2.3"},
		{name: "多级代理跳过受信网段", auth: trusted, remote: "10.1.2.3:1000", forwarded: "203.0.113.9, 10.9.9.9, 10.1.2.3", want: "203.0.113.9"},
		{name: "无法解析的转发地址退回对端", auth: trusted, remote: "10.1.2.3:1000", forwarded: "garbage", want: "10.1.2.3"},
		{name: "非受信对端伪造转发头无效", auth: untrusted, remote: "198.51.100.7:1000", forwarded: "1.1.1.1", want: "198.51.100.7"},
		{name: "对端在受信网段但不带端口", auth: trusted, remote: "10.1.2.3", forwarded: "203.0.113.9", want: "203.0.113.9"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/login", nil)
			request.RemoteAddr = test.remote
			if test.forwarded != "" {
				request.Header.Set("X-Forwarded-For", test.forwarded)
			}
			if got := test.auth.clientIP(request); got != test.want {
				t.Fatalf("clientIP = %q，期望 %q", got, test.want)
			}
		})
	}
}

// 口令比较必须先压成定长摘要：ConstantTimeCompare 在长度不等时立即返回，
// 直接比原文等于把口令长度泄露给计时侧信道。
func TestPasswordDigestHidesLength(t *testing.T) {
	short := passwordDigest("a")
	long := passwordDigest("a-very-long-password-value")
	if len(short) != len(long) {
		t.Fatalf("摘要长度不一致: %d vs %d", len(short), len(long))
	}
	if short == long {
		t.Fatal("不同口令产生相同摘要")
	}
	if passwordDigest("a") != short {
		t.Fatal("同一口令摘要不稳定")
	}
}
