package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 注册请求的构造与录屏：只在本文件用，避免和 server_test.go 的辅助函数重名。
func httptestRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(body))
	request.RemoteAddr = "203.0.113.9:5000"
	return request
}

func newRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func TestWindowLimiterAllowsUpToLimit(t *testing.T) {
	limiter := newWindowLimiter(3, time.Minute)
	now := time.Unix(1700000000, 0)
	limiter.now = func() time.Time { return now }

	for i := 1; i <= 3; i++ {
		if ok, _ := limiter.allow("1.2.3.4"); !ok {
			t.Fatalf("第 %d 次应放行", i)
		}
	}
	ok, wait := limiter.allow("1.2.3.4")
	if ok {
		t.Fatal("超过上限应拒绝")
	}
	if wait <= 0 || wait > time.Minute {
		t.Fatalf("等待时长异常: %v", wait)
	}
	// 其它来源不受影响
	if ok, _ := limiter.allow("5.6.7.8"); !ok {
		t.Fatal("其它来源被误限速")
	}
	// 窗口翻页后恢复
	now = now.Add(time.Minute + time.Second)
	if ok, _ := limiter.allow("1.2.3.4"); !ok {
		t.Fatal("新窗口应恢复放行")
	}
}

func TestRegisterClientRateLimited(t *testing.T) {
	server, st := newTestServer(t)
	body := `{"client_name":"c","redirect_uris":["http://127.0.0.1:1234/cb"],"token_endpoint_auth_method":"none"}`
	var last int
	for i := 0; i <= registerLimit; i++ {
		request := httptestRequest(t, body)
		recorder := newRecorder()
		server.RegisterClient(recorder, request)
		last = recorder.Code
	}
	if last != 429 {
		t.Fatalf("第 %d 次注册状态码 = %d，期望 429", registerLimit+1, last)
	}
	// 被限速后不能再写库：客户端数应停在 registerLimit
	total, err := st.CountOAuthClients(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if total != int64(registerLimit) {
		t.Fatalf("注册客户端数 = %d，期望 %d", total, registerLimit)
	}
}
