package webapi

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSecurityHeadersAlwaysPresent(t *testing.T) {
	handler := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), nil)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/hosts", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := recorder.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q", got)
	}
	if got := recorder.Header().Get("Permissions-Policy"); got == "" {
		t.Fatal("缺少 Permissions-Policy")
	}
	// 明文请求不能带 HSTS：否则浏览器会把域名锁死在 HTTPS，用户直接打不开。
	if got := recorder.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("明文请求不应带 HSTS，得到 %q", got)
	}
}

func TestSecurityHeadersHSTSOnlyOverTLS(t *testing.T) {
	_, network, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		trusted   []*net.IPNet
		remote    string
		forwarded string
		tls       bool
		wantHSTS  bool
	}{
		{name: "直连 TLS", remote: "203.0.113.9:1000", tls: true, wantHSTS: true},
		{name: "受信代理透传 https", trusted: []*net.IPNet{network}, remote: "10.1.2.3:1000", forwarded: "https", wantHSTS: true},
		{name: "非受信来源自报 https 不采信", trusted: []*net.IPNet{network}, remote: "203.0.113.9:1000", forwarded: "https", wantHSTS: false},
		{name: "明文请求", remote: "10.1.2.3:1000", forwarded: "http", wantHSTS: false},
		// 没配受信代理时沿用旧行为，否则现有反代部署的 Cookie Secure 会静默消失
		{name: "未配置受信代理时沿用旧行为", remote: "203.0.113.9:1000", forwarded: "https", wantHSTS: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			handler := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), test.trusted)
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.RemoteAddr = test.remote
			if test.forwarded != "" {
				request.Header.Set("X-Forwarded-Proto", test.forwarded)
			}
			if test.tls {
				request.TLS = &tls.ConnectionState{}
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			got := recorder.Header().Get("Strict-Transport-Security")
			if (got != "") != test.wantHSTS {
				t.Fatalf("HSTS = %q, wantHSTS = %t", got, test.wantHSTS)
			}
		})
	}
}

// requestIsHTTPS 同时决定会话 Cookie 的 Secure 标记，单独钉一遍。
func TestRequestIsHTTPS(t *testing.T) {
	if requestIsHTTPS(httptest.NewRequest(http.MethodGet, "/", nil), nil) {
		t.Fatal("明文请求不应判为 HTTPS")
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	if !requestIsHTTPS(request, nil) {
		t.Fatal("未配置受信代理时应沿用旧行为")
	}
}
