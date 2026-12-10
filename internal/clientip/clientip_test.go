package clientip

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResolveHonorsForwardedForOnlyFromTrustedProxy(t *testing.T) {
	_, network, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	trusted := []*net.IPNet{network}
	cases := []struct {
		name      string
		trusted   []*net.IPNet
		remote    string
		forwarded string
		want      string
	}{
		{name: "受信代理透传真实来源", trusted: trusted, remote: "10.1.2.3:1000", forwarded: "203.0.113.9, 10.1.2.3", want: "203.0.113.9"},
		{name: "受信代理未带头", trusted: trusted, remote: "10.1.2.3:1000", want: "10.1.2.3"},
		{name: "多级代理跳过受信网段", trusted: trusted, remote: "10.1.2.3:1000", forwarded: "203.0.113.9, 10.9.9.9, 10.1.2.3", want: "203.0.113.9"},
		{name: "无法解析的转发地址退回对端", trusted: trusted, remote: "10.1.2.3:1000", forwarded: "garbage", want: "10.1.2.3"},
		{name: "非受信对端伪造转发头无效", trusted: nil, remote: "198.51.100.7:1000", forwarded: "1.1.1.1", want: "198.51.100.7"},
		{name: "对端在受信网段但不带端口", trusted: trusted, remote: "10.1.2.3", forwarded: "203.0.113.9", want: "203.0.113.9"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.RemoteAddr = test.remote
			if test.forwarded != "" {
				request.Header.Set("X-Forwarded-For", test.forwarded)
			}
			if got := Resolve(request, test.trusted); got != test.want {
				t.Fatalf("Resolve = %q，期望 %q", got, test.want)
			}
		})
	}
}

func TestTrusted(t *testing.T) {
	_, network, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if !Trusted(net.ParseIP("10.1.2.3"), []*net.IPNet{network}) {
		t.Fatal("网段内的地址应被信任")
	}
	if Trusted(net.ParseIP("11.1.2.3"), []*net.IPNet{network}) {
		t.Fatal("网段外的地址不应被信任")
	}
	if Trusted(net.ParseIP("10.1.2.3"), nil) {
		t.Fatal("空列表不应信任任何地址")
	}
}

// IsHTTPS 同时决定会话 Cookie 的 Secure 标记与 HSTS，单独钉一遍。
func TestIsHTTPS(t *testing.T) {
	if IsHTTPS(httptest.NewRequest(http.MethodGet, "/", nil), nil) {
		t.Fatal("明文请求不应判为 HTTPS")
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-Forwarded-Proto", "https")
	if !IsHTTPS(request, nil) {
		t.Fatal("未配置受信代理时应沿用旧行为")
	}
	tlsRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	tlsRequest.TLS = &tls.ConnectionState{}
	if !IsHTTPS(tlsRequest, nil) {
		t.Fatal("直连 TLS 应判为 HTTPS")
	}
}
