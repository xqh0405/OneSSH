package webapi

import (
	"net"
	"net/http"
	"strings"
)

// SecurityHeaders 给所有响应补上安全相关的响应头。
//
// 放在最外层（包住整个 mux）而不是逐个 handler：新增端点时不用记得加这些头，
// 漏一处就少一道防线。`frame-ancestors` 仍由 web.Handler 单独负责——它只对页面有意义。
//
// 这里没有加 CSP 的 `script-src`：前端是 Vite 产物、含内联引导脚本，收紧 script-src
// 需要先给内联脚本算 hash 并跟着构建维护，那是单独一件活；先把「不缺就生效」的头补上。
func SecurityHeaders(next http.Handler, trustedProxies []*net.IPNet) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		// 不让浏览器把 JSON / 纯文本嗅探成 HTML 执行。
		header.Set("X-Content-Type-Options", "nosniff")
		// 管理面 URL 里带主机 id 与文件路径，跨站跳转时不要把完整来源送出去。
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		// 只在确实走 HTTPS 时才发 HSTS：明文部署发这个头会让浏览器把域名锁死在 HTTPS，
		// 用户直接打不开页面，属于「加固把自己锁在门外」的典型。
		if requestIsHTTPS(r, trustedProxies) {
			header.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// requestIsHTTPS 判断这次请求对外是不是 HTTPS。
//
// 直连 TLS 直接为真；否则看反向代理透传的 X-Forwarded-Proto。配了受信代理时要求
// 直连对端在名单内——否则任意客户端都能自报 https；没配时沿用旧行为，否则现有反代
// 部署的会话 Cookie 会静默丢掉 Secure 标记。
func requestIsHTTPS(r *http.Request, trustedProxies []*net.IPNet) bool {
	if r.TLS != nil {
		return true
	}
	forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	if !strings.EqualFold(forwarded, "https") {
		return false
	}
	if len(trustedProxies) == 0 {
		return true
	}
	peer := peerIP(r)
	return peer != nil && trustedIP(peer, trustedProxies)
}

// peerIP 取直连对端的地址（去掉端口）。解析不出来时返回 nil。
func peerIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	return net.ParseIP(host)
}
