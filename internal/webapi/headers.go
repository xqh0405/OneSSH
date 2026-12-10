package webapi

import (
	"net"
	"net/http"

	"onessh/internal/clientip"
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
		if clientip.IsHTTPS(r, trustedProxies) {
			header.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}
