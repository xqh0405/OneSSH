// Package clientip 统一解析「这次请求是谁发起的」。限速、审计与 Cookie 的 Secure 判定
// 都依赖它，而这类判定最怕两处各写一份——一边信 X-Forwarded-For 一边不信，
// 就成了绕过限速的后门。
package clientip

import (
	"net"
	"net/http"
	"strings"
)

// Peer 取直连对端的地址（去掉端口）。解析不出来时返回 nil。
func Peer(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	return net.ParseIP(host)
}

// Resolve 返回用于安全判定的客户端地址。
//
// 只有当直连对端落在 trusted 内时才采信 X-Forwarded-For：否则任何客户端都能伪造
// 这个头、每次换一个「IP」把限速绕过去。从右往左取第一个不受信任的地址——
// 那才是真正发起连接的下一跳，更左边的是客户端自己塞进来的。
func Resolve(r *http.Request, trusted []*net.IPNet) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	peer := Peer(r)
	if peer == nil || !Trusted(peer, trusted) {
		return host
	}
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded == "" {
		return host
	}
	parts := strings.Split(forwarded, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		if candidate == "" {
			continue
		}
		parsed := net.ParseIP(candidate)
		if parsed == nil {
			// 受信任的代理写出了无法解析的地址，说明配置有问题；退回对端地址，
			// 不让一个任意字符串成为限速的 key。
			return host
		}
		if Trusted(parsed, trusted) {
			continue
		}
		return parsed.String()
	}
	return host
}

// Trusted 判断地址是否落在受信代理网段内。
func Trusted(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// IsHTTPS 判断这次请求对外是不是 HTTPS。
//
// 直连 TLS 直接为真；否则看反向代理透传的 X-Forwarded-Proto。配了受信代理时要求
// 直连对端在名单内；没配时沿用旧行为，否则现有反代部署的会话 Cookie 会静默丢掉
// Secure 标记。
func IsHTTPS(r *http.Request, trusted []*net.IPNet) bool {
	if r.TLS != nil {
		return true
	}
	forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	if !strings.EqualFold(forwarded, "https") {
		return false
	}
	if len(trusted) == 0 {
		return true
	}
	peer := Peer(r)
	return peer != nil && Trusted(peer, trusted)
}
