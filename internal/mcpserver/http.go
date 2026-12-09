package mcpserver

import (
	"context"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"onessh/internal/store"
)

type baseURLKey struct{}

// withBaseURL 把这次 HTTP 请求的来源写进 context：未配置 ONESSH_PUBLIC_URL 的部署
// 也能让 upload_ticket 拼出可直接执行的绝对地址，而不是一个 Agent 无从下手的相对路径。
// 反代透传的 X-Forwarded-Proto 决定 scheme，Host 头自带端口。
func withBaseURL(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "" {
			scheme := "http"
			if r.TLS != nil {
				scheme = "https"
			} else if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); strings.EqualFold(proto, "https") {
				scheme = "https"
			}
			r = r.WithContext(context.WithValue(r.Context(), baseURLKey{}, scheme+"://"+r.Host))
		}
		next.ServeHTTP(w, r)
	})
}

// baseURLFromContext 取出请求来源；没有就返回空串，由调用方退化成相对路径。
func baseURLFromContext(ctx context.Context) string {
	base, _ := ctx.Value(baseURLKey{}).(string)
	return base
}

func Handler(st *store.Store, s *Server, resolve ResourceResolver) http.Handler {
	return Bearer(st, resolve, withBaseURL(mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return s.MCP },
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			PropagateRequestCancellation: true,
		},
	)))
}
