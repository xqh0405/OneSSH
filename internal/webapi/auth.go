package webapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"onessh/internal/store"
	"onessh/internal/toolgroups"
)

// TokenPrincipal 是用 MCP 令牌（Bearer）访问管理面时的身份。
// 令牌目前只允许走「大文件上传」这一个端点，所以这份身份也只活在对应请求的 context 里。
type TokenPrincipal struct {
	ID            int64
	Name          string
	AllHosts      bool
	DisabledTools []string
	Hosts         map[string]struct{}
}

type tokenPrincipalKey struct{}

// TokenFromRequest 取出当前请求的令牌身份；管理员会话登录的请求返回 false。
func TokenFromRequest(r *http.Request) (TokenPrincipal, bool) {
	p, ok := r.Context().Value(tokenPrincipalKey{}).(TokenPrincipal)
	return p, ok
}

// CheckUpload 判断令牌能否往目标主机写文件。主机授权来自 token_hosts；
// 令牌若整体禁用了 files 工具组，上传也一并关掉——不能靠 HTTP 绕过 MCP 侧的禁用。
func (p TokenPrincipal) CheckUpload(host string) error {
	disabled, err := toolgroups.ParseList(p.DisabledTools)
	if err != nil {
		// 解析不出禁用列表时 fail-closed：宁可拒绝，也不把被禁的能力放开。
		return fmt.Errorf("令牌 %s 的工具禁用列表无法解析", p.Name)
	}
	if !disabled.Enabled(toolgroups.Files) {
		return fmt.Errorf("令牌 %s 已禁用文件读写", p.Name)
	}
	if p.AllHosts {
		return nil
	}
	if _, ok := p.Hosts[host]; !ok {
		return fmt.Errorf("host not authorized: %s", host)
	}
	return nil
}

type AdminAuth struct {
	password string
	key      []byte
	store    *store.Store
}

func NewAdminAuth(password string, masterKey []byte, st *store.Store) *AdminAuth {
	sum := sha256.Sum256(append(append([]byte{}, masterKey...), []byte("onessh-admin-session")...))
	return &AdminAuth{password: password, key: sum[:], store: st}
}
func (a *AdminAuth) Login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if json.NewDecoder(r.Body).Decode(&in) != nil || subtle.ConstantTimeCompare([]byte(in.Password), []byte(a.password)) != 1 {
		http.Error(w, "密码错误", http.StatusUnauthorized)
		return
	}
	exp := time.Now().Add(24 * time.Hour).Unix()
	msg := strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(msg))
	value := msg + "." + hex.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{Name: "onessh_session", Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: requestIsHTTPS(r), MaxAge: 86400})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	forwardedProto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(forwardedProto, "https")
}
func (a *AdminAuth) valid(r *http.Request) bool {
	c, err := r.Cookie("onessh_session")
	if err != nil {
		return false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	got, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(parts[0]))
	return hmac.Equal(got, mac.Sum(nil))
}

// uploadPath 只匹配上传端点。Require 跑在 StripPrefix 之后，这里拿到的是去掉 /api/v1 的路径。
// 主机段允许名字和 id 两种写法，Agent 手里只有 hosts_list 返回的名字。
var uploadPath = regexp.MustCompile(`^/sftp/[^/]+/upload$`)

func (a *AdminAuth) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.valid(r) {
			next.ServeHTTP(w, r)
			return
		}
		principal, ok := a.bearer(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// 令牌只放行大文件上传。管理面的其余能力（主机配置、密钥、令牌管理）仍然只认管理员会话，
		// 否则一把交给 Agent 的令牌就等于管理员。
		if !uploadPath.MatchString(r.URL.Path) {
			http.Error(w, "令牌不能访问该接口", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenPrincipalKey{}, principal)))
	})
}

// bearer 用 MCP 令牌校验 Authorization 头：查不到、已过期、绑定的主机都被归档都算未认证。
// 手动令牌与 OAuth 发放的令牌都接受——Agent 上传用的正是后者，两者同样受 token_hosts 约束。
func (a *AdminAuth) bearer(r *http.Request) (TokenPrincipal, bool) {
	if a.store == nil {
		return TokenPrincipal{}, false
	}
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return TokenPrincipal{}, false
	}
	token, hosts, err := a.store.FindToken(r.Context(), store.TokenHash(fields[1]))
	if err != nil {
		return TokenPrincipal{}, false
	}
	p := TokenPrincipal{ID: token.ID, Name: token.Name, AllHosts: token.AllHosts, DisabledTools: token.DisabledTools, Hosts: make(map[string]struct{}, len(hosts))}
	for _, h := range hosts {
		p.Hosts[h.Name] = struct{}{}
	}
	return p, true
}
