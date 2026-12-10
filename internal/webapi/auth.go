package webapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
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
	limiter  *loginLimiter
	// trustedProxies 决定 X-Forwarded-For 能否被采信；为空表示只认直连对端。
	trustedProxies []*net.IPNet
}

func NewAdminAuth(password string, masterKey []byte, st *store.Store, trustedProxies []*net.IPNet) *AdminAuth {
	sum := sha256.Sum256(append(append([]byte{}, masterKey...), []byte("onessh-admin-session")...))
	return &AdminAuth{password: password, key: sum[:], store: st, limiter: newLoginLimiter(), trustedProxies: trustedProxies}
}

// passwordDigest 把口令压成定长摘要再比较。subtle.ConstantTimeCompare 在长度不等时
// 会立即返回，直接比较原文等于把口令长度泄露给计时侧信道；先哈希就把长度抹平了。
func passwordDigest(value string) [32]byte {
	return sha256.Sum256([]byte(value))
}

func (a *AdminAuth) Login(w http.ResponseWriter, r *http.Request) {
	client := a.clientIP(r)
	if wait := a.limiter.retryAfter(client); wait > 0 {
		seconds := int(wait.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		// 被限速的请求不再写审计：它们由攻击者控制频率，写进去只会把真正的记录淹掉，
		// 还能被用来撑爆磁盘。前几次失败与成功都有记录，足够还原。
		http.Error(w, fmt.Sprintf("尝试过于频繁，请 %d 秒后再试", seconds), http.StatusTooManyRequests)
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	decodeErr := json.NewDecoder(r.Body).Decode(&in)
	want := passwordDigest(a.password)
	got := passwordDigest(in.Password)
	if decodeErr != nil || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		a.limiter.fail(client)
		writeAdminAudit(a.store, adminActorName, 0, "POST /login", loginAuditDetail(client, "bad-password"), false, 0)
		http.Error(w, "密码错误", http.StatusUnauthorized)
		return
	}
	a.limiter.success(client)
	writeAdminAudit(a.store, adminActorName, 0, "POST /login", loginAuditDetail(client, "ok"), true, 0)
	exp := time.Now().Add(24 * time.Hour).Unix()
	msg := strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(msg))
	value := msg + "." + hex.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{Name: "onessh_session", Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: requestIsHTTPS(r), MaxAge: 86400})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// loginAuditDetail 是登录审计的参数摘要：只记来源与结果，绝不记口令本身，
// 也不记长度（长度本身是口令的一部分信息）。
func loginAuditDetail(client, reason string) string {
	raw, err := json.Marshal(map[string]string{"ip": client, "result": reason})
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// clientIP 取用于登录限速的来源地址。
//
// 只有当直连对端落在 ONESSH_TRUSTED_PROXIES 内时才采信 X-Forwarded-For：
// 否则任何客户端都能伪造这个头、每次换一个「IP」把限速绕过去。
// 从右往左取第一个不受信任的地址——那才是真正发起连接的下一跳，
// 更左边的是客户端自己塞进来的，不可信。
func (a *AdminAuth) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	peer := net.ParseIP(host)
	if peer == nil || !trustedIP(peer, a.trustedProxies) {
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
		if trustedIP(parsed, a.trustedProxies) {
			continue
		}
		return parsed.String()
	}
	return host
}

func trustedIP(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network != nil && network.Contains(ip) {
			return true
		}
	}
	return false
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
