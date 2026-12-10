package webapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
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
	// fingerprintKey 用于「口令是否换过」的判据，与主密钥绑定但不与会话签名共用。
	fingerprintKey []byte
	store          *store.Store
	limiter        *loginLimiter
	// trustedProxies 决定 X-Forwarded-For 能否被采信；为空表示只认直连对端。
	trustedProxies []*net.IPNet
}

func NewAdminAuth(password string, masterKey []byte, st *store.Store, trustedProxies []*net.IPNet) *AdminAuth {
	sum := sha256.Sum256(append(append([]byte{}, masterKey...), []byte("onessh-admin-session")...))
	// 指纹 key 与会话签名 key 分开派生：两处用途不同，混用会让一处泄漏扩散到另一处。
	fingerprintSum := sha256.Sum256(append(append([]byte{}, masterKey...), []byte("onessh-admin-password-fingerprint")...))
	return &AdminAuth{
		password:       password,
		key:            sum[:],
		fingerprintKey: fingerprintSum[:],
		store:          st,
		limiter:        newLoginLimiter(),
		trustedProxies: trustedProxies,
	}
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
	if a.store == nil {
		// 没有存储就没有可吊销的会话；这类装配只可能出现在测试里，按失败处理不给假成功。
		http.Error(w, "会话存储不可用", http.StatusInternalServerError)
		return
	}
	// 授权成功后才记录指纹：首次登录前如果没有这一行，在这里补上；
	// 口令换过则顺带把全部旧会话踢掉。
	if _, err := a.store.SyncAdminPasswordFingerprint(r.Context(), a.PasswordFingerprint()); err != nil {
		http.Error(w, "无法校验管理员口令指纹", http.StatusInternalServerError)
		return
	}
	exp := time.Now().Add(adminSessionTTL).Unix()
	sessionID, err := newSessionID()
	if err != nil {
		http.Error(w, "无法生成会话标识", http.StatusInternalServerError)
		return
	}
	if err = a.store.CreateAdminSession(r.Context(), sessionID, time.Now().Unix(), exp); err != nil {
		http.Error(w, "无法保存会话", http.StatusInternalServerError)
		return
	}
	writeAdminAudit(a.store, adminActorName, 0, "POST /login", loginAuditDetail(client, "ok"), true, 0)
	http.SetCookie(w, &http.Cookie{Name: adminSessionCookie, Value: a.signSession(sessionID, exp), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: requestIsHTTPS(r, a.trustedProxies), MaxAge: int(adminSessionTTL.Seconds())})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// Logout 删掉服务端会话并清 Cookie。会话无效时也返回 204：
// 登出是幂等动作，没必要让客户端为了「已经登出」处理一个错误分支。
func (a *AdminAuth) Logout(w http.ResponseWriter, r *http.Request) {
	if id, _, ok := a.parseSessionCookie(r); ok && a.store != nil {
		_ = a.store.DeleteAdminSession(r.Context(), id)
	}
	http.SetCookie(w, &http.Cookie{Name: adminSessionCookie, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: requestIsHTTPS(r, a.trustedProxies), MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}

const (
	adminSessionCookie = "onessh_session"
	adminSessionTTL    = 24 * time.Hour
)

// PasswordFingerprint 用来判断「口令是否换过」。
//
// 用主密钥派生的 key 做 HMAC，而不是直接哈希口令：这个值要落库，若用裸 SHA-256，
// 数据库泄露就等于给攻击者递了一个可离线爆破口令的快速校验器。主密钥不在库里，
// 所以拿到库的人无法验证猜测。
func (a *AdminAuth) PasswordFingerprint() string {
	mac := hmac.New(sha256.New, a.fingerprintKey)
	mac.Write([]byte(a.password))
	return hex.EncodeToString(mac.Sum(nil))
}

// newSessionID 生成会话标识：128 位随机，Cookie 里同时带签名，两层都过才认。
func newSessionID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// signSession 生成 Cookie 值 `会话id.过期时间.hmac`。签名覆盖 id 与过期时间，
// 两者任一被改都会验签失败；而能不能登录最终还要查 admin_sessions 那一行。
func (a *AdminAuth) signSession(id string, exp int64) string {
	msg := id + "." + strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(msg))
	return msg + "." + hex.EncodeToString(mac.Sum(nil))
}

// parseSessionCookie 拆 Cookie 并验签，不查库。第二返回值是过期时间。
func (a *AdminAuth) parseSessionCookie(r *http.Request) (string, int64, bool) {
	cookie, err := r.Cookie(adminSessionCookie)
	if err != nil {
		return "", 0, false
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 3 {
		return "", 0, false
	}
	id, expText, signature := parts[0], parts[1], parts[2]
	exp, err := strconv.ParseInt(expText, 10, 64)
	if err != nil || exp < time.Now().Unix() {
		return "", 0, false
	}
	got, err := hex.DecodeString(signature)
	if err != nil {
		return "", 0, false
	}
	mac := hmac.New(sha256.New, a.key)
	mac.Write([]byte(id + "." + expText))
	if !hmac.Equal(got, mac.Sum(nil)) {
		return "", 0, false
	}
	return id, exp, true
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
	peer := peerIP(r)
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

// valid 先验签再查库：签名挡住伪造与篡改，查库让「登出」与「改口令」立刻生效。
// store 为空时 fail-closed——没有服务端会话状态就不认任何 Cookie。
func (a *AdminAuth) valid(r *http.Request) bool {
	id, _, ok := a.parseSessionCookie(r)
	if !ok || a.store == nil {
		return false
	}
	valid, err := a.store.AdminSessionValid(r.Context(), id, time.Now().Unix())
	return err == nil && valid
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
