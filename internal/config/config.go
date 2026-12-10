package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"onessh/internal/toolgroups"
)

// MinAdminPasswordLength 是管理员口令的最小长度。登录限速只能挡住在线爆破，
// 挡不住一次猜中的弱口令；下限放在启动时校验，配错了立刻暴露而不是等被猜中。
const MinAdminPasswordLength = 12

type Config struct {
	MasterKey       []byte
	AdminPassword   string
	Listen          string
	DataDir         string
	PublicURL       string
	PollInterval    time.Duration
	EmbeddingAPIURL string
	EmbeddingAPIKey string
	EmbeddingModel  string
	SearchHelper    bool
	MCPApps         bool
	DisabledTools   toolgroups.Disabled
	// AuditRetentionDays 是审计记录的保留天数，0 表示永久保留。
	AuditRetentionDays int
	// AllowDestructive 关闭破坏性命令护栏（rm / dd / shutdown 等）。默认关闭拦截开关，
	// 也就是默认拦截；需要让 Agent 做清理类操作时由运维显式打开。
	AllowDestructive bool
	// TrustedProxies 是允许采信 X-Forwarded-For 的来源网段，目前用于管理登录限速
	// 的来源识别。为空表示不采信任何转发头——放在反代后面的部署必须显式配置，
	// 否则所有客户端都会被当成反代的 IP（限速退化成全局共享一个额度）。
	// 注意这里只影响「谁来当限速的 key」；Cookie 的 Secure 判定仍直接看
	// X-Forwarded-Proto，因为伪造它只能影响攻击者自己那条响应，危害不对等。
	TrustedProxies []*net.IPNet
}

func Load() (Config, error) {
	var cfg Config
	keyHex := os.Getenv("ONESSH_MASTER_KEY")
	// ONESSH_MASTER_KEY_FILE 允许把主密钥放在只读文件中（如 Docker secrets、
	// systemd credential），避免明文出现在环境变量。两者互斥：同时设置时无法判断
	// 运维意图，用错主密钥只会在解密凭据时才暴露，因此启动即拒绝。
	if file := os.Getenv("ONESSH_MASTER_KEY_FILE"); file != "" {
		if keyHex != "" {
			return cfg, errors.New("ONESSH_MASTER_KEY 与 ONESSH_MASTER_KEY_FILE 只能设置其一")
		}
		// 路径由运维通过环境变量或 Docker secret 指定，能改它的人已经拥有本进程；
		// 这里不存在「不可信输入决定读哪个文件」的问题。
		b, err := os.ReadFile(file) //#nosec G703 -- 路径来自运维配置，能改它的人已拥有本进程
		if err != nil {
			return cfg, fmt.Errorf("读取 ONESSH_MASTER_KEY_FILE: %w", err)
		}
		keyHex = strings.TrimSpace(string(b))
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return cfg, errors.New("ONESSH_MASTER_KEY 或 ONESSH_MASTER_KEY_FILE 必须是 64 位十六进制字符串；可用 openssl rand -hex 32 生成")
	}
	cfg.MasterKey = key
	cfg.AdminPassword = os.Getenv("ONESSH_ADMIN_PASSWORD")
	if cfg.AdminPassword == "" {
		return cfg, errors.New("ONESSH_ADMIN_PASSWORD 不能为空")
	}
	if n := utf8.RuneCountInString(cfg.AdminPassword); n < MinAdminPasswordLength {
		return cfg, fmt.Errorf("ONESSH_ADMIN_PASSWORD 至少 %d 个字符（当前 %d 个）：管理员口令是进入全部主机配置与凭据的唯一凭据", MinAdminPasswordLength, n)
	}
	cfg.Listen = envDefault("ONESSH_LISTEN", ":8866")
	cfg.DataDir = envDefault("ONESSH_DATA_DIR", "/data")
	cfg.PublicURL = os.Getenv("ONESSH_PUBLIC_URL")
	cfg.EmbeddingAPIURL = strings.TrimRight(os.Getenv("ONESSH_EMBEDDING_API_URL"), "/")
	cfg.EmbeddingAPIKey = os.Getenv("ONESSH_EMBEDDING_API_KEY")
	cfg.EmbeddingModel = os.Getenv("ONESSH_EMBEDDING_MODEL")
	switch envDefault("ONESSH_SEARCH_HELPER", "auto") {
	case "auto":
		cfg.SearchHelper = true
	case "off":
	default:
		return cfg, errors.New("ONESSH_SEARCH_HELPER 只接受 auto 或 off")
	}
	switch envDefault("ONESSH_MCP_APPS", "on") {
	case "on":
		cfg.MCPApps = true
	case "off":
	default:
		return cfg, errors.New("ONESSH_MCP_APPS 只接受 on 或 off")
	}
	disabled, err := toolgroups.Parse(os.Getenv("ONESSH_DISABLED_TOOLS"))
	if err != nil {
		return cfg, fmt.Errorf("ONESSH_DISABLED_TOOLS %w", err)
	}
	cfg.DisabledTools = disabled
	days, err := strconv.Atoi(envDefault("ONESSH_AUDIT_RETENTION_DAYS", "180"))
	if err != nil || days < 0 {
		return cfg, errors.New("ONESSH_AUDIT_RETENTION_DAYS 必须是非负整数（0 表示永久保留）")
	}
	cfg.AuditRetentionDays = days
	switch envDefault("ONESSH_DESTRUCTIVE_COMMANDS", "block") {
	case "block":
		cfg.AllowDestructive = false
	case "allow":
		cfg.AllowDestructive = true
	default:
		return cfg, errors.New("ONESSH_DESTRUCTIVE_COMMANDS 只接受 block 或 allow")
	}
	cfg.TrustedProxies, err = parseTrustedProxies(os.Getenv("ONESSH_TRUSTED_PROXIES"))
	if err != nil {
		return cfg, err
	}
	seconds, err := strconv.Atoi(envDefault("ONESSH_POLL_INTERVAL", "60"))
	if err != nil || seconds < 0 {
		return cfg, fmt.Errorf("ONESSH_POLL_INTERVAL 必须是非负整数")
	}
	cfg.PollInterval = time.Duration(seconds) * time.Second
	return cfg, nil
}

func envDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

// parseTrustedProxies 解析逗号分隔的 CIDR 或单个 IP。空值表示不信任任何转发头。
func parseTrustedProxies(raw string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			_, network, err := net.ParseCIDR(item)
			if err != nil {
				return nil, fmt.Errorf("ONESSH_TRUSTED_PROXIES 的 %q 不是合法网段", item)
			}
			out = append(out, network)
			continue
		}
		ip := net.ParseIP(item)
		if ip == nil {
			return nil, fmt.Errorf("ONESSH_TRUSTED_PROXIES 的 %q 不是合法 IP", item)
		}
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return out, nil
}
