package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"onessh/internal/store"
)

const (
	// uploadTicketTTL 是票据默认有效期：够跑完一次几百 MB 的上传，又不至于让泄漏的
	// 链接长期可用。调用方可以要求更短，但不会超过 uploadTicketMaxTTL。
	uploadTicketTTL    = 15 * time.Minute
	uploadTicketMaxTTL = time.Hour
)

type UploadTicketInput struct {
	Host       string `json:"host" jsonschema:"SSH 主机名，取自 hosts_list"`
	Path       string `json:"path,omitempty" jsonschema:"可选：把上传目标固定成这个路径。以 / 结尾表示放进该目录并沿用原文件名，否则整串就是目标文件路径；省略时由上传请求的 path 决定，再缺省则落到登录用户的家目录"`
	TTLSeconds int    `json:"ttl_seconds,omitempty" jsonschema:"票据有效期秒数，默认 900（15 分钟），上限 3600"`
}

type UploadTicketOutput struct {
	Host      string `json:"host"`
	Path      string `json:"path,omitempty"`
	URL       string `json:"url"`
	Command   string `json:"command"`
	ExpiresAt int64  `json:"expires_at"`
	ExpiresIn int    `json:"expires_in"`
	Note      string `json:"note"`
}

// newUploadTicket 生成票据明文：32 字节随机数走 base64url，前缀 ut_ 便于在日志里认出来。
func newUploadTicket() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "ut_" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// ticketURL 拼出可直接访问的上传地址。未配置 ONESSH_PUBLIC_URL 时只能给相对路径，
// 让调用方自己拼上网关来源——总比编造一个主机名强。
func (s *Server) ticketURL(ctx context.Context, ticket string) string {
	base := strings.TrimSuffix(s.publicURL, "/")
	// 显式配置优先；没配就用这次请求的来源，避免把相对路径交给一个无从拼接的 Agent。
	if base == "" {
		base = strings.TrimSuffix(baseURLFromContext(ctx), "/")
	}
	if base == "" {
		return "/upload/" + ticket
	}
	return base + "/upload/" + ticket
}

func (s *Server) registerUpload() {
	register[UploadTicketInput, UploadTicketOutput](s, &mcp.Tool{
		Name:  "upload_ticket",
		Title: "签发大文件上传票据",
		Description: "为一个大文件签发一次性上传地址。MCP 工具的参数由你（模型）自己写出，文件内容走参数就要经过上下文，" +
			"所以 file_write 与 exec 的 stdin 只适合几 MB 以内的文本；更大的文件（安装包、镜像、备份）请用这个工具拿地址，再用你自己的 shell 执行返回的 curl 命令。" +
			"票据默认 15 分钟有效、一次性、只对这一台主机生效；path 一旦写进票据，上传时就不能再改到别的路径。" +
			"如果你没有可执行命令的环境，把返回的 command 原样交给用户执行即可。",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(false), IdempotentHint: false, OpenWorldHint: new(true)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in UploadTicketInput) (*mcp.CallToolResult, UploadTicketOutput, error) {
		host, err := AuthorizedHost(ctx, in.Host)
		if err != nil {
			return errorResult(err.Error()), UploadTicketOutput{}, nil
		}
		principal, ok := FromContext(ctx)
		if !ok {
			return errorResult("unauthorized"), UploadTicketOutput{}, nil
		}
		ttl := uploadTicketTTL
		if in.TTLSeconds > 0 {
			ttl = time.Duration(in.TTLSeconds) * time.Second
		}
		if ttl > uploadTicketMaxTTL {
			ttl = uploadTicketMaxTTL
		}
		raw, err := newUploadTicket()
		if err != nil {
			return errorResult(fmt.Sprintf("生成票据失败: %v", err)), UploadTicketOutput{}, nil
		}
		now := time.Now()
		ticket, err := s.Store.CreateUploadTicket(ctx, store.TokenHash(raw), principal.Token.ID, host.ID, in.Path, now.Unix(), now.Add(ttl).Unix())
		if err != nil {
			return errorResult(fmt.Sprintf("保存票据失败: %v", err)), UploadTicketOutput{}, nil
		}
		out := UploadTicketOutput{
			Host:      host.Name,
			Path:      in.Path,
			URL:       s.ticketURL(ctx, raw),
			Command:   fmt.Sprintf("curl -F 'file=@<本地文件>' '%s'", s.ticketURL(ctx, raw)),
			ExpiresAt: ticket.ExpiresAt,
			ExpiresIn: int(ttl.Seconds()),
			Note: "票据一次性：上传一旦成功即作废；传输失败会把票据放回去，可以用同一个 URL 重试。" +
				"上传成功返回 {\"bytes\":…,\"sha256\":…}，可以和本地 sha256sum 对照。",
		}
		return nil, out, nil
	})
}
