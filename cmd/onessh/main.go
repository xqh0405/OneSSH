package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"time"

	"onessh/internal/config"
	"onessh/internal/cryptox"
	"onessh/internal/events"
	"onessh/internal/hostmanager"
	"onessh/internal/keyrotate"
	"onessh/internal/mcpserver"
	"onessh/internal/memoryx"
	"onessh/internal/oauthserver"
	"onessh/internal/sshpool"
	"onessh/internal/store"
	"onessh/internal/webapi"
	"onessh/web"
)

var version = "dev"

func main() {
	// 必须最先执行：后面任何一处落盘（SQLite 的 -wal/-shm、artifact、job 日志、
	// 上传临时文件）都要吃到收紧后的 umask。
	restrictUmask()
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	memEngine := memoryx.New(st, memoryx.EmbeddingConfig{
		APIURL: cfg.EmbeddingAPIURL,
		APIKey: cfg.EmbeddingAPIKey,
		Model:  cfg.EmbeddingModel,
	})
	box, err := cryptox.New(cfg.MasterKey)
	if err != nil {
		log.Fatal(err)
	}
	pool := sshpool.New(st, box)
	defer pool.Close()
	hosts := hostmanager.New(st, box, pool)
	bus := events.New()
	// oauthService 先建：它会校验并规范化 ONESSH_PUBLIC_URL，MCP 的 serverInfo 图标直接复用该结果
	oauthService, err := oauthserver.New(st, cfg.PublicURL, cfg.TrustedProxies)
	if err != nil {
		log.Fatal(err)
	}
	mcpService := mcpserver.New(st, pool, bus, hosts, memEngine, mcpserver.Options{
		DataDir:          cfg.DataDir,
		PublicURL:        oauthService.PublicURL,
		PollInterval:     cfg.PollInterval,
		SearchHelper:     cfg.SearchHelper,
		MCPApps:          cfg.MCPApps,
		DisabledTools:    cfg.DisabledTools,
		AllowDestructive: cfg.AllowDestructive,
		AuditRetention:   time.Duration(cfg.AuditRetentionDays) * 24 * time.Hour,
	})
	defer mcpService.Close()
	adminAuth := webapi.NewAdminAuth(cfg.AdminPassword, cfg.MasterKey, st, cfg.TrustedProxies)
	// 口令换过就把既有会话全部作废：改口令必然伴随重启，所以重启即生效。
	// 这正是「怀疑口令泄露」时最想要的行为，而不是让旧 Cookie 继续有效到 24 小时。
	if cleared, syncErr := st.SyncAdminPasswordFingerprint(context.Background(), adminAuth.PasswordFingerprint()); syncErr != nil {
		log.Fatal(syncErr)
	} else if cleared {
		log.Printf("管理员口令已变更，已作废全部既有会话")
	}
	if removed, cleanupErr := st.DeleteExpiredAdminSessions(context.Background(), time.Now().Unix()); cleanupErr == nil && removed > 0 {
		log.Printf("已清理 %d 个过期管理会话", removed)
	}
	rotator := keyrotate.New(st, box, pool, mcpService.Files, mcpService.Exec)
	adminAPI := webapi.NewAPI(st, box, pool, hosts, mcpService.Exec, mcpService.Files, mcpService.Jobs, mcpService.Monitor, memEngine, bus, rotator)
	adminAPI.AdminAuth = adminAuth

	mux := http.NewServeMux()
	mux.Handle("POST /api/v1/login", http.HandlerFunc(adminAuth.Login))
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", oauthService.ProtectedResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", oauthService.ProtectedResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", oauthService.AuthorizationServerMetadata)
	mux.HandleFunc("POST /oauth/register", oauthService.RegisterClient)
	mux.HandleFunc("POST /oauth/token", oauthService.Token)
	mux.Handle("GET /api/v1/oauth/authorization", adminAuth.Require(http.HandlerFunc(oauthService.AuthorizationInfo)))
	mux.Handle("POST /api/v1/oauth/authorization", adminAuth.Require(http.HandlerFunc(oauthService.AuthorizationDecision)))
	mux.Handle("/mcp", mcpserver.Handler(st, mcpService, oauthService.ResourceURLs))
	mux.Handle("/api/v1/", http.StripPrefix("/api/v1", adminAuth.Require(adminAPI.Handler())))
	// 票据上传端点独立于管理面：URL 里的票据本身就是凭据，不带会话也不需要 Bearer。
	mux.HandleFunc("POST /upload/{ticket}", adminAPI.TicketUpload)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := st.Health(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "version": version})
	})
	mux.Handle("/", web.Handler())

	server := &http.Server{
		Addr:    cfg.Listen,
		Handler: webapi.SecurityHeaders(mux, cfg.TrustedProxies),
		// 慢头是 slowloris 的主要形态，10 秒足够正常客户端把请求头送完。
		ReadHeaderTimeout: 10 * time.Second,
		// 请求体读超时：挡住「发完头再一点点挤 body」的连接占用。10 分钟对普通接口
		// 绰绰有余；真正需要长时间传输的上传路径在 streamUpload 里自行清空这个 deadline。
		ReadTimeout: 10 * time.Minute,
		// 不设 WriteTimeout：SSE 活动流、Web 终端与大文件下载都是长连接，
		// 写超时会把它们在中途掐断。Web 终端是 hijack 出去的，服务端超时对它无效。
		IdleTimeout: 2 * time.Minute,
	}

	// 先起监听再等信号：把 ListenAndServe 的错误放进 channel，避免端口占用这类
	// 启动失败被停机流程掩盖成一个干净的退出。
	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	log.Printf("OneSSH %s 监听 %s", version, cfg.Listen)

	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer stop()
	select {
	case err := <-failed:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-ctx.Done():
		// 给在途请求（含正在写文件的 SSH 会话）15 秒收尾时间，超时就强制退出。
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		log.Printf("收到退出信号，最多等待 15 秒让在途请求完成")
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("优雅停机超时，强制退出: %v", err)
		}
	}
}
