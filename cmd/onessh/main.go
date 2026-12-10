package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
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
	oauthService, err := oauthserver.New(st, cfg.PublicURL)
	if err != nil {
		log.Fatal(err)
	}
	mcpService := mcpserver.New(st, pool, bus, hosts, memEngine, mcpserver.Options{
		DataDir:       cfg.DataDir,
		PublicURL:     oauthService.PublicURL,
		PollInterval:  cfg.PollInterval,
		SearchHelper:  cfg.SearchHelper,
		MCPApps:       cfg.MCPApps,
		DisabledTools: cfg.DisabledTools,
	})
	defer mcpService.Close()
	adminAuth := webapi.NewAdminAuth(cfg.AdminPassword, cfg.MasterKey, st, cfg.TrustedProxies)
	rotator := keyrotate.New(st, box, pool, mcpService.Files, mcpService.Exec)
	adminAPI := webapi.NewAPI(st, box, pool, hosts, mcpService.Exec, mcpService.Files, mcpService.Jobs, mcpService.Monitor, memEngine, bus, rotator)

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
	server := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Printf("OneSSH %s 监听 %s", version, cfg.Listen)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.New(os.Stderr, "", 0).Fatal(err)
	}
}
