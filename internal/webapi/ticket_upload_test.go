package webapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"onessh/internal/cryptox"
	"onessh/internal/execx"
	"onessh/internal/files"
	"onessh/internal/hostmanager"
	"onessh/internal/memoryx"
	"onessh/internal/sshpool"
	"onessh/internal/store"
)

// 票据上传是 Agent 传大文件的正门：URL 自带凭据、一次性、只对签票时的主机生效。
// 这里用进程内 SFTP 把整条链路跑一遍，重点验证三件事：
// 上传成功、票据被消费、票据里写死的路径不能被 query 改掉。
func TestTicketUploadConsumesTicketAndLocksPath(t *testing.T) {
	root := t.TempDir()
	addr, port := startSFTPTestServer(t, "test", "pass", root)

	st := newTestStore(t)
	box, err := cryptox.New(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pool := sshpool.New(st, box)
	t.Cleanup(pool.Close)
	hosts := hostmanager.New(st, box, pool)
	ctx := context.Background()
	host, err := st.CreateHost(ctx, store.Host{Name: "ticket-host", Addr: addr, Port: port, Username: "test", AuthType: "password", PasswordEnc: mustSeal(t, box, "pass")})
	if err != nil {
		t.Fatal(err)
	}
	execRunner := execx.New(t.TempDir(), execx.CommandPolicy{})
	manager := files.New(pool, execRunner)
	t.Cleanup(manager.Clients.Close)
	api := NewAPI(st, box, pool, hosts, execRunner, manager, nil, nil, memoryx.New(st, memoryx.EmbeddingConfig{}), nil, nil)
	// 和 main.go 一样：票据端点在 /api/v1 之外单独挂载，不经过 AdminAuth。
	mux := http.NewServeMux()
	mux.HandleFunc("POST /upload/{ticket}", api.TicketUpload)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	// 票据必须挂在一条真实令牌上：消费时会回查令牌是否还在。
	agentToken, err := st.CreateToken(ctx, store.TokenCreate{Name: "agent", Hash: store.TokenHash("ticket-token"), AllHosts: true, Source: "manual"})
	if err != nil {
		t.Fatal(err)
	}
	issue := func(raw, path string) {
		t.Helper()
		now := time.Now()
		if _, err := st.CreateUploadTicket(ctx, store.TokenHash(raw), agentToken.ID, host.ID, path, now.Unix(), now.Add(10*time.Minute).Unix()); err != nil {
			t.Fatal(err)
		}
	}
	payload := make([]byte, 4<<20)
	for i := range payload {
		payload[i] = byte(i * 71 % 253)
	}
	want := sha256.Sum256(payload)
	post := func(raw, query string) (*http.Response, []byte) {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, createErr := mw.CreateFormFile("file", "ticket.bin")
		if createErr != nil {
			t.Fatal(createErr)
		}
		if _, createErr = fw.Write(payload); createErr != nil {
			t.Fatal(createErr)
		}
		if createErr = mw.Close(); createErr != nil {
			t.Fatal(createErr)
		}
		endpoint := server.URL + "/upload/" + raw + query
		req, reqErr := http.NewRequest(http.MethodPost, endpoint, &body)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		res, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		return res, out
	}

	t.Run("上传成功并消费票据", func(t *testing.T) {
		const raw = "ut_success"
		target := filepath.Join(root, "ticket-success.bin")
		issue(raw, target)
		res, body := post(raw, "")
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("上传返回 %d: %s", res.StatusCode, body)
		}
		var out struct {
			Bytes  int64  `json:"bytes"`
			SHA256 string `json:"sha256"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		if out.Bytes != int64(len(payload)) || out.SHA256 != hex.EncodeToString(want[:]) {
			t.Fatalf("上传结果异常: %s", body)
		}
		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if sha256.Sum256(got) != want {
			t.Fatal("落盘内容与上传内容不一致")
		}
		// 同一张票再用一次必须被拒。
		again, _ := post(raw, "")
		if again.StatusCode != http.StatusGone {
			t.Fatalf("重复使用票据返回 %d, want %d", again.StatusCode, http.StatusGone)
		}
	})

	t.Run("票据路径优先于 query", func(t *testing.T) {
		const raw = "ut_locked"
		locked := filepath.Join(root, "ticket-locked.bin")
		elsewhere := filepath.Join(root, "ticket-elsewhere.bin")
		issue(raw, locked)
		res, body := post(raw, "?path="+neturl.QueryEscape(elsewhere))
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("上传返回 %d: %s", res.StatusCode, body)
		}
		if _, err := os.Stat(locked); err != nil {
			t.Fatalf("票据写死的路径没有落盘: %v", err)
		}
		if _, err := os.Stat(elsewhere); err == nil {
			t.Fatal("query 覆盖了票据路径，写到了别处")
		}
	})

	t.Run("未知票据返回 410", func(t *testing.T) {
		res, _ := post("ut_nope", "")
		if res.StatusCode != http.StatusGone {
			t.Fatalf("未知票据返回 %d, want %d", res.StatusCode, http.StatusGone)
		}
	})

	// 票据是签发时的快照，但撤销要立刻生效：签发后收紧令牌，票据也不能再用。
	t.Run("禁用 files 工具组后票据立即失效", func(t *testing.T) {
		const raw = "ut_tools_revoked"
		issue(raw, filepath.Join(root, "ticket-tools.bin"))
		if _, err := st.UpdateToken(ctx, agentToken.ID, store.TokenUpdate{Name: "agent", AllHosts: true, DisabledTools: []string{"files"}}); err != nil {
			t.Fatal(err)
		}
		res, _ := post(raw, "")
		if res.StatusCode != http.StatusGone {
			t.Fatalf("禁用 files 后票据仍可用: %d", res.StatusCode)
		}
		// 复原，避免影响后面的用例
		if _, err := st.UpdateToken(ctx, agentToken.ID, store.TokenUpdate{Name: "agent", AllHosts: true}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("主机从令牌上摘掉后票据立即失效", func(t *testing.T) {
		const raw = "ut_host_revoked"
		scoped, err := st.CreateToken(ctx, store.TokenCreate{Name: "scoped", Hash: store.TokenHash("scoped-token"), AllHosts: false, Source: "manual"})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if _, err := st.CreateUploadTicket(ctx, store.TokenHash(raw), scoped.ID, host.ID, filepath.Join(root, "ticket-scoped.bin"), now.Unix(), now.Add(10*time.Minute).Unix()); err != nil {
			t.Fatal(err)
		}
		res, _ := post(raw, "")
		if res.StatusCode != http.StatusGone {
			t.Fatalf("未授权主机的票据仍可用: %d", res.StatusCode)
		}
	})

	t.Run("令牌被删除后票据随之失效", func(t *testing.T) {
		const raw = "ut_revoked"
		issue(raw, filepath.Join(root, "ticket-revoked.bin"))
		if err := st.DeleteToken(ctx, agentToken.ID); err != nil {
			t.Fatal(err)
		}
		res, _ := post(raw, "")
		if res.StatusCode != http.StatusGone {
			t.Fatalf("令牌删除后票据仍可用: %d", res.StatusCode)
		}
	})
}
