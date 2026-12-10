package webapi

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"onessh/internal/cryptox"
	"onessh/internal/hostmanager"
	"onessh/internal/memoryx"
	"onessh/internal/sshpool"
	"onessh/internal/store"
)

// newUploadTestServer 起一个只到鉴权层的管理面：files 管理器留空，
// 所以通过授权之后会停在解析请求体这一步，正好用来验证 403 / 404 分支。
// 返回 web 与 db 两台主机的 id：前者用来发上传请求，后者用来做「令牌授权了别的主机」。
func newUploadTestServer(t *testing.T) (*store.Store, int64, int64, http.Handler) {
	t.Helper()
	st := newTestStore(t)
	box, err := cryptox.New(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pool := sshpool.New(st, box)
	t.Cleanup(pool.Close)
	hosts := hostmanager.New(st, box, pool)
	ctx := context.Background()
	webHost, err := st.CreateHost(ctx, store.Host{Name: "web", Addr: "127.0.0.1", Port: 2222, Username: "u", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	dbHost, err := st.CreateHost(ctx, store.Host{Name: "db", Addr: "127.0.0.1", Port: 2223, Username: "u", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	api := NewAPI(st, box, pool, hosts, nil, nil, nil, nil, memoryx.New(st, memoryx.EmbeddingConfig{}), nil, nil)
	auth := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), st, nil)
	return st, webHost.ID, dbHost.ID, auth.Require(api.Handler())
}

func TestSFTPUploadTokenAuthorization(t *testing.T) {
	for _, test := range []struct {
		name       string
		allHosts   bool
		disabled   []string
		bindToDB   bool
		target     string // 空表示上传到 web
		wantStatus int
	}{
		{name: "令牌绑定了别的主机拒绝", bindToDB: true, wantStatus: http.StatusForbidden},
		{name: "按主机名上传同样校验授权", bindToDB: true, target: "web", wantStatus: http.StatusForbidden},
		{name: "令牌禁用文件读写拒绝", allHosts: true, disabled: []string{"files"}, wantStatus: http.StatusForbidden},
		{name: "全主机令牌但目标不存在返回 404", allHosts: true, target: "999999", wantStatus: http.StatusNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			st, webID, dbID, handler := newUploadTestServer(t)
			const raw = "upload-token"
			in := store.TokenCreate{Name: "agent", Hash: store.TokenHash(raw), AllHosts: test.allHosts, DisabledTools: test.disabled, Source: "manual"}
			if test.bindToDB {
				in.HostIDs = []int64{dbID}
			}
			if _, err := st.CreateToken(context.Background(), in); err != nil {
				t.Fatal(err)
			}
			pathID := test.target
			if pathID == "" {
				pathID = strconv.FormatInt(webID, 10)
			}
			req := httptest.NewRequest(http.MethodPost, "/sftp/"+pathID+"/upload", nil)
			req.Header.Set("Authorization", "Bearer "+raw)
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != test.wantStatus {
				t.Fatalf("状态码 %d, want %d, body=%s", rr.Code, test.wantStatus, rr.Body.String())
			}
		})
	}
}

// 上传请求的畸形输入必须被明确拒绝，不能静默截断或写出意外的目标路径。
func TestSFTPUploadRejectsMalformedMultipart(t *testing.T) {
	st, webID, _, handler := newUploadTestServer(t)
	const raw = "upload-token"
	if _, err := st.CreateToken(context.Background(), store.TokenCreate{Name: "agent", Hash: store.TokenHash(raw), AllHosts: true, Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	call := func(form func(*multipart.Writer)) int {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		form(mw)
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/sftp/"+strconv.FormatInt(webID, 10)+"/upload", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+raw)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}
	if code := call(func(mw *multipart.Writer) {
		_ = mw.WriteField("path", strings.Repeat("x", 5000))
	}); code != http.StatusBadRequest {
		t.Fatalf("path 超长返回 %d, want %d", code, http.StatusBadRequest)
	}
	if code := call(func(mw *multipart.Writer) {
		// 只有 path、没有 file：不能悄悄成功，也不能 panic。
		_ = mw.WriteField("path", "/tmp/")
	}); code != http.StatusBadRequest {
		t.Fatalf("缺少 file 返回 %d, want %d", code, http.StatusBadRequest)
	}
}
