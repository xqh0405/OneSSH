package webapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"onessh/internal/cryptox"
	"onessh/internal/execx"
	"onessh/internal/files"
	"onessh/internal/hostmanager"
	"onessh/internal/sshpool"
	"onessh/internal/store"
)

// startSFTPTestServer 在进程内起一个只支持密码认证与 sftp 子系统的 SSH 服务。
// 上传链路（HTTP → multipart 流式 → SFTP 写盘）因此能在普通 go test 里真实验证，
// 不依赖 docker、外部 sshd 或网络。
func startSFTPTestServer(t *testing.T, user, password, root string) (string, int) {
	t.Helper()
	// pkg/sftp 服务端把协议路径直接映射到本机文件系统，Windows 上会按盘符解析，无法模拟 POSIX 远端。
	if runtime.GOOS == "windows" {
		t.Skip("本地 SFTP 服务端在 Windows 上按盘符路径解析，无法模拟 POSIX 远端")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if meta.User() == user && string(pass) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("认证失败")
		},
	}
	config.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go serveSFTPConn(conn, config, root)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func serveSFTPConn(conn net.Conn, config *ssh.ServerConfig, root string) {
	serverConn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		conn.Close()
		return
	}
	defer serverConn.Close()
	go ssh.DiscardRequests(reqs)
	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "只支持 session")
			continue
		}
		channel, requests, acceptErr := newChannel.Accept()
		if acceptErr != nil {
			continue
		}
		go func(in <-chan *ssh.Request) {
			defer channel.Close()
			for req := range in {
				// 只认 sftp 子系统请求，其余（pty、exec 等）一律拒绝。
				if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
					_ = req.Reply(true, nil)
					server, serverErr := sftp.NewServer(channel, sftp.WithServerWorkingDirectory(root))
					if serverErr != nil {
						return
					}
					_ = server.Serve()
					_ = server.Close()
					return
				}
				_ = req.Reply(false, nil)
			}
		}(requests)
	}
}

// TestSFTPUploadStreamsLargeFile 走完整链路验证大文件上传：
// 8MiB 刻意超过 MCP 的 4MiB stdin 上限，路径用主机名（Agent 只有名字），
// 并同时覆盖 query 与表单字段两种目标路径写法。
func TestSFTPUploadStreamsLargeFile(t *testing.T) {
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
	if _, err = st.CreateHost(ctx, store.Host{Name: "sftp-test", Addr: addr, Port: port, Username: "test", AuthType: "password", PasswordEnc: mustSeal(t, box, "pass")}); err != nil {
		t.Fatal(err)
	}
	execRunner := execx.New(t.TempDir(), execx.CommandPolicy{})
	manager := files.New(pool, execRunner)
	t.Cleanup(manager.Clients.Close)
	api := NewAPI(st, box, pool, hosts, execRunner, manager, nil, nil, nil, nil)
	auth := NewAdminAuth("pw", bytes.Repeat([]byte{1}, 32), st, nil)
	server := httptest.NewServer(auth.Require(api.Handler()))
	t.Cleanup(server.Close)

	const raw = "stream-token"
	if _, err = st.CreateToken(ctx, store.TokenCreate{Name: "agent", Hash: store.TokenHash(raw), AllHosts: true, Source: "manual"}); err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 8<<20)
	for i := range payload {
		payload[i] = byte(i * 131 % 251)
	}
	want := sha256.Sum256(payload)
	upload := func(target string, pathInQuery bool) (int, []byte) {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, createErr := mw.CreateFormFile("file", "big.bin")
		if createErr != nil {
			t.Fatal(createErr)
		}
		if _, createErr = io.Copy(fw, bytes.NewReader(payload)); createErr != nil {
			t.Fatal(createErr)
		}
		if !pathInQuery {
			if createErr = mw.WriteField("path", target); createErr != nil {
				t.Fatal(createErr)
			}
		}
		if createErr = mw.Close(); createErr != nil {
			t.Fatal(createErr)
		}
		endpoint := server.URL + "/sftp/sftp-test/upload"
		if pathInQuery {
			endpoint += "?path=" + target
		}
		req, reqErr := http.NewRequest(http.MethodPost, endpoint, &body)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+raw)
		res, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, raw
	}
	for _, test := range []struct {
		name        string
		pathInQuery bool
	}{
		{name: "path 走 query 直接流式", pathInQuery: true},
		{name: "path 走表单字段兼容老客户端", pathInQuery: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			target := filepath.Join(root, "upload-"+strconv.FormatBool(test.pathInQuery)+".bin")
			status, raw := upload(target, test.pathInQuery)
			if status != http.StatusCreated {
				t.Fatalf("上传返回 %d: %s", status, raw)
			}
			var out struct {
				Bytes  int64  `json:"bytes"`
				SHA256 string `json:"sha256"`
			}
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatal(err)
			}
			if out.Bytes != int64(len(payload)) || out.SHA256 != hex.EncodeToString(want[:]) {
				t.Fatalf("上传结果异常: %s", raw)
			}
			// 直连文件系统核对：SFTP 服务就落在这个临时目录下。
			got, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if sha256.Sum256(got) != want {
				t.Fatal("落盘内容与上传内容不一致")
			}
		})
	}

	t.Run("重复 file 只取第一个", func(t *testing.T) {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for _, content := range []string{"first", "second"} {
			fw, createErr := mw.CreateFormFile("file", "dup.bin")
			if createErr != nil {
				t.Fatal(createErr)
			}
			if _, createErr = fw.Write([]byte(content)); createErr != nil {
				t.Fatal(createErr)
			}
		}
		if closeErr := mw.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		target := filepath.Join(root, "dup.bin")
		req, reqErr := http.NewRequest(http.MethodPost, server.URL+"/sftp/sftp-test/upload?path="+neturl.QueryEscape(target), &body)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+raw)
		res, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("重复 file 返回 %d, want %d", res.StatusCode, http.StatusCreated)
		}
		got, readErr := os.ReadFile(target)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(got) != "first" {
			t.Fatalf("落盘内容 = %q，期望只取第一个 file 字段", got)
		}
	})

	// 令牌的暴露面只有上传：管理面其余接口必须仍然拒绝。
	denied, err := http.NewRequest(http.MethodGet, server.URL+"/hosts", nil)
	if err != nil {
		t.Fatal(err)
	}
	denied.Header.Set("Authorization", "Bearer "+raw)
	res, err := http.DefaultClient.Do(denied)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("令牌访问主机列表返回 %d, want %d", res.StatusCode, http.StatusForbidden)
	}
}

func mustSeal(t *testing.T, box *cryptox.Box, plain string) []byte {
	t.Helper()
	sealed, err := box.Seal([]byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}
