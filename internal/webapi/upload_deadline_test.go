package webapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// deadlineProbe 记录上传路径有没有清掉服务端的读超时。
type deadlineProbe struct {
	http.ResponseWriter
	cleared bool
}

func (p *deadlineProbe) SetReadDeadline(deadline time.Time) error {
	p.cleared = deadline.IsZero()
	return nil
}

func (p *deadlineProbe) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// 上传上限是 64GiB，服务端的 ReadTimeout 会在 10 分钟处把传输打断。
// streamUpload 必须先清掉这个 deadline，再开始读 body。
func TestStreamUploadClearsReadDeadline(t *testing.T) {
	st := newTestStore(t)
	api := &API{Store: st}
	probe := &deadlineProbe{ResponseWriter: httptest.NewRecorder()}
	request := httptest.NewRequest(http.MethodPost, "/sftp/web/upload", strings.NewReader("not-multipart"))
	_, status, err := api.streamUpload(probe, request, "web", "/tmp/x")
	if err == nil {
		t.Fatal("非 multipart 请求应当失败")
	}
	if status != http.StatusBadRequest {
		t.Fatalf("状态码 = %d，期望 400", status)
	}
	if !probe.cleared {
		t.Fatal("上传路径没有清空读超时：长上传会在 10 分钟处被打断")
	}
}
