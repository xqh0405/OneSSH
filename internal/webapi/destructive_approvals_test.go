package webapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"onessh/internal/store"
)

func TestDestructiveApprovalEndpoints(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	tok, err := st.CreateToken(ctx, store.TokenCreate{Name: "agent", Hash: "hash-agent", AllHosts: true})
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.CreateHost(ctx, store.Host{Name: "web", Addr: "127.0.0.1", Port: 22, Username: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	approval, err := st.CreateOrReuseDestructiveApproval(ctx, tok.ID, host.ID, []string{"rm", "dd"}, "rm -rf /tmp/x && dd if=/dev/zero of=/dev/sda", "exec", 1000)
	if err != nil {
		t.Fatal(err)
	}
	// 让待审批单在真实时间下仍然有效
	if _, err = st.DB.Exec(`UPDATE destructive_approvals SET expires_at=? WHERE id=?`, 4102444800, approval.ID); err != nil {
		t.Fatal(err)
	}
	api := NewAPI(st, nil, nil, nil, nil, nil, nil, nil, nil, nil).Handler()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}

	list := call(http.MethodGet, "/destructive-approvals", "")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"command_preview"`) {
		t.Fatalf("应列出待审批单: %d %s", list.Code, list.Body.String())
	}
	path := "/destructive-approvals/" + strconv.FormatInt(approval.ID, 10)
	if w := call(http.MethodPost, path+"/approve", `{"minutes":20}`); w.Code != http.StatusBadRequest {
		t.Fatalf("非法时长应返回 400: %d %s", w.Code, w.Body.String())
	}
	w := call(http.MethodPost, path+"/approve", `{"minutes":30}`)
	if w.Code != http.StatusOK {
		t.Fatalf("批准应返回 200: %d %s", w.Code, w.Body.String())
	}
	var out struct {
		Approval store.DestructiveApproval `json:"approval"`
		Grant    store.DestructiveGrant    `json:"grant"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Approval.Status != "approved" || out.Grant.ExpiresAt-out.Grant.FirstAt != 30*60 {
		t.Fatalf("批准结果异常: %+v %+v", out.Approval, out.Grant)
	}
	if w := call(http.MethodPost, path+"/reject", ""); w.Code != http.StatusConflict {
		t.Fatalf("已批准再拒绝应返回 409: %d %s", w.Code, w.Body.String())
	}
	if w := call(http.MethodPost, "/destructive-approvals/999/approve", `{"minutes":15}`); w.Code != http.StatusNotFound {
		t.Fatalf("不存在的审批单应返回 404: %d", w.Code)
	}
}
