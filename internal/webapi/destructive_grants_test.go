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

func TestDestructiveGrantEndpoints(t *testing.T) {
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
	api := NewAPI(st, nil, nil, nil, nil, nil, nil, nil, nil, nil).Handler()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}

	// 参数缺失与不存在的令牌/主机都在入口拒绝
	for _, body := range []string{
		`{"token_id":0,"host_id":0,"verbs":["rm"]}`,
		`{"token_id":999,"host_id":` + itoa(host.ID) + `,"verbs":["rm"]}`,
		`{"token_id":` + itoa(tok.ID) + `,"host_id":999,"verbs":["rm"]}`,
		`{"token_id":` + itoa(tok.ID) + `,"host_id":` + itoa(host.ID) + `,"verbs":[]}`,
	} {
		if w := call(http.MethodPost, "/destructive-grants", body); w.Code != http.StatusBadRequest {
			t.Fatalf("非法请求应返回 400: %d %s", w.Code, w.Body.String())
		}
	}

	createBody, _ := json.Marshal(map[string]any{
		"token_id": tok.ID, "host_id": host.ID, "verbs": []string{"rm"}, "reason": "清理临时目录",
	})
	w := call(http.MethodPost, "/destructive-grants", string(createBody))
	if w.Code != http.StatusCreated {
		t.Fatalf("签发放行应返回 201: %d %s", w.Code, w.Body.String())
	}
	var grant store.DestructiveGrant
	if err := json.Unmarshal(w.Body.Bytes(), &grant); err != nil {
		t.Fatal(err)
	}
	if grant.ExpiresAt-grant.FirstAt != store.DestructiveGrantWindow {
		t.Fatalf("默认应为 15 分钟: %d", grant.ExpiresAt-grant.FirstAt)
	}
	if grant.Reason != "清理临时目录" || len(grant.Verbs) != 1 || grant.Verbs[0] != "rm" {
		t.Fatalf("放行条字段异常: %+v", grant)
	}

	list := call(http.MethodGet, "/destructive-grants", "")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"rm"`) {
		t.Fatalf("应列出有效放行条: %d %s", list.Code, list.Body.String())
	}

	extended := call(http.MethodPost, "/destructive-grants/"+itoa(grant.ID)+"/extend", "")
	if extended.Code != http.StatusOK {
		t.Fatalf("延长应返回 200: %d %s", extended.Code, extended.Body.String())
	}
	var extendedGrant store.DestructiveGrant
	if err := json.Unmarshal(extended.Body.Bytes(), &extendedGrant); err != nil {
		t.Fatal(err)
	}
	if extendedGrant.ExpiresAt != grant.ExpiresAt+store.DestructiveGrantWindow {
		t.Fatalf("每次延长应增加 15 分钟: %d -> %d", grant.ExpiresAt, extendedGrant.ExpiresAt)
	}

	revoked := call(http.MethodDelete, "/destructive-grants/"+itoa(grant.ID), "")
	if revoked.Code != http.StatusNoContent {
		t.Fatalf("撤销应返回 204: %d %s", revoked.Code, revoked.Body.String())
	}
	extendRevoked := call(http.MethodPost, "/destructive-grants/"+itoa(grant.ID)+"/extend", "")
	if extendRevoked.Code != http.StatusConflict {
		t.Fatalf("撤销后延长应返回 409: %d %s", extendRevoked.Code, extendRevoked.Body.String())
	}
	if w := call(http.MethodDelete, "/destructive-grants/999", ""); w.Code != http.StatusNotFound {
		t.Fatalf("撤销不存在的放行条应返回 404: %d", w.Code)
	}
}

func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}
