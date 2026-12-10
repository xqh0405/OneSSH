package webapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"onessh/internal/store"
)

func TestOAuthClientsListAndRevoke(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	if _, err := st.CreateOAuthClient(ctx, store.OAuthClient{ClientID: "osc_demo", ClientName: "demo", RedirectURIs: []string{"http://127.0.0.1/cb"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateToken(ctx, store.TokenCreate{Name: "oauth", Hash: store.TokenHash("oauth-token"), Source: "oauth", ClientID: "osc_demo", AllHosts: true}); err != nil {
		t.Fatal(err)
	}
	api := &API{Store: st}

	listRecorder := httptest.NewRecorder()
	api.oauthClients(listRecorder, httptest.NewRequest(http.MethodGet, "/oauth-clients", nil))
	if listRecorder.Code != http.StatusOK {
		t.Fatalf("列表状态码 %d", listRecorder.Code)
	}
	var list struct {
		Clients []store.OAuthClientSummary `json:"clients"`
		Total   int                        `json:"total"`
	}
	if err := json.NewDecoder(listRecorder.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || list.Clients[0].ClientID != "osc_demo" || list.Clients[0].TokenCount != 1 {
		t.Fatalf("列表异常: %+v", list)
	}

	deleteRequest := httptest.NewRequest(http.MethodDelete, "/oauth-clients/osc_demo", nil)
	deleteRequest.SetPathValue("clientID", "osc_demo")
	deleteRecorder := httptest.NewRecorder()
	api.oauthClient(deleteRecorder, deleteRequest)
	if deleteRecorder.Code != http.StatusOK {
		t.Fatalf("撤销状态码 %d", deleteRecorder.Code)
	}
	var result struct {
		Revoked int64 `json:"revoked_tokens"`
	}
	if err := json.NewDecoder(deleteRecorder.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.Revoked != 1 {
		t.Fatalf("撤销令牌数 = %d，期望 1", result.Revoked)
	}
	// 令牌必须真的失效：只剩配置行不算撤销
	if _, _, err := st.FindToken(ctx, store.TokenHash("oauth-token")); err == nil {
		t.Fatal("撤销后令牌仍可用")
	}
}
