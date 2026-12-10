package store

import (
	"context"
	"testing"
)

func TestPruneOAuthClientsDropsOnlyUnused(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	if _, err = st.CreateOAuthClient(ctx, OAuthClient{ClientID: "osc_unused", ClientName: "unused", RedirectURIs: []string{"http://127.0.0.1/cb"}, CreatedAt: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err = st.CreateOAuthClient(ctx, OAuthClient{ClientID: "osc_used", ClientName: "used", RedirectURIs: []string{"http://127.0.0.1/cb"}, CreatedAt: 100}); err != nil {
		t.Fatal(err)
	}
	// 换到过令牌的客户端不能被清掉：它可能是有人在用的
	if _, err = st.CreateToken(ctx, TokenCreate{Name: "oauth", Hash: TokenHash("oauth-token"), Source: "oauth", ClientID: "osc_used", ExpiresAt: 999999}); err != nil {
		t.Fatal(err)
	}
	removed, err := st.PruneOAuthClients(ctx, 200)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("清理条数 = %d，期望 1", removed)
	}
	if _, err = st.GetOAuthClient(ctx, "osc_unused"); err == nil {
		t.Fatal("未使用客户端应被清理")
	}
	if _, err = st.GetOAuthClient(ctx, "osc_used"); err != nil {
		t.Fatalf("在用客户端被误删: %v", err)
	}
}

func TestRevokeOAuthClientDropsTokens(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	if _, err = st.CreateOAuthClient(ctx, OAuthClient{ClientID: "osc_x", ClientName: "x", RedirectURIs: []string{"http://127.0.0.1/cb"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = st.CreateToken(ctx, TokenCreate{Name: "oauth", Hash: TokenHash("oauth-token"), Source: "oauth", ClientID: "osc_x", AllHosts: true}); err != nil {
		t.Fatal(err)
	}
	// tokens 表没有指向 oauth_clients 的外键，撤销必须显式删令牌
	if _, _, err = st.FindToken(ctx, TokenHash("oauth-token")); err != nil {
		t.Fatal(err)
	}
	revoked, err := st.RevokeOAuthClient(ctx, "osc_x")
	if err != nil {
		t.Fatal(err)
	}
	if revoked != 1 {
		t.Fatalf("撤销令牌数 = %d，期望 1", revoked)
	}
	if _, _, err = st.FindToken(ctx, TokenHash("oauth-token")); err == nil {
		t.Fatal("撤销后令牌仍可用")
	}
	if _, err = st.GetOAuthClient(ctx, "osc_x"); err == nil {
		t.Fatal("撤销后客户端仍存在")
	}
	// 幂等：再撤一次不报错
	if _, err = st.RevokeOAuthClient(ctx, "osc_x"); err != nil {
		t.Fatalf("重复撤销应幂等: %v", err)
	}
}

func TestListOAuthClientsReportsTokenCount(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, err = st.CreateOAuthClient(ctx, OAuthClient{ClientID: "osc_a", ClientName: "a", RedirectURIs: []string{"http://127.0.0.1/cb"}, CreatedAt: 10}); err != nil {
		t.Fatal(err)
	}
	for i, hash := range []string{"t1", "t2"} {
		if _, err = st.CreateToken(ctx, TokenCreate{Name: "oauth-" + hash, Hash: TokenHash(hash), Source: "oauth", ClientID: "osc_a"}); err != nil {
			t.Fatalf("第 %d 个令牌: %v", i, err)
		}
	}
	list, err := st.ListOAuthClients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].TokenCount != 2 {
		t.Fatalf("列表异常: %+v", list)
	}
	if len(list[0].RedirectURIs) != 1 {
		t.Fatalf("回调地址未解析: %+v", list[0].RedirectURIs)
	}
}
