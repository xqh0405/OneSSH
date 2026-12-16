package store

import (
	"context"
	"errors"
	"testing"
)

func TestDestructiveGrantLifecycle(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	const now int64 = 10_000

	g, err := st.CreateDestructiveGrant(ctx, 1, 2, []string{"rm", "find -delete"}, "清理日志", now)
	if err != nil {
		t.Fatal(err)
	}
	if g.ExpiresAt != now+DestructiveGrantWindow {
		t.Fatalf("默认有效期应为 15 分钟: %d", g.ExpiresAt-now)
	}
	if allowed, err := st.DestructiveGrantAllows(ctx, 1, 2, "rm", now+1); err != nil || !allowed {
		t.Fatalf("有效期内应放行 rm: %v %v", allowed, err)
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "find -delete", now+1); !allowed {
		t.Fatal("find -delete 应放行")
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "dd", now+1); allowed {
		t.Fatal("未被授予的动词不应放行")
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 3, "rm", now+1); allowed {
		t.Fatal("放行条不应跨主机生效")
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 9, 2, "rm", now+1); allowed {
		t.Fatal("放行条不应跨令牌生效")
	}
	// 到期瞬间即失效（expires_at > now 才算有效）
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "rm", now+DestructiveGrantWindow); allowed {
		t.Fatal("到期后不应放行")
	}

	// 每次延长 15 分钟，总时长封顶 1 小时（从首次放行起算）
	at := now + 60
	want := []int64{
		now + DestructiveGrantWindow + DestructiveGrantWindow,
		now + 45*60,
		now + DestructiveGrantMaxWindow,
	}
	for i, expected := range want {
		extended, err := st.ExtendDestructiveGrant(ctx, g.ID, at)
		if err != nil {
			t.Fatalf("第 %d 次延长失败: %v", i+1, err)
		}
		if extended.ExpiresAt != expected {
			t.Fatalf("第 %d 次延长后到期时间 = %d，期望 %d", i+1, extended.ExpiresAt, expected)
		}
	}
	if _, err := st.ExtendDestructiveGrant(ctx, g.ID, at); !errors.Is(err, ErrDestructiveGrantMax) {
		t.Fatalf("超过 1 小时上限应被拒绝: %v", err)
	}

	active, err := st.ListActiveDestructiveGrants(ctx, at)
	if err != nil || len(active) != 1 {
		t.Fatalf("应列出 1 条有效放行条: %v %v", active, err)
	}
	if err := st.RevokeDestructiveGrant(ctx, g.ID, at); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeDestructiveGrant(ctx, g.ID, at+1); err != nil {
		t.Fatalf("重复撤销应幂等: %v", err)
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "rm", at+1); allowed {
		t.Fatal("撤销后不应放行")
	}
	if _, err := st.ExtendDestructiveGrant(ctx, g.ID, at+1); !errors.Is(err, ErrDestructiveGrantRevoked) {
		t.Fatalf("已撤销的放行条不能延长: %v", err)
	}
	if list, _ := st.ListActiveDestructiveGrants(ctx, at+1); len(list) != 0 {
		t.Fatalf("撤销后不再列出: %+v", list)
	}
}

func TestDestructiveGrantExpiredCannotExtend(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	g, err := st.CreateDestructiveGrant(ctx, 1, 2, []string{"*"}, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ExtendDestructiveGrant(ctx, g.ID, g.ExpiresAt); !errors.Is(err, ErrDestructiveGrantExpired) {
		t.Fatalf("过期后不能延长: %v", err)
	}
	if _, err := st.ExtendDestructiveGrant(ctx, 999, 1000); !errors.Is(err, ErrDestructiveGrantNotFound) {
		t.Fatalf("不存在的放行条应报找不到: %v", err)
	}
	if err := st.RevokeDestructiveGrant(ctx, 999, 1000); !errors.Is(err, ErrDestructiveGrantNotFound) {
		t.Fatalf("不存在的放行条撤销应报找不到: %v", err)
	}
}

func TestDestructiveGrantVerbMatching(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, err := st.CreateDestructiveGrant(ctx, 1, 2, []string{"mkfs*"}, "", 1000); err != nil {
		t.Fatal(err)
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "mkfs.ext4", 1001); !allowed {
		t.Fatal("mkfs* 应覆盖 mkfs.ext4")
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "rm", 1001); allowed {
		t.Fatal("mkfs* 不应覆盖 rm")
	}
	if _, err := NormalizeDestructiveVerbs([]string{}); err == nil {
		t.Fatal("空动词列表应被拒绝")
	}
	if _, err := NormalizeDestructiveVerbs([]string{"rm; reboot"}); err == nil {
		t.Fatal("非法动词应被拒绝")
	}
	verbs, err := NormalizeDestructiveVerbs([]string{" rm ", "rm", "find -delete", "*"})
	if err != nil || len(verbs) != 3 {
		t.Fatalf("应去空白去重: %v %v", verbs, err)
	}
}

func TestDestructiveGrantsCleanedOnDelete(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	tok, err := st.CreateToken(ctx, TokenCreate{Name: "agent", Hash: "hash-agent", AllHosts: true})
	if err != nil {
		t.Fatal(err)
	}
	host, err := st.CreateHost(ctx, Host{Name: "web", Addr: "127.0.0.1", Port: 22, Username: "root", AuthType: "password"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateDestructiveGrant(ctx, tok.ID, host.ID, []string{"rm"}, "", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.DB.QueryRow(`SELECT count(*) FROM destructive_grants WHERE token_id=?`, tok.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("删除令牌应清理放行条: %d %v", n, err)
	}

	tok2, err := st.CreateToken(ctx, TokenCreate{Name: "agent2", Hash: "hash-agent2", AllHosts: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateDestructiveGrant(ctx, tok2.ID, host.ID, []string{"rm"}, "", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteHost(ctx, host.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DB.QueryRow(`SELECT count(*) FROM destructive_grants WHERE host_id=?`, host.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("删除主机应清理放行条: %d %v", n, err)
	}
}
