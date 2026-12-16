package store

import (
	"context"
	"errors"
	"testing"
)

func TestDestructiveApprovalLifecycle(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	const now int64 = 10_000

	a, err := st.CreateOrReuseDestructiveApproval(ctx, 1, 2, []string{"dd", "rm"}, "rm -rf /tmp/x && dd if=/dev/zero of=/dev/sda", "exec", now)
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != "pending" || a.SeenCount != 1 || a.ExpiresAt != now+DestructiveApprovalTTL {
		t.Fatalf("审批单字段异常: %+v", a)
	}
	// 同令牌+主机+同一组动词（顺序不同也算同一组）复用同一条
	same, err := st.CreateOrReuseDestructiveApproval(ctx, 1, 2, []string{"rm", "dd"}, "rm -rf /tmp/y && dd", "exec", now+10)
	if err != nil {
		t.Fatal(err)
	}
	if same.ID != a.ID || same.SeenCount != 2 || same.LastSeenAt != now+10 {
		t.Fatalf("应复用待审批单并累计次数: %+v", same)
	}
	// 动词组不同新建一条
	other, err := st.CreateOrReuseDestructiveApproval(ctx, 1, 2, []string{"rm"}, "rm -rf /tmp/z", "exec", now+10)
	if err != nil {
		t.Fatal(err)
	}
	if other.ID == a.ID {
		t.Fatal("动词组不同应新建审批单")
	}

	list, err := st.ListPendingDestructiveApprovals(ctx, now+20)
	if err != nil || len(list) != 2 {
		t.Fatalf("应列出 2 条待审批: %v %v", list, err)
	}

	// 非法时长拒绝
	for _, minutes := range []int64{0, 10, 20, 75} {
		if _, _, err := st.ApproveDestructiveApproval(ctx, a.ID, minutes, now+30); !errors.Is(err, ErrDestructiveApprovalDuration) {
			t.Fatalf("时长 %d 应被拒绝: %v", minutes, err)
		}
	}
	approval, grant, err := st.ApproveDestructiveApproval(ctx, a.ID, 30, now+30)
	if err != nil {
		t.Fatal(err)
	}
	if approval.Status != "approved" || approval.GrantID == nil || *approval.GrantID != grant.ID {
		t.Fatalf("批准后审批单状态异常: %+v", approval)
	}
	if grant.ExpiresAt != now+30+30*60 {
		t.Fatalf("放行条应按选择的 30 分钟生效: %d", grant.ExpiresAt-now-30)
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "rm", now+31); !allowed {
		t.Fatal("批准后 rm 应放行")
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "dd", now+31); !allowed {
		t.Fatal("批准后 dd 应放行")
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 1, 2, "shutdown", now+31); allowed {
		t.Fatal("未申请的动词不应放行")
	}
	// 已处理的审批单不能重复批准或拒绝
	if _, _, err := st.ApproveDestructiveApproval(ctx, a.ID, 15, now+60); !errors.Is(err, ErrDestructiveApprovalDecided) {
		t.Fatalf("重复批准应被拒绝: %v", err)
	}
	if _, err := st.RejectDestructiveApproval(ctx, a.ID, now+60); !errors.Is(err, ErrDestructiveApprovalDecided) {
		t.Fatalf("已批准不能再拒绝: %v", err)
	}

	// 拒绝：不签发放行条（用独立的令牌/主机隔离已有放行条）
	clean, err := st.CreateOrReuseDestructiveApproval(ctx, 9, 9, []string{"rm"}, "rm -rf /tmp/q", "exec", now+60)
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := st.RejectDestructiveApproval(ctx, clean.ID, now+60)
	if err != nil || rejected.Status != "rejected" {
		t.Fatalf("拒绝失败: %+v %v", rejected, err)
	}
	if allowed, _ := st.DestructiveGrantAllows(ctx, 9, 9, "rm", now+61); allowed {
		t.Fatal("拒绝不应产生放行")
	}
}

func TestDestructiveApprovalExpired(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	a, err := st.CreateOrReuseDestructiveApproval(ctx, 1, 2, []string{"rm"}, "rm -rf /tmp/x", "exec", 1000)
	if err != nil {
		t.Fatal(err)
	}
	afterExpiry := a.ExpiresAt + 1
	if list, _ := st.ListPendingDestructiveApprovals(ctx, afterExpiry); len(list) != 0 {
		t.Fatalf("过期审批单不应列出: %+v", list)
	}
	if _, _, err := st.ApproveDestructiveApproval(ctx, a.ID, 15, afterExpiry); !errors.Is(err, ErrDestructiveApprovalExpired) {
		t.Fatalf("过期审批单应拒绝批准: %v", err)
	}
	if _, err := st.RejectDestructiveApproval(ctx, a.ID, afterExpiry); !errors.Is(err, ErrDestructiveApprovalExpired) {
		t.Fatalf("过期审批单应拒绝拒绝操作: %v", err)
	}
	if _, _, err := st.ApproveDestructiveApproval(ctx, 999, 15, afterExpiry); !errors.Is(err, ErrDestructiveApprovalNotFound) {
		t.Fatalf("不存在的审批单应报找不到: %v", err)
	}
}

func TestDestructiveApprovalsCleanedOnDelete(t *testing.T) {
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
	if _, err := st.CreateOrReuseDestructiveApproval(ctx, tok.ID, host.ID, []string{"rm"}, "rm -rf x", "exec", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := st.DB.QueryRow(`SELECT count(*) FROM destructive_approvals WHERE token_id=?`, tok.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("删除令牌应清理审批单: %d %v", n, err)
	}
}
