package store

import (
	"context"
	"errors"
	"testing"
)

func openTicketStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// 票据是一次性的：同一条 hash 只能消费一次，第二次必须报无效。
// 同时验证过期票直接判无效，不给出「曾经存在」的额外信息。
func TestUploadTicketConsumeIsOneShot(t *testing.T) {
	st := openTicketStore(t)
	ctx := context.Background()
	hash := TokenHash("ut_demo")
	if _, err := st.CreateUploadTicket(ctx, hash, 1, 2, "/mnt/", 1000, 1600); err != nil {
		t.Fatal(err)
	}
	ticket, err := st.ConsumeUploadTicket(ctx, hash, 1100)
	if err != nil {
		t.Fatal(err)
	}
	if ticket.HostID != 2 || ticket.Path != "/mnt/" || !ticket.UsedAt.Valid {
		t.Fatalf("票据内容异常: %+v", ticket)
	}
	if _, err = st.ConsumeUploadTicket(ctx, hash, 1200); !errors.Is(err, ErrUploadTicketInvalid) {
		t.Fatalf("第二次消费应失败，得到 %v", err)
	}
	// 过期票据同样报无效。
	expired := TokenHash("ut_expired")
	if _, err = st.CreateUploadTicket(ctx, expired, 1, 2, "", 1000, 1100); err != nil {
		t.Fatal(err)
	}
	if _, err = st.ConsumeUploadTicket(ctx, expired, 1200); !errors.Is(err, ErrUploadTicketInvalid) {
		t.Fatalf("过期票据应失败，得到 %v", err)
	}
}

// 上传失败放回票据后必须还能再用一次，否则一次网络抖动就得让 Agent 重新申请。
func TestUploadTicketReleaseAllowsRetry(t *testing.T) {
	st := openTicketStore(t)
	ctx := context.Background()
	hash := TokenHash("ut_retry")
	if _, err := st.CreateUploadTicket(ctx, hash, 1, 2, "", 1000, 1600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeUploadTicket(ctx, hash, 1100); err != nil {
		t.Fatal(err)
	}
	if err := st.ReleaseUploadTicket(ctx, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeUploadTicket(ctx, hash, 1200); err != nil {
		t.Fatalf("放回后的票据应可再次消费: %v", err)
	}
	// 已经写下结果的票据不能被放回：那会把一次成功上传变成可重放。
	if err := st.RecordUploadTicketResult(ctx, hash, 10, "abc"); err != nil {
		t.Fatal(err)
	}
	if err := st.ReleaseUploadTicket(ctx, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeUploadTicket(ctx, hash, 1300); !errors.Is(err, ErrUploadTicketInvalid) {
		t.Fatalf("有结果的票据不应被放回，得到 %v", err)
	}
}
