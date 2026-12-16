package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// 待审批单据的保留时间：超过这个时间仍无人处理的审批单自动过期。
const (
	DestructiveApprovalTTL         int64 = 60 * 60
	DestructiveApprovalMinMinutes  int64 = 15
	DestructiveApprovalMaxMinutes  int64 = 60
	DestructiveApprovalStepMinutes int64 = 15
)

var (
	ErrDestructiveApprovalNotFound = errors.New("审批单不存在")
	ErrDestructiveApprovalDecided  = errors.New("审批单已处理")
	ErrDestructiveApprovalExpired  = errors.New("审批单已过期")
	ErrDestructiveApprovalDuration = errors.New("放行时长必须为 15 到 60 分钟，且为 15 分钟的整数倍")
)

// DestructiveApproval 是一条待管理员处理的审批单。批准后生成对应时长的放行条，
// 放行范围仍是「令牌 + 主机 + 动词」，不是只放行当时那一条命令。
type DestructiveApproval struct {
	ID             int64    `json:"id"`
	TokenID        int64    `json:"token_id"`
	HostID         int64    `json:"host_id"`
	Verbs          []string `json:"verbs"`
	CommandPreview string   `json:"command_preview"`
	Tool           string   `json:"tool"`
	Status         string   `json:"status"`
	CreatedAt      int64    `json:"created_at"`
	LastSeenAt     int64    `json:"last_seen_at"`
	SeenCount      int      `json:"seen_count"`
	ExpiresAt      int64    `json:"expires_at"`
	DecidedAt      *int64   `json:"decided_at,omitempty"`
	GrantID        *int64   `json:"grant_id,omitempty"`
}

func scanDestructiveApproval(scanner interface{ Scan(...any) error }) (DestructiveApproval, error) {
	var a DestructiveApproval
	var verbsJSON string
	var decidedAt, grantID sql.NullInt64
	if err := scanner.Scan(&a.ID, &a.TokenID, &a.HostID, &verbsJSON, &a.CommandPreview, &a.Tool, &a.Status,
		&a.CreatedAt, &a.LastSeenAt, &a.SeenCount, &a.ExpiresAt, &decidedAt, &grantID); err != nil {
		return DestructiveApproval{}, err
	}
	if err := json.Unmarshal([]byte(verbsJSON), &a.Verbs); err != nil {
		return DestructiveApproval{}, fmt.Errorf("解析审批动词失败: %w", err)
	}
	if a.Verbs == nil {
		a.Verbs = []string{}
	}
	if decidedAt.Valid {
		value := decidedAt.Int64
		a.DecidedAt = &value
	}
	if grantID.Valid {
		value := grantID.Int64
		a.GrantID = &value
	}
	return a, nil
}

// normalizeApprovalVerbs 去重并排序，保证同一组动词在查重与存储时顺序稳定。
// 审批单的动词来自护栏识别结果，仍走与放行条相同的格式校验。
func normalizeApprovalVerbs(verbs []string) ([]string, error) {
	normalized, err := NormalizeDestructiveVerbs(verbs)
	if err != nil {
		return nil, err
	}
	sort.Strings(normalized)
	return normalized, nil
}

// CreateOrReuseDestructiveApproval 为一次被拦截的调用创建待审批单。
// 同一「令牌 + 主机 + 动词组」已有未过期的 pending 单时复用它，只更新最近时间与次数；
// 否则新建一条，有效期为 DestructiveApprovalTTL。
func (s *Store) CreateOrReuseDestructiveApproval(ctx context.Context, tokenID, hostID int64, verbs []string, commandPreview, tool string, now int64) (DestructiveApproval, error) {
	normalized, err := normalizeApprovalVerbs(verbs)
	if err != nil {
		return DestructiveApproval{}, err
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return DestructiveApproval{}, fmt.Errorf("编码审批动词: %w", err)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return DestructiveApproval{}, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE destructive_approvals SET status='expired', decided_at=? WHERE status='pending' AND expires_at<=?`, now, now); err != nil {
		return DestructiveApproval{}, err
	}
	row := tx.QueryRowContext(ctx,
		`SELECT id,token_id,host_id,verbs_json,command_preview,tool,status,created_at,last_seen_at,seen_count,expires_at,decided_at,grant_id
		 FROM destructive_approvals WHERE token_id=? AND host_id=? AND verbs_json=? AND status='pending' AND expires_at>? ORDER BY id DESC LIMIT 1`,
		tokenID, hostID, string(encoded), now)
	existing, err := scanDestructiveApproval(row)
	switch {
	case err == nil:
		if _, err = tx.ExecContext(ctx, `UPDATE destructive_approvals SET last_seen_at=?, seen_count=seen_count+1, command_preview=?, tool=? WHERE id=?`,
			now, commandPreview, tool, existing.ID); err != nil {
			return DestructiveApproval{}, err
		}
		existing.LastSeenAt = now
		existing.SeenCount++
		existing.CommandPreview = commandPreview
		existing.Tool = tool
		if err = tx.Commit(); err != nil {
			return DestructiveApproval{}, err
		}
		return existing, nil
	case !errors.Is(err, sql.ErrNoRows):
		return DestructiveApproval{}, err
	}
	expiresAt := now + DestructiveApprovalTTL
	result, err := tx.ExecContext(ctx,
		`INSERT INTO destructive_approvals(token_id,host_id,verbs_json,command_preview,tool,status,created_at,last_seen_at,seen_count,expires_at)
		 VALUES(?,?,?,?,?,'pending',?,?,?,?)`,
		tokenID, hostID, string(encoded), commandPreview, tool, now, now, 1, expiresAt)
	if err != nil {
		return DestructiveApproval{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return DestructiveApproval{}, err
	}
	if err = tx.Commit(); err != nil {
		return DestructiveApproval{}, err
	}
	return DestructiveApproval{
		ID: id, TokenID: tokenID, HostID: hostID, Verbs: normalized,
		CommandPreview: commandPreview, Tool: tool, Status: "pending",
		CreatedAt: now, LastSeenAt: now, SeenCount: 1, ExpiresAt: expiresAt,
	}, nil
}

// ListPendingDestructiveApprovals 列出当前待处理的审批单（等待中的旧单按过期处理）。
func (s *Store) ListPendingDestructiveApprovals(ctx context.Context, now int64) ([]DestructiveApproval, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id,token_id,host_id,verbs_json,command_preview,tool,status,created_at,last_seen_at,seen_count,expires_at,decided_at,grant_id
		 FROM destructive_approvals WHERE status='pending' AND expires_at>? ORDER BY id DESC`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DestructiveApproval, 0)
	for rows.Next() {
		a, scanErr := scanDestructiveApproval(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func getDestructiveApprovalTx(ctx context.Context, tx *sql.Tx, id int64) (DestructiveApproval, error) {
	a, err := scanDestructiveApproval(tx.QueryRowContext(ctx,
		`SELECT id,token_id,host_id,verbs_json,command_preview,tool,status,created_at,last_seen_at,seen_count,expires_at,decided_at,grant_id
		 FROM destructive_approvals WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return DestructiveApproval{}, ErrDestructiveApprovalNotFound
	}
	return a, err
}

// ApproveDestructiveApproval 批准审批单并签发指定时长的放行条。
// 放行条绑定令牌 + 主机 + 该审批单的全部动词；时长在批准时由管理员选择。
func (s *Store) ApproveDestructiveApproval(ctx context.Context, id, minutes, now int64) (DestructiveApproval, DestructiveGrant, error) {
	if minutes < DestructiveApprovalMinMinutes || minutes > DestructiveApprovalMaxMinutes || minutes%DestructiveApprovalStepMinutes != 0 {
		return DestructiveApproval{}, DestructiveGrant{}, ErrDestructiveApprovalDuration
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return DestructiveApproval{}, DestructiveGrant{}, err
	}
	defer tx.Rollback()
	a, err := getDestructiveApprovalTx(ctx, tx, id)
	if err != nil {
		return DestructiveApproval{}, DestructiveGrant{}, err
	}
	if a.Status == "pending" && a.ExpiresAt <= now {
		if _, err = tx.ExecContext(ctx, `UPDATE destructive_approvals SET status='expired', decided_at=? WHERE id=?`, now, id); err != nil {
			return DestructiveApproval{}, DestructiveGrant{}, err
		}
		return DestructiveApproval{}, DestructiveGrant{}, ErrDestructiveApprovalExpired
	}
	if a.Status != "pending" {
		if a.Status == "expired" {
			return DestructiveApproval{}, DestructiveGrant{}, ErrDestructiveApprovalExpired
		}
		return DestructiveApproval{}, DestructiveGrant{}, ErrDestructiveApprovalDecided
	}
	encoded, err := json.Marshal(a.Verbs)
	if err != nil {
		return DestructiveApproval{}, DestructiveGrant{}, fmt.Errorf("编码放行动词: %w", err)
	}
	expiresAt := now + minutes*60
	if capAt := now + DestructiveGrantMaxWindow; expiresAt > capAt {
		expiresAt = capAt
	}
	result, err := tx.ExecContext(ctx,
		`INSERT INTO destructive_grants(token_id,host_id,verbs_json,reason,created_at,first_at,expires_at) VALUES(?,?,?,?,?,?,?)`,
		a.TokenID, a.HostID, string(encoded), fmt.Sprintf("审批单 #%d 通过", a.ID), now, now, expiresAt)
	if err != nil {
		return DestructiveApproval{}, DestructiveGrant{}, err
	}
	grantID, err := result.LastInsertId()
	if err != nil {
		return DestructiveApproval{}, DestructiveGrant{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE destructive_approvals SET status='approved', decided_at=?, grant_id=? WHERE id=?`, now, grantID, id); err != nil {
		return DestructiveApproval{}, DestructiveGrant{}, err
	}
	if err = tx.Commit(); err != nil {
		return DestructiveApproval{}, DestructiveGrant{}, err
	}
	decided := now
	gid := grantID
	a.Status = "approved"
	a.DecidedAt = &decided
	a.GrantID = &gid
	grant := DestructiveGrant{
		ID: grantID, TokenID: a.TokenID, HostID: a.HostID, Verbs: a.Verbs,
		Reason: fmt.Sprintf("审批单 #%d 通过", a.ID), CreatedAt: now, FirstAt: now, ExpiresAt: expiresAt,
	}
	return a, grant, nil
}

// RejectDestructiveApproval 拒绝审批单；不会签发放行条。
func (s *Store) RejectDestructiveApproval(ctx context.Context, id, now int64) (DestructiveApproval, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return DestructiveApproval{}, err
	}
	defer tx.Rollback()
	a, err := getDestructiveApprovalTx(ctx, tx, id)
	if err != nil {
		return DestructiveApproval{}, err
	}
	if a.Status == "pending" && a.ExpiresAt <= now {
		if _, err = tx.ExecContext(ctx, `UPDATE destructive_approvals SET status='expired', decided_at=? WHERE id=?`, now, id); err != nil {
			return DestructiveApproval{}, err
		}
		if err = tx.Commit(); err != nil {
			return DestructiveApproval{}, err
		}
		return DestructiveApproval{}, ErrDestructiveApprovalExpired
	}
	if a.Status != "pending" {
		if a.Status == "expired" {
			return DestructiveApproval{}, ErrDestructiveApprovalExpired
		}
		return DestructiveApproval{}, ErrDestructiveApprovalDecided
	}
	if _, err = tx.ExecContext(ctx, `UPDATE destructive_approvals SET status='rejected', decided_at=? WHERE id=?`, now, id); err != nil {
		return DestructiveApproval{}, err
	}
	if err = tx.Commit(); err != nil {
		return DestructiveApproval{}, err
	}
	decided := now
	a.Status = "rejected"
	a.DecidedAt = &decided
	return a, nil
}
