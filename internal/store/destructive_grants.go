package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// 破坏性命令限时放行：
//   - 一次放行给 15 分钟，管理员可每次再延长 15 分钟；
//   - 自首次放行起总时长封顶 1 小时，到期自动失效；
//   - 绑定到「令牌 + 主机 + 动词」，缺一不可，避免一张放行条在全局生效。
const (
	DestructiveGrantWindow    int64 = 15 * 60
	DestructiveGrantMaxWindow int64 = 60 * 60
)

var (
	ErrDestructiveGrantNotFound = errors.New("放行条不存在")
	ErrDestructiveGrantExpired  = errors.New("放行条已过期，请重新签发放行")
	ErrDestructiveGrantRevoked  = errors.New("放行条已撤销")
	ErrDestructiveGrantMax      = errors.New("放行条已达到自首次放行起 1 小时的上限")
)

// DestructiveGrant 是一条限时放行条。RevokedAt 非空表示管理员提前撤销。
type DestructiveGrant struct {
	ID        int64    `json:"id"`
	TokenID   int64    `json:"token_id"`
	HostID    int64    `json:"host_id"`
	Verbs     []string `json:"verbs"`
	Reason    string   `json:"reason"`
	CreatedAt int64    `json:"created_at"`
	// FirstAt 是首次放行时刻，1 小时上限从它起算，不随后续延长重置。
	FirstAt   int64  `json:"first_at"`
	ExpiresAt int64  `json:"expires_at"`
	RevokedAt *int64 `json:"revoked_at,omitempty"`
}

// NormalizeDestructiveVerbs 校验并去重放行动词。
// 支持精确动词（rm、dd、find -delete）、前缀通配（mkfs*）与全部通配（*）。
// 动词会原样回传给前端与审计，所以不允许任意空白或控制字符。
func NormalizeDestructiveVerbs(verbs []string) ([]string, error) {
	if len(verbs) == 0 {
		return nil, errors.New("verbs 不能为空：至少选择一个要放行的破坏性动词")
	}
	out := make([]string, 0, len(verbs))
	seen := make(map[string]struct{}, len(verbs))
	for _, raw := range verbs {
		verb := strings.TrimSpace(raw)
		if err := validateDestructiveVerb(verb); err != nil {
			return nil, err
		}
		if _, dup := seen[verb]; dup {
			continue
		}
		seen[verb] = struct{}{}
		out = append(out, verb)
	}
	return out, nil
}

func validateDestructiveVerb(verb string) error {
	if verb == "*" || verb == "find -delete" {
		return nil
	}
	if verb == "" {
		return errors.New("放行动词不能为空")
	}
	base := strings.TrimSuffix(verb, "*")
	if base == "" {
		return fmt.Errorf("放行动词格式非法: %q", verb)
	}
	for _, r := range base {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if !ok {
			return fmt.Errorf("放行动词格式非法: %q", verb)
		}
	}
	return nil
}

// verbMatchesGrant 判断命令里命中的动词是否被放行条覆盖。
func verbMatchesGrant(verb, granted string) bool {
	if granted == "*" || granted == verb {
		return true
	}
	if strings.HasSuffix(granted, "*") {
		return strings.HasPrefix(verb, strings.TrimSuffix(granted, "*"))
	}
	return false
}

func scanDestructiveGrant(scanner interface{ Scan(...any) error }) (DestructiveGrant, error) {
	var g DestructiveGrant
	var verbsJSON string
	var revokedAt sql.NullInt64
	if err := scanner.Scan(&g.ID, &g.TokenID, &g.HostID, &verbsJSON, &g.Reason, &g.CreatedAt, &g.FirstAt, &g.ExpiresAt, &revokedAt); err != nil {
		return DestructiveGrant{}, err
	}
	if err := json.Unmarshal([]byte(verbsJSON), &g.Verbs); err != nil {
		return DestructiveGrant{}, fmt.Errorf("解析放行动词失败: %w", err)
	}
	if g.Verbs == nil {
		g.Verbs = []string{}
	}
	if revokedAt.Valid {
		value := revokedAt.Int64
		g.RevokedAt = &value
	}
	return g, nil
}

// CreateDestructiveGrant 签发放行条：一次给 15 分钟，1 小时上限从此刻起算。
// 调用方负责校验令牌与主机存在；现在只由管理面调用。
func (s *Store) CreateDestructiveGrant(ctx context.Context, tokenID, hostID int64, verbs []string, reason string, now int64) (DestructiveGrant, error) {
	normalized, err := NormalizeDestructiveVerbs(verbs)
	if err != nil {
		return DestructiveGrant{}, err
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return DestructiveGrant{}, fmt.Errorf("编码放行动词: %w", err)
	}
	expiresAt := now + DestructiveGrantWindow
	if max := now + DestructiveGrantMaxWindow; expiresAt > max {
		expiresAt = max
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	result, err := s.DB.ExecContext(ctx,
		`INSERT INTO destructive_grants(token_id,host_id,verbs_json,reason,created_at,first_at,expires_at) VALUES(?,?,?,?,?,?,?)`,
		tokenID, hostID, string(encoded), reason, now, now, expiresAt)
	if err != nil {
		return DestructiveGrant{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return DestructiveGrant{}, err
	}
	return DestructiveGrant{
		ID: id, TokenID: tokenID, HostID: hostID, Verbs: normalized, Reason: reason,
		CreatedAt: now, FirstAt: now, ExpiresAt: expiresAt,
	}, nil
}

func (s *Store) getDestructiveGrantTx(ctx context.Context, tx *sql.Tx, id int64) (DestructiveGrant, error) {
	g, err := scanDestructiveGrant(tx.QueryRowContext(ctx,
		`SELECT id,token_id,host_id,verbs_json,reason,created_at,first_at,expires_at,revoked_at FROM destructive_grants WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return DestructiveGrant{}, ErrDestructiveGrantNotFound
	}
	return g, err
}

// ExtendDestructiveGrant 延长 15 分钟，总时长不超过 first_at + 1 小时。
// 已过期或已撤销的放行条不能延长，只能重新签发——续期不该把失效窗口重新点亮。
func (s *Store) ExtendDestructiveGrant(ctx context.Context, id, now int64) (DestructiveGrant, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return DestructiveGrant{}, err
	}
	defer tx.Rollback()
	g, err := s.getDestructiveGrantTx(ctx, tx, id)
	if err != nil {
		return DestructiveGrant{}, err
	}
	if g.RevokedAt != nil {
		return DestructiveGrant{}, ErrDestructiveGrantRevoked
	}
	if g.ExpiresAt <= now {
		return DestructiveGrant{}, ErrDestructiveGrantExpired
	}
	capAt := g.FirstAt + DestructiveGrantMaxWindow
	if g.ExpiresAt >= capAt {
		return DestructiveGrant{}, ErrDestructiveGrantMax
	}
	expiresAt := g.ExpiresAt + DestructiveGrantWindow
	if expiresAt > capAt {
		expiresAt = capAt
	}
	if _, err = tx.ExecContext(ctx, `UPDATE destructive_grants SET expires_at=? WHERE id=?`, expiresAt, id); err != nil {
		return DestructiveGrant{}, err
	}
	if err = tx.Commit(); err != nil {
		return DestructiveGrant{}, err
	}
	g.ExpiresAt = expiresAt
	return g, nil
}

// RevokeDestructiveGrant 提前撤销。已撤销的重复撤销按成功处理（幂等）。
func (s *Store) RevokeDestructiveGrant(ctx context.Context, id, now int64) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	g, err := s.getDestructiveGrantTx(ctx, tx, id)
	if err != nil {
		return err
	}
	if g.RevokedAt == nil {
		if _, err = tx.ExecContext(ctx, `UPDATE destructive_grants SET revoked_at=? WHERE id=?`, now, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListActiveDestructiveGrants 列出当前有效的放行条（未撤销且未过期）。
func (s *Store) ListActiveDestructiveGrants(ctx context.Context, now int64) ([]DestructiveGrant, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT id,token_id,host_id,verbs_json,reason,created_at,first_at,expires_at,revoked_at FROM destructive_grants
		 WHERE revoked_at IS NULL AND expires_at>? ORDER BY id DESC`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]DestructiveGrant, 0)
	for rows.Next() {
		g, scanErr := scanDestructiveGrant(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// DestructiveGrantAllows 判断 token+host 是否有覆盖该动词的有效放行条。
// 只查当前有效行；表很小且有 (token_id, host_id, expires_at) 索引。
func (s *Store) DestructiveGrantAllows(ctx context.Context, tokenID, hostID int64, verb string, now int64) (bool, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT verbs_json FROM destructive_grants
		 WHERE token_id=? AND host_id=? AND revoked_at IS NULL AND expires_at>?`, tokenID, hostID, now)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return false, err
		}
		var verbs []string
		if err := json.Unmarshal([]byte(raw), &verbs); err != nil {
			// 单行数据损坏不能拖垮所有放行判定：跳过这一行，剩余的照常匹配。
			continue
		}
		for _, granted := range verbs {
			if verbMatchesGrant(verb, granted) {
				return true, nil
			}
		}
	}
	return false, rows.Err()
}
