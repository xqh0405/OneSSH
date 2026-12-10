package store

import (
	"context"
	"database/sql"
	"errors"
)

// 管理会话的服务端状态。Cookie 只携带会话 id 与签名，能否登录以这张表为准：
// 登出、改口令踢下线都变成一行删除，不需要重启或轮换主密钥。
//
// 会话不记「谁」——管理面只有一个管理员，记 id 与时间足够支撑吊销与审计。

func (s *Store) CreateAdminSession(ctx context.Context, id string, now, expiresAt int64) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO admin_sessions(id,created_at,expires_at) VALUES(?,?,?)`, id, now, expiresAt)
	return err
}

// AdminSessionValid 判断会话 id 是否仍有效。过期行按无效处理，由清理动作回收。
func (s *Store) AdminSessionValid(ctx context.Context, id string, now int64) (bool, error) {
	var exists int
	err := s.DB.QueryRowContext(ctx, `SELECT 1 FROM admin_sessions WHERE id=? AND expires_at>?`, id, now).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// DeleteAdminSession 是登出：删掉一行后该 Cookie 立刻失效。
func (s *Store) DeleteAdminSession(ctx context.Context, id string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.DB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE id=?`, id)
	return err
}

// DeleteExpiredAdminSessions 回收过期会话，启动时调用一次即可。
func (s *Store) DeleteExpiredAdminSessions(ctx context.Context, now int64) (int64, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	result, err := s.DB.ExecContext(ctx, `DELETE FROM admin_sessions WHERE expires_at<=?`, now)
	if err != nil {
		return 0, err
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	return removed, nil
}

// SyncAdminPasswordFingerprint 记录当前管理员口令的指纹。指纹变了说明口令换过，
// 此时作废全部会话——否则旧 Cookie 会一直有效到 24 小时过期，而那正是
// 「怀疑泄露后改口令」最想避免的事。返回是否发生了作废。
func (s *Store) SyncAdminPasswordFingerprint(ctx context.Context, fingerprint string) (bool, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var stored string
	err := s.DB.QueryRowContext(ctx, `SELECT password_fingerprint FROM admin_auth_meta WHERE id=1`).Scan(&stored)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err = s.DB.ExecContext(ctx, `INSERT INTO admin_auth_meta(id,password_fingerprint) VALUES(1,?)`, fingerprint)
		return false, err
	case err != nil:
		return false, err
	case stored == fingerprint:
		return false, nil
	}
	if _, err = s.DB.ExecContext(ctx, `UPDATE admin_auth_meta SET password_fingerprint=? WHERE id=1`, fingerprint); err != nil {
		return false, err
	}
	if _, err = s.DB.ExecContext(ctx, `DELETE FROM admin_sessions`); err != nil {
		return false, err
	}
	return true, nil
}
