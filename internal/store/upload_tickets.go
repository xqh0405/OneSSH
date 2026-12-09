package store

import (
	"context"
	"database/sql"
	"errors"
)

// UploadTicket 是 upload_ticket 工具签发的短期上传凭据。
// 明文只在签发时返回一次，库里只留 sha256；used_at 非空表示已经被一次上传消费。
type UploadTicket struct {
	ID        int64
	TokenID   int64
	HostID    int64
	Path      string
	CreatedAt int64
	ExpiresAt int64
	UsedAt    sql.NullInt64
	Bytes     sql.NullInt64
	SHA256    sql.NullString
}

// ErrUploadTicketInvalid 同时覆盖「不存在」「已过期」「已被使用」三种情况。
// 对外不区分：区分开就等于把「这张票据曾经存在过」告诉了一个拿不到票据的人。
var ErrUploadTicketInvalid = errors.New("上传票据无效、已过期或已被使用")

const uploadTicketColumns = `id,token_id,host_id,path,created_at,expires_at,used_at,bytes,sha256`

func scanUploadTicket(row *sql.Row) (UploadTicket, error) {
	var t UploadTicket
	err := row.Scan(&t.ID, &t.TokenID, &t.HostID, &t.Path, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt, &t.Bytes, &t.SHA256)
	return t, err
}

// CreateUploadTicket 落一条新票据。顺带删掉已过期的旧票：数量很少，
// 这样就不必为它单独安排一个清理任务。
func (s *Store) CreateUploadTicket(ctx context.Context, hash string, tokenID, hostID int64, path string, now, expiresAt int64) (UploadTicket, error) {
	if _, err := s.DB.ExecContext(ctx, `DELETE FROM upload_tickets WHERE expires_at<?`, now); err != nil {
		return UploadTicket{}, err
	}
	res, err := s.DB.ExecContext(ctx,
		`INSERT INTO upload_tickets(ticket_hash,token_id,host_id,path,created_at,expires_at) VALUES(?,?,?,?,?,?)`,
		hash, tokenID, hostID, path, now, expiresAt)
	if err != nil {
		return UploadTicket{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return UploadTicket{}, err
	}
	return s.getUploadTicketByID(ctx, id)
}

func (s *Store) getUploadTicketByID(ctx context.Context, id int64) (UploadTicket, error) {
	return scanUploadTicket(s.DB.QueryRowContext(ctx, `SELECT `+uploadTicketColumns+` FROM upload_tickets WHERE id=?`, id))
}

// ConsumeUploadTicket 原子地占用一张票据：同一条 SQL 里判有效并置 used_at，
// 并发的两次上传只有一次能拿到 RowsAffected=1，不会双写同一个目标。
func (s *Store) ConsumeUploadTicket(ctx context.Context, hash string, now int64) (UploadTicket, error) {
	res, err := s.DB.ExecContext(ctx,
		`UPDATE upload_tickets SET used_at=? WHERE ticket_hash=? AND used_at IS NULL AND expires_at>?`,
		now, hash, now)
	if err != nil {
		return UploadTicket{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return UploadTicket{}, err
	}
	if affected != 1 {
		return UploadTicket{}, ErrUploadTicketInvalid
	}
	return scanUploadTicket(s.DB.QueryRowContext(ctx, `SELECT `+uploadTicketColumns+` FROM upload_tickets WHERE ticket_hash=?`, hash))
}

// ReleaseUploadTicket 把「已占用但没写成」的票据放回去。上传中途失败（目标机不可达、
// 客户端断开）时调用，让 Agent 能用同一张票重试，而不是重新申请一次。
func (s *Store) ReleaseUploadTicket(ctx context.Context, hash string) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE upload_tickets SET used_at=NULL WHERE ticket_hash=? AND bytes IS NULL`, hash)
	return err
}

// RecordUploadTicketResult 记下这次上传的字节数与摘要，供审计与事后核对。
func (s *Store) RecordUploadTicketResult(ctx context.Context, hash string, bytes int64, sum string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE upload_tickets SET bytes=?,sha256=? WHERE ticket_hash=?`, bytes, sum, hash)
	return err
}
