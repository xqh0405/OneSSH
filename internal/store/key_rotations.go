package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// AddKeyRotation 写入一条轮换历史。成功与失败都记录：失败原因比成功更需要能回看。
func (s *Store) AddKeyRotation(ctx context.Context, r KeyRotation) (KeyRotation, error) {
	steps, err := json.Marshal(r.Steps)
	if err != nil {
		return KeyRotation{}, fmt.Errorf("编码轮换步骤: %w", err)
	}
	warnings, err := json.Marshal(r.Warnings)
	if err != nil {
		return KeyRotation{}, fmt.Errorf("编码轮换告警: %w", err)
	}
	if r.CreatedAt == 0 {
		r.CreatedAt = time.Now().Unix()
	}
	var oldKeyID any
	var oldKeyName any
	if r.OldKeyID != nil {
		oldKeyID = *r.OldKeyID
	}
	if r.OldKeyName != nil {
		oldKeyName = *r.OldKeyName
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO key_rotations(host_id,host_name,old_key_id,old_key_name,new_key_id,new_key_name,ok,steps_json,error,warnings_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		r.HostID, r.HostName, oldKeyID, oldKeyName, r.NewKeyID, r.NewKeyName, boolInt(r.OK), string(steps), nullText(r.Error), string(warnings), r.CreatedAt)
	if err != nil {
		return KeyRotation{}, err
	}
	r.ID, _ = res.LastInsertId()
	if r.Steps == nil {
		r.Steps = []KeyRotationStep{}
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	return r, nil
}

// ListKeyRotations 按时间倒序返回某台主机的轮换历史，limit 由调用方约束。
func (s *Store) ListKeyRotations(ctx context.Context, hostID int64, limit int) ([]KeyRotation, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,host_id,host_name,old_key_id,old_key_name,new_key_id,new_key_name,ok,steps_json,error,warnings_json,created_at
		FROM key_rotations WHERE host_id=? ORDER BY id DESC LIMIT ?`, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]KeyRotation, 0)
	for rows.Next() {
		var (
			r                    KeyRotation
			ok                   int
			stepsJSON, warnsJSON string
			oldKeyID             sql.NullInt64
			oldKeyName           sql.NullString
			errText              sql.NullString
		)
		if err := rows.Scan(&r.ID, &r.HostID, &r.HostName, &oldKeyID, &oldKeyName, &r.NewKeyID, &r.NewKeyName, &ok, &stepsJSON, &errText, &warnsJSON, &r.CreatedAt); err != nil {
			return nil, err
		}
		if oldKeyID.Valid {
			id := oldKeyID.Int64
			r.OldKeyID = &id
		}
		if oldKeyName.Valid {
			name := oldKeyName.String
			r.OldKeyName = &name
		}
		r.OK = ok != 0
		if errText.Valid {
			r.Error = errText.String
		}
		if err := json.Unmarshal([]byte(stepsJSON), &r.Steps); err != nil {
			return nil, fmt.Errorf("解析轮换步骤: %w", err)
		}
		if err := json.Unmarshal([]byte(warnsJSON), &r.Warnings); err != nil {
			return nil, fmt.Errorf("解析轮换告警: %w", err)
		}
		if r.Steps == nil {
			r.Steps = []KeyRotationStep{}
		}
		if r.Warnings == nil {
			r.Warnings = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func nullText(v string) any {
	if v == "" {
		return nil
	}
	return v
}
