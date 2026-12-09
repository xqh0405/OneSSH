package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
)

const scriptColumns = `id,name,description,content,created_at,updated_at`

// MaxScriptBytes 是单个脚本正文上限；MCP 的 script_save 与 REST 管理接口共用，
// 保证两条入口的限制一致。
const MaxScriptBytes = 256 << 10

// 脚本名同时是 MCP 工具与 REST 路径的唯一键，只允许字母、数字与 _ . -，
// 避免空格、斜杠和不可见字符让日志、URL 与 shell 命令都变得不可读。
var scriptNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

// ValidateScriptName 校验脚本名；调用方在写库前统一走这里，错误文案只维护一份。
func ValidateScriptName(name string) error {
	if !scriptNamePattern.MatchString(name) {
		return fmt.Errorf("脚本名 %q 不合法：允许 1-64 位字母、数字与 _ . -，且不能以符号开头", name)
	}
	return nil
}

func scanScript(row scanner) (Script, error) {
	var s Script
	err := row.Scan(&s.ID, &s.Name, &s.Description, &s.Content, &s.CreatedAt, &s.UpdatedAt)
	return s, err
}

func (s *Store) GetScriptByName(ctx context.Context, name string) (Script, error) {
	return scanScript(s.DB.QueryRowContext(ctx, `SELECT `+scriptColumns+` FROM scripts WHERE name=?`, name))
}

func (s *Store) GetScript(ctx context.Context, id int64) (Script, error) {
	return scanScript(s.DB.QueryRowContext(ctx, `SELECT `+scriptColumns+` FROM scripts WHERE id=?`, id))
}

// SaveScript 按名字 upsert：同名脚本更新正文与说明并保留 id。返回的 created 表示这次
// 是新建而不是覆盖，调用方据此区分「已保存」与「已更新」。
func (s *Store) SaveScript(ctx context.Context, name, description, content string, now int64) (Script, bool, error) {
	_, err := s.GetScriptByName(ctx, name)
	created := errors.Is(err, sql.ErrNoRows)
	if err != nil && !created {
		return Script{}, false, err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO scripts(name,description,content,created_at,updated_at)
		VALUES(?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET description=excluded.description,content=excluded.content,updated_at=excluded.updated_at`,
		name, description, content, now, now)
	if err != nil {
		return Script{}, false, err
	}
	script, err := s.GetScriptByName(ctx, name)
	return script, created, err
}

// ListScripts 只返回概览：正文用 length(cast(content as blob)) 取字节数，不读出正文。
func (s *Store) ListScripts(ctx context.Context, limit, offset int) ([]ScriptSummary, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,description,length(cast(content AS BLOB)),created_at,updated_at
		FROM scripts ORDER BY updated_at DESC,id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ScriptSummary, 0)
	for rows.Next() {
		var item ScriptSummary
		if err := rows.Scan(&item.ID, &item.Name, &item.Description, &item.Bytes, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) CountScripts(ctx context.Context) (int64, error) {
	var total int64
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM scripts`).Scan(&total)
	return total, err
}

func (s *Store) DeleteScript(ctx context.Context, id int64) error {
	result, err := s.DB.ExecContext(ctx, `DELETE FROM scripts WHERE id=?`, id)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}
