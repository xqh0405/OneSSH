package store

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite"
)

//go:embed migrations/0001_init.sql
var migration0001 string

//go:embed migrations/0002_token_manage_hosts.sql
var migration0002 string

//go:embed migrations/0003_cleanup_orphan_host_refs.sql
var migration0003 string

//go:embed migrations/0004_oauth.sql
var migration0004 string

//go:embed migrations/0005_oauth_code_tombstone.sql
var migration0005 string

// 0006 建的是已经下线的记忆表。迁移是历史事实，不做改写：
// 旧实例的 schema_migrations 里已有这条记录，新实例建出来的表也不再有任何代码读写。
//
//go:embed migrations/0006_memories.sql
var migration0006 string

//go:embed migrations/0007_jump_host.sql
var migration0007 string

//go:embed migrations/0008_audit_token_name.sql
var migration0008 string

//go:embed migrations/0009_audit_tool_index.sql
var migration0009 string

//go:embed migrations/0010_host_tags.sql
var migration0010 string

//go:embed migrations/0011_command_runs.sql
var migration0011 string

//go:embed migrations/0012_audit_command_runs.sql
var migration0012 string

//go:embed migrations/0013_token_disabled_tools.sql
var migration0013 string

//go:embed migrations/0014_job_last_checked.sql
var migration0014 string

//go:embed migrations/0015_host_archive.sql
var migration0015 string

//go:embed migrations/0016_key_rotations.sql
var migration0016 string

//go:embed migrations/0017_scripts.sql
var migration0017 string

//go:embed migrations/0018_upload_tickets.sql
var migration0018 string

//go:embed migrations/0019_script_owner.sql
var migration0019 string

//go:embed migrations/0020_audit_source.sql
var migration0020 string

//go:embed migrations/0021_admin_sessions.sql
var migration0021 string

//go:embed migrations/0022_destructive_grants.sql
var migration0022 string

//go:embed migrations/0023_destructive_approvals.sql
var migration0023 string

type Store struct {
	DB      *sql.DB
	writeMu sync.Mutex
}

func sqliteDSN(dbPath string) (string, error) {
	absolutePath, err := filepath.Abs(dbPath)
	if err != nil {
		return "", err
	}
	uriPath := filepath.ToSlash(absolutePath)
	if uriPath[0] != '/' {
		uriPath = "/" + uriPath
	}
	query := url.Values{}
	query.Add("_pragma", "busy_timeout(5000)")
	// 写事务在读取前取得写锁，避免 WAL 读快照升级时触发 SQLITE_BUSY_SNAPSHOT。
	query.Add("_txlock", "immediate")
	query.Add("_pragma", "foreign_keys(ON)")
	return (&url.URL{Scheme: "file", Path: uriPath, RawQuery: query.Encode()}).String(), nil
}

func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建数据目录: %w", err)
	}
	// 升级上来的部署，数据目录可能是 0755（旧版本没有收紧过）。
	if err := os.Chmod(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("设置数据目录权限: %w", err)
	}
	for _, name := range []string{"artifacts", "command-runs"} {
		dir := filepath.Join(dataDir, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("创建数据目录 %s: %w", name, err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("设置数据目录权限 %s: %w", name, err)
		}
	}
	dbPath := filepath.Join(dataDir, "onessh.db")
	dsn, err := sqliteDSN(dbPath)
	if err != nil {
		return nil, fmt.Errorf("解析 sqlite 路径: %w", err)
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开 sqlite: %w", err)
	}
	if _, err = db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("设置数据库参数: %w", err)
	}
	if err = migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("执行数据库迁移: %w", err)
	}
	// 库里有加密凭据、令牌哈希与审计，必须只有属主可读写。新建的库由进程 umask
	// 保证，但升级上来的老库是旧 umask 建的（通常 0644），这里补一次显式收紧。
	if err = restrictDatabaseFiles(dbPath); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{DB: db}, nil
}

// restrictDatabaseFiles 把库文件与 SQLite 的 -wal / -shm 收到 0600。
// 后两个由 SQLite 在写入时自行创建，所以不存在时跳过。
func restrictDatabaseFiles(dbPath string) error {
	for _, path := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Chmod(path, 0o600); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("收紧 %s 权限: %w", path, err)
		}
	}
	return nil
}

// CheckpointWAL performs a WAL checkpoint with TRUNCATE mode.
// Returns (busy, error): busy=true means another connection blocked the checkpoint.
func (s *Store) CheckpointWAL(ctx context.Context) (busy bool, err error) {
	var log, checkpointed int
	err = s.DB.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &log, &checkpointed)
	return
}

type migration struct {
	version int
	sql     string
}

func migrate(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return err
	}
	for _, m := range []migration{
		{version: 1, sql: migration0001},
		{version: 2, sql: migration0002},
		{version: 3, sql: migration0003},
		{version: 4, sql: migration0004},
		{version: 5, sql: migration0005},
		{version: 6, sql: migration0006},
		{version: 7, sql: migration0007},
		{version: 8, sql: migration0008},
		{version: 9, sql: migration0009},
		{version: 10, sql: migration0010},
		{version: 11, sql: migration0011},
		{version: 12, sql: migration0012},
		{version: 13, sql: migration0013},
		{version: 14, sql: migration0014},
		{version: 15, sql: migration0015},
		{version: 16, sql: migration0016},
		{version: 17, sql: migration0017},
		{version: 18, sql: migration0018},
		{version: 19, sql: migration0019},
		{version: 20, sql: migration0020},
		{version: 21, sql: migration0021},
		{version: 22, sql: migration0022},
		{version: 23, sql: migration0023},
	} {
		if err := applyMigration(db, m); err != nil {
			return fmt.Errorf("版本 %d: %w", m.version, err)
		}
	}
	return nil
}

func applyMigration(db *sql.DB, m migration) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var applied int
	err = tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=?`, m.version).Scan(&applied)
	if err != nil {
		return err
	}
	if applied != 0 {
		return tx.Commit()
	}
	switch m.version {
	case 2:
		hasColumn, err := tableHasColumn(tx, "tokens", "manage_hosts")
		if err != nil {
			return err
		}
		if !hasColumn {
			if _, err = tx.Exec(m.sql); err != nil {
				return err
			}
		}
	case 8:
		hasColumn, err := tableHasColumn(tx, "audit", "token_name")
		if err != nil {
			return err
		}
		if !hasColumn {
			if _, err = tx.Exec(`ALTER TABLE audit ADD COLUMN token_name TEXT`); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(m.sql); err != nil {
			return err
		}
	case 11:
		hasColumn, err := tableHasColumn(tx, "jobs", "log_bytes")
		if err != nil {
			return err
		}
		if !hasColumn {
			if _, err = tx.Exec(`ALTER TABLE jobs ADD COLUMN log_bytes INTEGER NOT NULL DEFAULT 0`); err != nil {
				return err
			}
		}
		if _, err = tx.Exec(m.sql); err != nil {
			return err
		}
		hasColumn, err = tableHasColumn(tx, "command_runs", "output_cleaned")
		if err != nil {
			return err
		}
		if !hasColumn {
			if _, err = tx.Exec(`ALTER TABLE command_runs ADD COLUMN output_cleaned INTEGER NOT NULL DEFAULT 0`); err != nil {
				return err
			}
		}
	case 12:
		hasColumn, err := tableHasColumn(tx, "audit", "command_run_ids_json")
		if err != nil {
			return err
		}
		if !hasColumn {
			if _, err = tx.Exec(m.sql); err != nil {
				return err
			}
		}
	default:
		if _, err = tx.Exec(m.sql); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO schema_migrations(version,applied_at) VALUES(?,strftime('%s','now'))`, m.version); err != nil {
		return err
	}
	return tx.Commit()
}

func tableHasColumn(tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, typ string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &defaultValue, &primaryKey); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (s *Store) Close() error                     { return s.DB.Close() }
func (s *Store) Health(ctx context.Context) error { return s.DB.PingContext(ctx) }
