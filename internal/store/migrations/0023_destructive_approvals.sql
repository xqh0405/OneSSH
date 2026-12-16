-- 破坏性命令审批单：调用被拦截时生成一条待审批记录，管理员批准后为该令牌+主机+动词
-- 签发指定时长的放行条。同一令牌+主机+同一组动词的待审批单复用，避免重复调用刷屏。
CREATE TABLE IF NOT EXISTS destructive_approvals (
  id INTEGER PRIMARY KEY,
  token_id INTEGER NOT NULL,
  host_id INTEGER NOT NULL,
  verbs_json TEXT NOT NULL,
  command_preview TEXT NOT NULL DEFAULT '',
  tool TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','expired')),
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  seen_count INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  grant_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_destructive_approvals_lookup
  ON destructive_approvals(token_id, host_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_destructive_approvals_status
  ON destructive_approvals(status, expires_at);
