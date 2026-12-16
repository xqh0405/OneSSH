-- 破坏性命令限时放行条：绑定令牌与主机，按动词放行。
-- 每次放行（创建或延长）给 15 分钟，自首次放行起最长 1 小时；到期自动失效，撤销后立即失效。
CREATE TABLE IF NOT EXISTS destructive_grants (
  id INTEGER PRIMARY KEY,
  token_id INTEGER NOT NULL,
  host_id INTEGER NOT NULL,
  verbs_json TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  first_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_destructive_grants_lookup
  ON destructive_grants(token_id, host_id, expires_at);
