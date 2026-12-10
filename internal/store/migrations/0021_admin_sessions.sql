-- 管理会话：Cookie 里只放会话 id 与签名，能不能登录以这张表为准。
-- 于是「登出」与「改口令后把旧会话踢下线」都变成一行删除，不需要额外状态。
CREATE TABLE IF NOT EXISTS admin_sessions (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);

-- 口令指纹：启动时与当前 ONESSH_ADMIN_PASSWORD 的摘要比对，不一致就作废全部会话。
-- 口令来自环境变量，改口令必然伴随重启，所以重启即生效。
CREATE TABLE IF NOT EXISTS admin_auth_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  password_fingerprint TEXT NOT NULL
);
