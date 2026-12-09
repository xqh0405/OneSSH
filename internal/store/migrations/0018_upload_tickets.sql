-- 上传票据：MCP 工具 upload_ticket 签发，Agent 拿到短期 URL 后直接 curl 上传。
-- 票据只存 sha256，明文只在签发时返回一次；used_at 非空即视为已消费。
CREATE TABLE IF NOT EXISTS upload_tickets (
  id INTEGER PRIMARY KEY,
  ticket_hash TEXT NOT NULL UNIQUE,
  token_id INTEGER NOT NULL,
  host_id INTEGER NOT NULL,
  path TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  bytes INTEGER,
  sha256 TEXT
);
CREATE INDEX IF NOT EXISTS idx_upload_tickets_expires ON upload_tickets(expires_at);
