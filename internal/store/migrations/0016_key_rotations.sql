-- 每次主机密钥轮换留一条记录。主机名与密钥名做快照，主机改名、密钥删除后历史仍可读；
-- 不建外键：历史的价值就在于独立于当前数据存活。
CREATE TABLE IF NOT EXISTS key_rotations (
  id            INTEGER PRIMARY KEY,
  host_id       INTEGER NOT NULL,
  host_name     TEXT    NOT NULL,
  old_key_id    INTEGER,
  old_key_name  TEXT,
  new_key_id    INTEGER NOT NULL,
  new_key_name  TEXT    NOT NULL,
  ok            INTEGER NOT NULL,
  steps_json    TEXT    NOT NULL,
  error         TEXT,
  warnings_json TEXT    NOT NULL DEFAULT '[]',
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS key_rotations_host ON key_rotations(host_id, created_at);
