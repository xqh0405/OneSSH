-- 审计来源：mcp = Agent 的 MCP 工具调用（有令牌），admin = 管理员会话的操作，
-- token = 用 Bearer 令牌走管理面端点（目前只有大文件上传）。
-- 默认值让升级前的历史记录落到 mcp，语义正确：那之前只有 MCP 调用在记审计。
ALTER TABLE audit ADD COLUMN source TEXT NOT NULL DEFAULT 'mcp';
