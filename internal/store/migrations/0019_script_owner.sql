-- 脚本归属：owner_token_id 非空表示由某个 MCP 令牌创建，只有它能覆盖或删除。
-- 为空表示管理员创建，或升级前遗留的共享脚本：MCP 侧只读，改由 WebUI 维护。
-- 不加外键：令牌被删除后脚本仍要留着（它可能正是排查问题的线索），
-- owner 变成一个不会再有人匹配的 id，等价于「只读」，语义上正合适。
-- 已知残余：tokens.id 是 INTEGER PRIMARY KEY（无 AUTOINCREMENT），删掉最大 id 的令牌后
-- 新令牌可能复用同一个 id，从而继承这些脚本的写权限。影响面是「新令牌能改已删令牌的脚本」，
-- 不是跨信任域越权；要彻底消除需把归属改成 token_hash 或加 AUTOINCREMENT，留待后续。
ALTER TABLE scripts ADD COLUMN owner_token_id INTEGER;
