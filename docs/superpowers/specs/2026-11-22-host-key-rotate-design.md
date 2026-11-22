# 主机密钥轮换（方案 A：全自动）

- 日期：2026-11-22
- 状态：待评审
- 关联：CHANGELOG 0.1.x 之后的新功能

## 1. 背景与目标

主机当前只有一个 `hosts.key_id` 字段指向密钥库，改密钥只能走 `PUT /hosts/{id}` 手改下拉。这既没有校验新钥匙能不能真的登进去，也漏掉了换钥最容易出错的一步：远端 `authorized_keys` 的追加、验证、清理顺序。

目标：在主机「⋯」菜单提供一个原子化的轮换动作，网关自己完成「写公钥 → 用新钥验证 → 切换引用 → 清理旧公钥」，失败时保证至少一把钥匙仍可用，并为每次轮换留一条可查的历史。

## 2. 用户故事

1. 作为管理员，我在主机列表点「轮换密钥」，选择「生成新密钥」或「使用已有密钥」，确认后由网关完成全流程，不需要我登录目标机。
2. 作为管理员，我能看到每一步的结果，失败时知道是哪一步失败、远端是否已回滚。
3. 作为管理员，我能在「轮换历史」里看到某台主机每次换钥的时间、旧钥 → 新钥、成功或失败原因。

## 3. 范围

做：

- `auth_type=key` 主机的单主机轮换
- 远端写 `~/.ssh/authorized_keys`（经现有跳板链）
- 新钥真实验证（一次性连接跑 `id -un`）
- 轮换历史落库与查询

不做：

- 密码主机转密钥（涉及改 `auth_type`，单独评估）
- 多主机批量轮换
- 自定义 `AuthorizedKeysFile`
- 审计表（管理 API 目前都不写审计，避免半套）

## 4. 数据模型

新增迁移 `internal/store/migrations/0016_key_rotations.sql`：

```sql
-- 每次轮换留一条记录。主机名与密钥名做快照：主机改名、密钥删除后历史仍可读。
-- 不使用外键：本库未开启 PRAGMA foreign_keys，依赖约束会造成假安全。
CREATE TABLE IF NOT EXISTS key_rotations (
  id           INTEGER PRIMARY KEY,
  host_id      INTEGER NOT NULL,
  host_name    TEXT    NOT NULL,
  old_key_id   INTEGER,
  old_key_name TEXT,
  new_key_id   INTEGER NOT NULL,
  new_key_name TEXT    NOT NULL,
  ok           INTEGER NOT NULL,
  steps_json   TEXT    NOT NULL,
  error        TEXT,
  warnings_json TEXT   NOT NULL DEFAULT '[]',
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS key_rotations_host ON key_rotations(host_id, created_at DESC);
```

Go 侧 `internal/store/models.go` 增加 `KeyRotation` 与 `KeyRotationStep`；新增 `internal/store/key_rotations.go` 提供 `AddKeyRotation`、`ListKeyRotations(ctx, hostID, limit)`。失败记录同样入库（`ok=0` 且 `error` 非空）。

同时新增 `UpdateHostKeyID(ctx, hostID, keyID)` 做单列更新，不整行重写 `hosts`——避免轮换与其它编辑并发时互相覆盖字段。

## 5. 接口

### 5.1 执行轮换

```
POST /hosts/{id}/rotate-key
{ "key_id": 12, "generate": false, "remove_old": true }
```

- `key_id` 与 `generate=true` 二选一，同时给或都不给返回 400
- `remove_old` 缺省 true
- 成功返回 200，失败返回 4xx/5xx，响应体都是同一种结构：

```json
{
  "host": { "...HostView" },
  "new_key": { "id": 13, "name": "175.178.126.56-20261122" },
  "steps": [
    { "name": "备份 authorized_keys", "ok": true },
    { "name": "写入新公钥", "ok": true },
    { "name": "新密钥验证登录", "ok": true },
    { "name": "切换主机密钥引用", "ok": true },
    { "name": "移除旧公钥", "ok": false, "detail": "旧公钥行未找到" }
  ],
  "rolled_back": false,
  "warnings": ["目标机旧公钥未清理，请手动确认"]
}
```

错误码：400 参数非法；404 主机或密钥不存在；409 主机归档 / 非 key 认证 / 该主机正在轮换 / 新钥就是当前钥；502 远端或验证失败（附 `steps` 与 `rolled_back`）。

### 5.2 查询历史

```
GET /hosts/{id}/rotations?limit=20
→ [ { "id":1, "host_id":3, "host_name":"web-1", "old_key_id":2, "old_key_name":"old",
      "new_key_id":5, "new_key_name":"new", "ok":true, "steps":[...],
      "error":null, "warnings":[], "created_at":1700000000 } ]
```

`limit` 默认 20、上限 100。归档主机仍可查历史（历史价值不随归档消失）。

两条接口都挂在管理端 API 下，沿用现有 admin 会话鉴权，不额外要求 `manage_hosts` 令牌权限——它们与主机增删改同级。

## 6. 核心流程与回滚

```
P0 前置检查：主机未归档、auth_type=key、目标钥与当前钥不同
P0 用当前凭据连一次（失败即止，远端零改动）
P1 备份 authorized_keys 原文到内存（文件不存在视为空）
P2 追加新公钥行 → 0600；已含同一 key 主体则跳过（幂等）
P3 用新钥另建一次性连接，跑 id -un 与 hosts.username 比对
P4 更新 hosts.key_id，Invalidate 连接池（含跳板依赖主机）
P5 从 authorized_keys 删掉旧公钥行（仅 remove_old 且旧钥 ≠ 新钥）
P6 写 key_rotations（成功或失败都写）
```

回滚规则：

| 失败点 | 动作 | 记录 |
|---|---|---|
| P2 写失败 | 写入是 tmp+rename 原子操作，无需回滚 | `ok=0` |
| P3 验证失败 | 用 P1 备份覆盖回去 | `ok=0`，附「检查 AuthorizedKeysFile / 家目录权限」提示 |
| P4 更新失败 | 同 P3 回滚远端 | `ok=0` |
| P5 清理失败 | **不回滚**（新钥已生效），只记 warning | `ok=1` + warning |

P2/P3/P4 失败时，只有本次 `generate=true` 新建的密钥记录才删除；用户选的是「使用已有密钥」则保留不动，避免删掉其它主机正在用的钥。

公钥行解析：按 `ssh-ed25519 <base64>` 的 key 主体匹配，忽略行尾注释，兼容带 options 前缀的行；删除旧钥时只删匹配主体的那一行。

并发：`Rotator` 内 `sync.Map` 做 per-host 锁，第二个请求直接 409。

## 7. 代码改动

| 文件 | 改动 |
|---|---|
| `internal/sshpool/pool.go` | 抽出 `dialWith(ctx, host, via, auths, callback)`；新增 `DialWithSigner(ctx, hostName, signer)`：用指定密钥建**不缓存**的一次性连接，复用跳板链与主机指纹校验 |
| `internal/keyrotate/rotator.go`（新） | `Rotator{Store, Pool, Files, Exec}` + `Rotate()` + per-host 锁 + authorized_keys 行解析 + 回滚 |
| `internal/keyrotate/rotator_test.go`（新） | 依赖以接口注入，覆盖 P2/P3/P4 失败与幂等 |
| `internal/keygen/keygen.go`（新） | 抽取 `internal/webapi/api.go` 里生成 ed25519 的逻辑，供创建密钥与轮换共用 |
| `internal/store/migrations/0016_key_rotations.sql`（新） | 见第 4 节 |
| `internal/store/models.go`、`internal/store/key_rotations.go`（新） | 历史模型与读写 |
| `internal/webapi/api.go` | 两条路由 + handler；`API` 结构加 `Rotator`，`NewAPI` 增加参数 |
| `cmd/onessh/main.go` | 组装 `keyrotate.New(...)` |
| `web/src/api/types.ts`、`queries.ts` | `KeyRotation` 类型、`useRotateHostKey`、`useHostRotations` |
| `web/src/pages/hosts.tsx` | 「⋯」菜单加「轮换密钥」「轮换历史」；弹窗与五步结果展示 |
| `web/tests/rotate-key.spec.ts`（新） | fixture 拦截接口，验证弹窗、成功与失败态渲染 |

密码主机的菜单项置灰，`title` 说明「密码认证主机不支持轮换，请先改为密钥认证」。

## 8. 前端交互

- 轮换弹窗：`○ 生成新密钥` / `○ 使用已有密钥`（下拉排除当前钥）；复选框「轮换后移除目标机旧公钥」默认勾选；确认按钮在提交后进入 loading，文案随步骤变化
- 结果：弹窗内联五步清单，成功打勾、失败给原因；`warnings` 用 warning 色提示；成功后主机列表与密钥列表同时失效刷新
- 历史弹窗：表格列「时间 / 旧钥 / 新钥 / 结果 / 失败原因」，失败行带红色标记

## 9. 测试

- 单测：P2 写失败、P3 验证失败、P4 存储失败都要断言「远端已回滚 + 新钥记录已删 + 历史已写」；同一公钥重复追加只写一次；非 key 主机、归档主机、同钥轮换返回对应错误
- e2e（`e2e/` + `docker-compose.test.yml` 的 ssh 容器）：真实跑一遍，断言旧钥登录失败、新钥成功、`authorized_keys` 只剩新钥一行、历史表有一条 `ok=1`
- Playwright：弹窗交互、失败态、历史列表渲染
- 构建校验：`go vet ./...`、`go test ./...`、`web` 下 `npm run build`、`node --test internal/mcpserver/apps/runtime.test.mjs`

## 10. 风险与缓解

| 风险 | 缓解 |
|---|---|
| 目标机 `AuthorizedKeysFile` 非默认路径 | P3 验证必然失败并回滚，错误提示里点明该原因 |
| 旧公钥被其它系统共用，清理后影响别的登录 | `remove_old` 默认开但可关；清理失败只告警不回滚 |
| 家目录只读 / 磁盘满 | P2 失败，原子写不留下半截文件 |
| 轮换中途网关重启 | 最坏情况是 `authorized_keys` 里多一行新公钥、主机引用未切换；旧钥仍在，可用；历史缺失。不做两阶段提交，接受该窗口 |
| 并发请求 | per-host 锁 + 409 |
