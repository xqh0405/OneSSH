# 变更日志

本文件记录 OneSSH 的重要变更，格式参考 [Keep a Changelog](https://keepachangelog.com/)。

## [未发布]

### 变更（升级前请读）

- **记忆功能整体移除**：`memory` 工具组与 `memory_remember` / `memory_recall` / `memory_list` / `memory_update` / `memory_forget` / `memory_stats` / `memory_sleep` 七个工具不再注册，控制台「记忆」页、`GET /api/v1/memories`、`GET /api/v1/memories/stats`、`DELETE /api/v1/memories/{id}` 与 `ONESSH_EMBEDDING_*` 配置一并删除；MCP 卡片视图与预览资产同步清理。旧配置或既有令牌的 `disabled_tools` 里残留 `memory` 会被忽略，不会导致启动失败。数据库里已有的 `memories` 表与历史行**保留不动**（迁移是历史事实，不做改写），只是不再有任何代码读写；删除主机时仍会清理该主机名下的历史记忆行。跨会话记忆请改用独立的记忆组件。
- **`ONESSH_ADMIN_PASSWORD` 现在至少 12 个字符**，不足时启动直接失败并说明原因。管理员口令是进入全部主机配置与凭据的唯一凭据，短口令配上在线爆破就是一道纸门。升级前先确认现有口令长度，否则容器会起不来。
- **破坏性命令默认被拦截**：`rm` / `rmdir` / `unlink` / `shred` / `truncate` / `dd` / `mkfs*` / `shutdown` / `reboot` 等命令会被网关拒绝执行。升级后原本靠 `exec` 做清理的流程会收到明确拒绝，需要的话用 `ONESSH_DESTRUCTIVE_COMMANDS=allow` 关闭护栏。
- **管理会话改为服务端状态后，升级会强制所有人重新登录一次**（旧格式 Cookie 直接失效）。无害但需知道。
- **反代部署建议设置 `ONESSH_TRUSTED_PROXIES`**。登录限速按来源地址计数；不设置时只认直连对端，放在 nginx 后面会让所有请求共用代理的一个额度。该变量同时决定 `X-Forwarded-For` 是否被采信——不设置时任何客户端都无法靠伪造这个头绕过限速。

### 新增

- 破坏性命令限时放行：控制台新增「临时放行」页与 `GET/POST /api/v1/destructive-grants`、`POST /api/v1/destructive-grants/{id}/extend`、`DELETE /api/v1/destructive-grants/{id}`。放行条绑定令牌 + 主机 + 动词（支持 `mkfs*` 与 `*` 通配），一次放行 15 分钟、每次可再延长 15 分钟、自首次放行起最长 1 小时，到期自动失效，撤销立即生效；删除令牌或主机时一并清理。 被拦截的调用会新增生成待审批单：护栏改为一次收集命令里全部未放行的动词，按「令牌 + 主机 + 动词组」复用未处理的 pending 单（1 小时自动过期），返回 `ApprovalRequiredError` 带审批单号；新增 `GET /api/v1/destructive-approvals`、`POST /api/v1/destructive-approvals/{id}/approve`（`minutes` 为 15/30/45/60，签发对应时长放行条）与 `POST /api/v1/destructive-approvals/{id}/reject`。批准不会自动重跑原命令。护栏改在 `execx.Run` 唯一出口按动词查询放行条，`exec`、`exec_many`、`script_run`、`job_start` 与 stdin 脚本检查共用同一判定；内部维护命令没有调用方作用域，不受放行条影响。签发、延长、撤销走管理面审计。
- 审计保留与导出：`ONESSH_AUDIT_RETENTION_DAYS`（默认 180 天，`0` 永久保留）到点自动清理；`GET /api/v1/audit/export?format=csv|json` 按与列表一致的筛选条件流式导出（单次上限 10 万行，响应头 `X-OnesSH-Export-Limit` 声明上限；超出时用 `before` 游标分批导出）。CSV 里 `=`/`+`/`-`/`@` 开头的单元格加前导单引号——审计内容外部可控，导出后被表格软件打开就是一条公式注入路径。
- 动态客户端注册收紧：按来源限速（每分钟 20 个）、客户端总量上限 1000、注册时清理 7 天内从未换到令牌的客户端；新增 `GET /api/v1/oauth-clients` 与 `DELETE /api/v1/oauth-clients/{client_id}`，撤销会连同该客户端的访问令牌、授权码与刷新令牌一起删除（`tokens` 表没有指向 `oauth_clients` 的外键，不显式删就是「删了配置、令牌还能用」）。OAuth 同意页现在显示客户端注册时间，一小时内注册的用警示色提示「未经管理员审核」——动态注册匿名开放，这是同意钓鱼的主要入口。
- 终端链接协议白名单：应用入口给 `window.open` 包了一层，只放行 `http(s)` 与站内相对路径。终端里的 OSC 8 链接内容由远端主机决定，第三方库会直接 `window.open(uri)` 不校验协议。
- 破坏性命令护栏：默认拦截删除文件（`rm` / `rmdir` / `unlink` / `shred` / `truncate`）、毁磁盘（`dd` / `mkfs*` / `wipefs` / `fdisk` / `parted`）与停机重启（`shutdown` / `reboot` / `poweroff`）类命令，覆盖 `exec`、`exec_many`、`job_start`、`script_run`（含 `bash -s` 从 stdin 读脚本的情况），能识别 `sudo`、`env VAR=1`、`xargs`、`$(...)`、`bash -c '...'`、`find -delete` 这些包装形态。`ONESSH_DESTRUCTIVE_COMMANDS=allow` 关闭。**它是误操作护栏，不是安全边界**：base64、变量拼接、写进文件再执行都能绕过——那条路只能靠权限收敛，不是文本匹配能解决的。
- 脚本参数改为环境变量传入：`script_run` 的 `params` 折成 `ONESSH_PARAM_<key>`，**不再做 `{{key}}` 文本替换**。值不进入脚本正文，因此不存在引号、`$`、反引号被二次解释的问题（提示注入到 RCE 那条路）；参数名会拼进环境变量名，做了标识符校验。当前实例没有存量脚本，所以没有兼容负担。
- 主机授权校验下沉到工具注册层：注册时统一检查入参里的 `host` / `src_host` / `dst_host` / `hosts` 是否在当前令牌执行范围内，各 handler 里原有的检查保留为纵深。这样「新工具忘了写校验」不再等于完整越权——默认从严，配置管理类工具要放宽必须显式用 `registerGlobal` 注册。`host_test` 因此归入受执行范围约束的一侧（它会在目标机执行 `uptime`），manage_hosts 不再能测令牌范围外的主机。
- 管理会话可吊销：Cookie 里只放「会话 id + 过期时间 + 签名」，能否登录以新增的 `admin_sessions` 表为准。新增 `POST /api/v1/logout` 与控制台顶部的登出入口；改口令重启后旧会话全部作废（启动时比对口令指纹，不一致就清空会话表）——这正是不小心泄露口令时最想要的效果，而此前只能等 24 小时自然过期或更换主密钥。会话行在启动时清理过期项。
- 优雅停机：收到 SIGTERM（`docker stop`）或 Ctrl-C 后停止接受新请求，最多等 15 秒让在途请求收尾，超时强制退出。此前进程被直接杀掉，正在写的文件与在途命令记录会断在半路。
- 安全响应头：所有响应补 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Permissions-Policy`，只有确实走 HTTPS 时才发 `Strict-Transport-Security`（明文部署发 HSTS 会把域名锁死在 HTTPS，直接打不开页面）。
- 服务端超时：`ReadTimeout` 10 分钟挡住「发完头再一点点挤 body」的连接占用，`IdleTimeout` 2 分钟回收空闲 keep-alive；不设 `WriteTimeout`（SSE、Web 终端、大文件下载是长连接）。上传路径在 `streamUpload` 里自行清空读超时，64GiB 上限不受影响。
- 依赖与静态扫描进 CI：新增 `security` 作业跑 `govulncheck`（只拦代码里真正调用到的漏洞）与 `gosec`（高危 + 中置信度起），e2e 依赖它；前端作业增加 `npm audit --omit=dev`。另加 CodeQL 工作流（Go + TypeScript，结果进 Security 标签页）与 Dependabot（gomod / npm / actions / docker）。
- `SECURITY.md`：漏洞报告渠道、范围界定与「什么不算漏洞」（持令牌者的授权操作、部署姿势问题）。
- 前端生产依赖升级到 `react-router-dom` 7.18.7 / `react-router` 7.18.7：7.18.2 受多条公告影响（SSR 渲染 DoS、turbo-stream 反序列化原型污染、meta refresh XSS、`redirect()` 制表符绕过、`matchPath` ReDoS、Origin 校验跨 scheme 绕过），`npm audit --omit=dev` 此前报 1 高 1 中。`web/dist` 已重建，避免原生 `go build` 内嵌旧产物。
- 管理面操作审计：`/api/v1` 下的写操作（`POST`/`PUT`/`PATCH`/`DELETE`）以及敏感读操作（文件下载、打开 Web 终端）全部入库。审计记录新增 `source` 字段区分来源：`mcp` 为 Agent 工具调用，`admin` 为管理员会话，`token` 为令牌走管理面上传端点。此前管理面改主机、签发令牌、读取私钥明文、轮换主机密钥都不留痕。
- OAuth 授权决策审计：`oauth.approve` / `oauth.deny` 记录客户端标识、名称、回调地址、授权范围与是否给出主机管理权限——这是把执行权限交给第三方客户端的那一下点击。
- 登录审计：成功与失败都记 `POST /login`，含来源地址与结果，不记口令（也不记长度）。被限速的请求不写审计，避免攻击者用高频请求撑爆审计表。
- 管理登录失败限速：同一来源连续失败到第 5 次开始退避（15 秒起步翻倍，上限 15 分钟），成功后清零；状态放内存，来源地址可按 `ONESSH_TRUSTED_PROXIES` 采信 `X-Forwarded-For`。
- 脚本库：新增 `scripts` 工具组与 `script_save` / `script_list` / `script_get` / `script_delete` / `script_run`。脚本按名字存在网关里（同名覆盖并保留 id），`script_run` 渲染 `{{参数}}` 占位后通过 stdin 执行，解释器按 shebang 推断、没有 shebang 用 bash；与 `exec` 一样生成 `run_id` 并写入命令记录。WebUI 新增「脚本」页，REST 提供 `GET/POST /api/v1/scripts` 与 `GET/PUT/DELETE /api/v1/scripts/{id}`。脚本正文在审计中只记长度；正文上限 256KiB。
- `exec` 新增 `stdin` / `stdin_encoding`：脚本或文件内容走 SSH 数据通道，远端用 `bash -s`、`cat > 文件` 等方式接收，避免把内容拼进 `command` 后与引号、变量展开、反斜杠反复搏斗；`base64` 可传二进制，上限 4MiB。
- `file_write` 新增 `append`：追加写入而不截断已有内容，用于分段写长脚本；追加路径不做临时文件 + rename，结果中 `appended=true`，此时 `sha256` 是本次片段摘要。
- 大文件上传：新增 `upload_ticket` 工具与 `POST /upload/{ticket}` 端点。MCP 工具参数由模型自己写出，内容走参数就要经过上下文，所以 `file_write` 与 `exec` 的 `stdin` 实际只适合几 MB 以内的文本；`upload_ticket` 只签发一次性上传地址（默认 15 分钟、绑定主机与可选路径、成功即失效），由 Agent 自己的 shell 执行 `curl -F` 完成传输，网关流式转发到目标主机并返回 `bytes` 与 `sha256`。路径一旦写进票据，上传时用 query 也改不到别处；传输失败会把票据放回去供重试。
- MCP 令牌可直接调用上传端点（`Authorization: Bearer`），且**只放行上传**：管理面的其余接口仍然只认管理员会话，`files` 组被禁用时上传一并拒绝。

### 修复

- 上传票据按令牌**当前**状态重校验：票据是签发时的授权快照，此前签发后禁用 `files` 工具组或把主机从令牌上摘掉，票据在剩余有效期内仍可用。现在消费票据前再判一次，撤销立刻生效。
- 审计脱敏补上 `env` / `set` / `params` 的值：这三处是凭证的常见落点，此前会明文进审计表。键保留（审计要能回答「动了哪些维度」）；`command` 故意不脱敏——命令记录的意义就是回答「到底跑了什么」。
- 归档主机不再能从 Web 侧连回去：文件列表、下载与 Web 终端此前只查主机是否存在，归档后仍可访问，与「断开连接、停止监控、对令牌与界面不可见」的语义不符。
- 数据落盘权限与容器降权：进程启动时把 umask 收到 `0077`（SQLite 的 `-wal`/`-shm`、job 日志、上传临时文件都跟着收紧），`store.Open` 显式把数据目录收到 `0700`、库文件收到 `0600`（升级上来的旧库是 `0644`）；镜像新增 `onessh` 用户（uid 10001），入口脚本交接数据目录后 `exec su-exec` 降权，应用进程不再以 root 运行。
- 管理员口令比较改为先压成定长摘要（SHA-256）再常量时间比较：`subtle.ConstantTimeCompare` 在长度不等时立即返回，直接比原文等于把口令长度泄露给计时侧信道。
- 主机命令脚本的环境变量名统一校验：`job_start` 的 `env` **键**此前是裸拼进远端 `export` 行的，键里出现分号、换行或 `$()` 就会被当成脚本语句执行（如 `{"X=1; touch /tmp/pwned #":"v"}`）。现在校验下沉到 `execx.Run` 这个唯一出口，`job_start`、`exec`、脚本库以及后续新增的调用方一并覆盖；`session_env` 改用同一套校验，不再各写一份正则。
- 脚本库加归属：`scripts` 表新增 `owner_token_id`，MCP 侧只有创建脚本的令牌能覆盖或删除它。此前 `script_save` / `script_delete` 没有任何权限校验，任一令牌都能改写管理员常用脚本，等另一个令牌在核心主机上 `script_run` 时执行它的代码（跨令牌投毒）。管理员在控制台维护的脚本与升级前遗留的共享脚本对 MCP 侧只读；`script_list` 新增 `editable` 字段，标出当前令牌能改哪几份。
- 脚本归属在管理端编辑时保持不变：`SaveScript` 的同名 upsert 只更新正文与说明，不改 `owner_token_id`，避免一次控制台编辑就把令牌创建的脚本变成人人可改。
- `file_edit` 写回时保留原文件权限：此前固定按 `0644` 重建，编辑可执行脚本会丢掉执行位（`./script.sh` 直接 permission denied），编辑 `0600` 的私钥反而被放宽。

## [0.1.21] - 2026-11-01

### 新增

- 支持导入受口令保护的私钥（OpenSSH 新格式与传统 PEM 加密格式）：WebUI 导入表单新增可选的「私钥口令」，`POST /api/v1/keys` 新增只写字段 `passphrase`。网关在导入时解密并重新编码为无口令 OpenSSH 私钥，再由主密钥 AES-256-GCM 加密保存；口令只在本次请求内存中使用，不落库、不进日志。缺少口令或口令错误时分别给出明确提示；OpenSSH 格式无法表示的 DSA 等密钥类型会拒绝导入（[#29](https://github.com/Lynricsy/OneSSH/issues/29)）。

### 修复

- WebUI 编辑已配置跳板的主机时，选择“直连（不使用跳板）”后不再回弹原跳板；保存时继续省略 `jump_host` 以清除跳板配置。新增 Playwright WebUI 回归测试并接入 CI（[#28](https://github.com/Lynricsy/OneSSH/pull/28)）。

## [0.1.20] - 2026-10-25

### 新增

- 后台任务自动清理：启动约 1 分钟后及此后每小时逐台主机探测全部运行中任务（每台独立预算，慢主机不会挤掉排队的主机），本轮确实探测失败且连续 7 天无法确认的任务标为 `lost` 并同步命令记录为失联；结束超过 30 天的任务记录自动删除，读取其日志时返回 410 并说明原因。升级时存量运行中任务从迁移时刻起算 7 天宽限期。
- 主机归档：WebUI 主机「⋯」菜单新增「归档 / 取消归档」，列表默认隐藏已归档主机并提供筛选。归档主机保留配置与历史，但断开连接、停止监控与任务刷新，并对所有 MCP 令牌隐藏；终端、文件、指标与概览不再列出它。仍被活跃主机用作跳板的主机不能归档。
- 新增 `ONESSH_MASTER_KEY_FILE`：从文件读取主密钥，便于配合 Docker secrets、systemd credential，避免主密钥明文出现在环境变量；与 `ONESSH_MASTER_KEY` 互斥，同时设置时启动报错。`docker-compose.yml` 允许把 `ONESSH_MASTER_KEY` 置空以改用文件，变量未定义时仍在 Compose 阶段直接报错；README 补充 Docker secrets 叠加示例（[#27](https://github.com/Lynricsy/OneSSH/pull/27)）。

### 修复

- WebUI「后台任务」页在存在离线主机上的运行中任务时一直停在骨架屏：任务列表（`GET /api/v1/jobs` 与 MCP `job_list`）原先逐个登录主机刷新，连接池对同一主机串行拨号，每个失联任务都要等满建连与握手超时。现在按主机分组、每台只连一次、主机间并发，整批硬性截止 8 秒：即使连接池主机锁被占用或已有连接不回应 session 请求，也会到点直接返回；仍挂着上一次刷新的主机不会重复叠加刷新。未能确认的任务保留在列表中并带 `refresh_error`，界面显示为「状态未知」，不再静默消失。

### 安全

- 构建工具链 Go 升级至 1.26.10（`go.mod`，CI 与发布构建据此安装），修复 govulncheck 报告的 16 个静态可达标准库告警，涉及 `net/http`（HTTP/1 与 HTTP/2 服务端/客户端、Range 头解析）、`net/textproto`/`mime/multipart`、`crypto/tls`、`crypto/x509`、`net/url`、`encoding/asn1`（GO-2026-6809、6617、6613、6612、6611、6610、6609、6608、6607、6605、6603、6218、6090、6089、5972、5026）。
- 前端构建依赖 `vite` 升级至 6.4.5，修复开发服务器相关的 GHSA-587h-7wmj-h5pm、GHSA-698v-4r3x-3vcv、GHSA-r825-w8mm-5pxw、GHSA-rq7h-c2jc-7f22、GHSA-9jrq-w75r-8gcw；只影响 `npm run dev`，不影响嵌入发布产物的静态资源。

## [0.1.19] - 2026-10-14

### 新增

- 正式发布的镜像同时推送到 Docker Hub（`lynricsy/onessh`）与 GHCR，两边标签相同、摘要一致，并各自附带构建 provenance。

### 安全

- 升级 `golang.org/x/crypto` 至 v0.56.0，修复 SSH 通道死锁导致的拒绝服务问题（GO-2026-6354、GO-2026-6355）。
- 升级 `golang.org/x/image` 至 v0.45.0，修复 WebP（VP8L）解码时的过量内存分配（GO-2026-6222），影响 `image_view`。
- 前端构建依赖 `source-map-js` 升级，修复 GHSA-68fv-2mgg-jv7q。

### 优化

- `host_status` 实时采样不再完整解析一遍随即丢弃的首轮输出，只提取计算 CPU 差值所需的计数。

## [0.1.18] - 2026-09-17

### 新增

- 令牌级 MCP 工具组 denylist：手动创建/更新令牌与 OAuth 同意页可选择与 `ONESSH_DISABLED_TOOLS` 相同的工具组；对该 Bearer 主体，`tools/list` 隐藏、`tools/call` 拒绝并记审计，MCP Apps 卡片同步不可见；有效禁用 = 进程级 ∪ 令牌级。WebUI / REST 管理面不受影响。新增 `GET /api/v1/tool-groups`、`PUT /api/v1/tokens/{id}`（名称与权限全量替换）。

## [0.1.17] - 2026-09-11

### 新增

- 新增 `ONESSH_DISABLED_TOOLS`：按工具组（`hosts`、`exec`、`fanout`、`jobs`、`files`、`search`、`monitor`、`image`、`memory`）关闭 MCP 暴露面，常用于 Agent 自带记忆系统时设置 `memory`。被关闭的组不注册为工具，服务器 `instructions` 中对应段落与该组的 MCP Apps 卡片资源同步移除；未知组名在启动时直接报错。WebUI 与 REST 管理接口不受影响（[#20](https://github.com/Lynricsy/OneSSH/issues/20)）。

## [0.1.16] - 2026-09-03

### 修复

- 修复长期在线的 MCP 客户端（如 ChatGPT connector）在 access token 到期刷新时可能被永久踢下线的问题（[#18](https://github.com/Lynricsy/OneSSH/issues/18)）：
  - 将 OAuth refresh token 消费、新 access token 与替代 refresh token 的签发合并为单个立即写事务；任何一步失败都整体回滚，旧 refresh token 保持可用，客户端重试即可自愈，不再出现凭据被烧毁却没有替代品的情况。
  - 所有数据库写事务改用 `BEGIN IMMEDIATE`（`_txlock=immediate`）：先取写锁再读取，消除 WAL 下「先读后写」事务因读快照过期立即失败的 `SQLITE_BUSY_SNAPSHOT`，该错误不受 `busy_timeout` 保护。此前监控采样等并发写入随时可能撞上刷新流程。
  - `/oauth/token` 的服务端内部错误改以 5xx 返回，与 `invalid_grant` 等协议级 4xx 区分开，客户端据此退避重试而不是判定凭据永久失效。
- `/oauth/token` 的服务端内部错误现在写入日志（含 grant_type 与底层错误），此前这类故障在服务端不留任何痕迹；OAuth 动态注册失败同样补上日志。

## [0.1.15] - 2026-09-03

### 新增

- MCP Apps 交互卡片：全部 32 个工具各带一张自包含 HTML 卡片，在 ChatGPT 网页版、Claude 等支持该扩展的客户端里把工具结果直接渲染成界面，而不是一段 JSON。
  - 工具描述符带 `_meta.ui.resourceUri`，资源以 `text/html;profile=mcp-app` 返回，走 `postMessage` 上的 `ui/*` JSON-RPC 与宿主通信。
  - 另附旧版 `openai/outputTemplate` 别名，指向同一份正文的 `text/html+skybridge` 版本；该资源走 URI 模板发布，不会把 `resources/list` 刷成两倍长。
  - 资源 URI 按内容哈希版本化，卡片内容变更后宿主缓存自动失效。
  - 卡片跟随宿主主题与设计令牌切换深浅色，交互限于翻页、进目录、预览、刷新等只读导航；有副作用的工具不允许由卡片发起调用。
  - 新增 `ONESSH_MCP_APPS` 开关（默认 `on`），`off` 时不发布任何卡片资源与 `_meta`。
  - 新增预览画廊 `internal/mcpserver/apps/preview/`，用静态服务器即可离线验收全部卡片。
  - 新增卡片运行时一致性测试并接入 CI：在 Node 里执行 `runtime.js`，覆盖 `ui/*` 协议报文、只读回调白名单与 32 张卡片对真实样例的渲染。

## [0.1.14] - 2026-08-27

### 修复

- 修复大量主机同时采样时的 SQLite 写锁竞争：
  - 串行化指标写入、指标清理与审计写入，保留数据库多连接读取能力。
  - 每轮监控固定使用最多 5 个采样 worker；上一轮未结束时跳过新的轮询，避免跨轮次突破并发上限或累积 goroutine。
  - 轮询取消后停止派发新任务，并等待活动 worker 退出。
- 每 10 分钟尝试执行 `PRAGMA wal_checkpoint(TRUNCATE)` 回收 WAL 文件；检查点被活动连接阻塞时记录 `busy=1` 并在下一周期重试。
- 为 SSH 协议握手增加 15 秒期限并接入调用上下文取消，避免目标接受 TCP 后不发送 SSH banner 时无限等待。
