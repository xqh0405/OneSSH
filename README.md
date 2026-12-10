<div align="center">

<img src="web/public/logo.svg" alt="OneSSH" width="88" height="88" />

# OneSSH

**面向 AI Agent 的集中式 SSH 网关**

一个 Go 二进制，同时提供无状态 Streamable HTTP MCP、OAuth 2.1 授权、管理 API、实时活动流和浏览器终端。

[![CI](https://github.com/Lynricsy/OneSSH/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Lynricsy/OneSSH/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lynricsy/OneSSH?display_name=tag&sort=semver&label=release&color=0d9488)](https://github.com/Lynricsy/OneSSH/releases/latest)
[![License](https://img.shields.io/github/license/Lynricsy/OneSSH?color=0d9488)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/Lynricsy/OneSSH?logo=go&logoColor=white&color=00ADD8)](go.mod)
[![Code size](https://img.shields.io/github/languages/code-size/Lynricsy/OneSSH?color=64748b)](https://github.com/Lynricsy/OneSSH)

[![Last commit](https://img.shields.io/github/last-commit/Lynricsy/OneSSH?color=64748b)](https://github.com/Lynricsy/OneSSH/commits/main)
[![Commit activity](https://img.shields.io/github/commit-activity/m/Lynricsy/OneSSH?color=64748b)](https://github.com/Lynricsy/OneSSH/pulse)
[![Issues](https://img.shields.io/github/issues/Lynricsy/OneSSH?color=64748b)](https://github.com/Lynricsy/OneSSH/issues)
[![Stars](https://img.shields.io/github/stars/Lynricsy/OneSSH?style=flat&label=stars&color=f59e0b)](https://github.com/Lynricsy/OneSSH/stargazers)

[![GHCR](https://img.shields.io/badge/ghcr.io-lynricsy%2Fonessh-2dd4bf?logo=docker&logoColor=white)](https://github.com/Lynricsy/OneSSH/pkgs/container/onessh)
[![Docker Hub](https://img.shields.io/badge/docker.io-lynricsy%2Fonessh-2dd4bf?logo=docker&logoColor=white)](https://hub.docker.com/r/lynricsy/onessh)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP-0d9488)](#mcp-接入)
[![OAuth](https://img.shields.io/badge/OAuth-2.1%20%2B%20S256%20PKCE-0d9488)](#两种凭据)
[![Platform](https://img.shields.io/badge/platform-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows%20%C2%B7%20FreeBSD-334155)](#本地开发)
[![Arch](https://img.shields.io/badge/arch-amd64%20%C2%B7%20arm64-334155)](#持续集成与镜像)
[![CGO](https://img.shields.io/badge/CGO-free-334155)](#本地开发)

</div>

---

## 为什么需要它

让 Agent 直接持有 SSH 私钥，安全性并非无解——`authorized_keys` 的 `command=`、`from=`、`restrict`、`permitopen=`，以及 CA 证书的有效期和 principals，都能实打实地收窄一把钥匙。真正的问题是这些控制点**分散在每一台主机上**：调整一次授权要遍历所有机器，撤销同理；而 sshd 的日志只到会话粒度，看不出 Agent 究竟读写了哪些文件。OneSSH 把这些控制点收敛到网关一侧：

- **凭据不出网关。** 私钥和密码由 32 字节主密钥经 AES-256-GCM 加密存储，只在建立 SSH 连接时解密，Agent 永远拿不到明文。
- **权限可收敛。** 每个令牌绑定一组主机；执行权限与主机配置管理权限彼此独立，默认关闭后者。
- **随时可撤销。** 令牌是网关侧的一行记录，删掉即失效，不需要登录每台机器轮换 `authorized_keys`。
- **全程留痕。** 每次调用、每次权限拒绝都写审计；管理面的一举一动同样入库（改主机、签发或删除令牌、**读取私钥明文**、轮换主机密钥、OAuth 授权决策、登录成功与失败、文件下载、打开终端），审计里用 `source` 区分「人」与「Agent」；`exec`、`exec_many` 与 `job_start` 另有逐次命令记录，可查看真实退出码和 stdout / stderr。文件正文和编辑内容只记长度摘要。

对 Agent 侧则是一个标准 MCP 服务：`exec`、`file_read`、`file_edit`、`grep`、`find`、`script_run`、`memory_remember`、`memory_recall` 等工具开箱即用；常用运维脚本存在网关脚本库里一次写、反复跑，运维事实按主机跨会话持久保存。

## 快速开始

```sh
export ONESSH_MASTER_KEY="$(openssl rand -hex 32)"
export ONESSH_ADMIN_PASSWORD='replace-with-a-strong-password'

docker compose up -d
curl --fail http://localhost:8866/healthz
```

默认的 `docker-compose.yml` 会直接拉取 `ghcr.io/lynricsy/onessh:latest`，无需在部署机器上构建镜像。

打开 <http://localhost:8866/>，然后：

1. 用 `ONESSH_ADMIN_PASSWORD` 登录控制台。
2. 在**密钥**页生成 ed25519 密钥或导入 OpenSSH 私钥；受口令保护的私钥在导入时填写口令，网关解密后改由主密钥加密保存，口令本身不落库。也可以直接用主机密码。
3. 在**主机**页添加目标并点击「测试」，首次连接会记录 TOFU 指纹；目标无法直达时，可选择已配置主机作为跳板。
4. 在**令牌**页创建 Agent 令牌并选择执行范围；或者让支持 MCP OAuth 的客户端直接连 `/mcp`，在授权页勾选同样的主机与权限。
5. 手工令牌的明文只显示一次，立刻复制进 Agent 的安全配置。

> [!WARNING]
> 主密钥丢失后，已加密的 SSH 密钥和密码**无法恢复**。生产环境必须持久化保存主密钥，不要每次启动重新生成。

不想让主密钥出现在环境变量里，可以改用 Docker secrets：把密钥写入 `master.key`，把 `ONESSH_MASTER_KEY` 置空，再叠加一个 `compose.secrets.yml`：

```yaml
services:
  onessh:
    environment:
      ONESSH_MASTER_KEY_FILE: /run/secrets/onessh_master_key
    secrets:
      - onessh_master_key
secrets:
  onessh_master_key:
    file: ./master.key
```

```sh
# 已有部署：把当前主密钥原样写入文件，切勿重新生成，否则已加密凭据无法解密。
# 全新部署把第一行换成：(set -C; umask 077; openssl rand -hex 32 > master.key) &&
# set -C 拒绝覆盖已存在的 master.key；任一步失败都不会继续。
# 之后把 ONESSH_MASTER_KEY 置空：与文件互斥，但 compose 仍要求该变量已定义，down 等命令也一样。
(set -C; umask 077; printf '%s\n' "${ONESSH_MASTER_KEY:?请先导出当前主密钥}" > master.key) &&
  export ONESSH_MASTER_KEY= &&
  docker compose -f docker-compose.yml -f compose.secrets.yml up -d
```

停服不会删数据；只有确实要清空数据库和密钥时才带 `-v`：

```sh
docker compose down      # 保留数据卷
docker compose down -v   # 连数据一起删除
```

## 架构

```mermaid
flowchart LR
    subgraph clients["客户端"]
        direction TB
        Agent["AI Agent"]
        Browser["浏览器控制台"]
    end

    Gateway["OneSSH 网关<br/>单个 Go 二进制 · :8866"]

    subgraph state["本地状态"]
        direction TB
        DB[("SQLite<br/>/data/onessh.db")]
        Art["命令输出与 artifacts<br/>/data/command-runs · /data/artifacts"]
    end

    subgraph remote["远端主机"]
        direction TB
        H1["SSH 主机 A"]
        H2["SSH 主机 B"]
    end

    Agent -->|"无状态 Streamable HTTP<br/>OAuth 2.1 / Bearer"| Gateway
    Browser -->|"REST · SSE · WebSocket"| Gateway
    Gateway --> DB
    Gateway --> Art
    Gateway -->|"SSH · SFTP"| H1
    Gateway -->|"SSH · SFTP"| H2

    classDef gw fill:#0d9488,stroke:#0f766e,color:#ffffff
    class Gateway gw
```

后端只用 Go 标准库的 HTTP 路由，配合 `modelcontextprotocol/go-sdk`、`x/crypto/ssh`、`pkg/sftp` 和 CGO-free 的纯 Go SQLite。前端是 React 18 + React Router 7 + TanStack Query + Tailwind CSS v4，在 Radix UI 之上自建组件体系（浅色 / 深色 / 跟随系统三档主题），终端用 Ghostty Web 的 WASM + Canvas 实现，图表用 Recharts，最后由 `go:embed` 整体打进二进制——部署物就是一个文件。

## 能力总览

| 领域 | 能力 |
|---|---|
| **连接** | SSH 主机与 OpenSSH 密钥管理，密码与密钥两种认证；连接复用与 keepalive |
| **凭据** | 私钥与密码经 AES-256-GCM 加密存储，仅在建立 SSH 连接时解密 |
| **信任** | TOFU 主机指纹，指纹变更直接拒绝连接，重装后需在 WebUI 显式重置 |
| **授权** | MCP OAuth 2.1 授权码流程：S256 PKCE、动态客户端注册、刷新令牌轮换、授权时选择主机范围 |
| **执行** | 持久 cwd/env 的命令会话、超时控制、并发批量执行、大输出转 artifact；默认拦截删除文件与停机类命令（`ONESSH_DESTRUCTIVE_COMMANDS=allow` 可关） |
| **任务** | 后台任务的启动、状态、日志与终止，远端不留常驻组件 |
| **文件** | SFTP 读取、原子写入、`expected_sha256` 乐观锁编辑、目录浏览、跨主机传输 |
| **搜索** | `grep` / `find` 优先调用远端 ripgrep / fd，缺失时使用临时静态 helper 或纯 SFTP 自动降级 |
| **多媒体** | PNG、JPEG、GIF 首帧、WebP 的查看与缩放 |
| **监控** | Linux CPU、内存、负载、磁盘指标采集，保留 7 天 |
| **记忆** | 每台主机独立 bank + 全局 bank；FTS5、重要度与时近度混合召回，可选 OpenAI 兼容语义向量 |
| **控制台** | React 管理界面、记忆筛选与删除、SSE 实时活动流、Ghostty Web 浏览器终端 |
| **审计** | 结构化审计记录，保留调用令牌名称与 ID，并按来源区分 MCP 调用 / 管理员会话 / 令牌上传；管理面写操作与敏感读操作全量入库；按保留期自动清理，支持 CSV / JSON 导出（单次上限 10 万行，超出时用 `before` 游标分批导出）；文件正文与编辑内容只留长度摘要 |

## MCP 接入

端点固定为 `/mcp`：

```text
http://localhost:8866/mcp
```

端点采用无状态 Streamable HTTP：每个请求独立鉴权，响应可按协议使用请求级 SSE；不依赖 `MCP-Session-Id`。

`initialize` 响应会提供服务器级 `instructions`，提示 Agent 在主机任务前按需召回、在确认长期有效事实后写入、禁止保存秘密、校验记忆时效，并在事实变化时更新或删除旧记录。是否自动注入模型上下文取决于 MCP 客户端实现。

### 两种凭据

<table>
<tr><th>OAuth 2.1<br/><sub>推荐</sub></th><th>手工令牌<br/><sub>兼容</sub></th></tr>
<tr valign="top">
<td>

客户端通过资源元数据自动发现内置授权服务器，用 S256 PKCE 走授权码流程。管理员登录后在授权页选择全部主机、指定主机以及是否给出主机管理权限。

访问令牌 1 小时有效，刷新令牌 30 天有效且**每次使用都会轮换**。

</td>
<td>

给不能执行 OAuth 流程的客户端使用。在**令牌**页创建后，所有请求携带：

```http
Authorization: Bearer osh_...
```

</td>
</tr>
</table>

### 客户端配置

```json
{
  "mcpServers": {
    "onessh": {
      "type": "streamable-http",
      "url": "http://localhost:8866/mcp",
      "headers": {
        "Authorization": "Bearer osh_REPLACE_ME"
      }
    }
  }
}
```

具体字段名取决于 MCP 客户端。若客户端没有独立的 `headers` 配置，需要通过它的 HTTP transport 注入 `Authorization`。

<details>
<summary><b>OAuth 端点与生产部署要求</b></summary>

客户端会自动发现以下端点：

```text
/.well-known/oauth-protected-resource/mcp
/.well-known/oauth-authorization-server
/oauth/register
/oauth/authorize
/oauth/token
```

生产环境必须通过 HTTPS 暴露这些端点，并把 `ONESSH_PUBLIC_URL` 设为浏览器和 MCP 客户端实际访问的来源地址。只有 `localhost` 或回环地址的回调 URI 允许使用 HTTP。

</details>

### 服务器图标

设置 `ONESSH_PUBLIC_URL` 后，`initialize` 返回的 `serverInfo` 会带上 `icons`（MCP 2025-11-25 起的字段），指向与 `/mcp` 同源的 `/logo.png`：

```json
"icons": [{ "src": "https://ssh.example.com/logo.png", "mimeType": "image/png", "sizes": ["256x256"] }]
```

用 PNG 而非 SVG 是为了互操作性：规范只要求支持渲染图标的客户端必须认 `image/png` 与 `image/jpeg`，SVG 与 WebP 仅为 SHOULD。`src` 必须是绝对 URI，而 `initialize` 时拿不到请求上下文推导地址，所以未配置 `ONESSH_PUBLIC_URL` 时不发布图标。客户端是否渲染由客户端决定。

### 交互卡片（MCP Apps）

OneSSH 为**每一个工具**各提供一张 [MCP Apps](https://modelcontextprotocol.io/) 交互卡片。支持该扩展的客户端（ChatGPT 网页版、Claude 网页版与桌面版、MCPJam Inspector 等）会把工具结果直接渲染成卡片，而不是一大段 JSON：命令输出带行号与折叠、文件编辑显示彩色 diff、目录可以点进去、资源指标画成用量条、图片直接显示。

实现方式是标准的三件套，不依赖任何厂商私有协议：

- 每个工具在 `tools/list` 里带 `_meta.ui.resourceUri`，指向 `ui://onessh/<工具名>?v=<内容哈希>`。
- 同时附带旧版 `openai/outputTemplate` 别名，指向同一份正文的 `text/html+skybridge` 版本，供只认旧字段的 ChatGPT 版本读取。这份旧版资源走 URI 模板发布：按 URI 能读到，但不会出现在 `resources/list` 里，标准客户端看到的仍是干净的一份资源对应一张卡。
- 对应资源以 `text/html;profile=mcp-app` 返回一份**完全自包含**的 HTML：样式与脚本全部内联，`_meta.ui.csp` 声明不访问任何外部域，宿主据此把 iframe 的 CSP 收到最紧。卡片不申请专用沙箱源（不发布 `ui.domain`）：正文自包含、不读写任何存储，没有需要稳定独立来源的理由。
- 卡片通过 `postMessage` 上的 JSON-RPC 与宿主通信：`ui/initialize` 握手、`ui/notifications/tool-result` 接收结果、`ui/notifications/size-changed` 自适应高度，并跟随宿主下发的主题与设计令牌自动切换深浅色。

卡片内的交互**只做只读导航**：翻页、进入子目录、预览文件、刷新任务与指标、复制、全屏。执行命令、写文件、删除主机、修改记忆等有副作用的工具在 `_meta.ui.visibility` 中不带 `app`，卡片自身也有白名单拦截，不会从界面上被触发。

设置 `ONESSH_MCP_APPS=off` 可以完全关闭卡片：工具的 `_meta` 与全部 `ui://` 资源都不再发布，工具本身不受影响。被 `ONESSH_DISABLED_TOOLS` 关掉的工具组同样不再发布对应卡片——卡片按工具名发布，留着只会指向一个调用不到的工具。

### 工具清单

表中的「工具组」同时是 `ONESSH_DISABLED_TOOLS` 的取值：列进去的组既不出现在 `tools/list`，也不出现在服务器 `instructions` 里。

| 类别 | 工具组 | 工具 |
|---|---|---|
| 主机 | `hosts` | `hosts_list` · `hosts_manage_list` · `host_create` · `host_update` · `host_test` · `host_reset_fingerprint` · `host_delete` |
| 执行 | `exec` | `exec` · `session_env` · `output_read` |
| 批量执行 | `fanout` | `exec_many` |
| 后台任务 | `jobs` | `job_start` · `job_list` · `job_status` · `job_logs` · `job_kill` |
| 文件 | `files` | `file_read` · `file_write` · `file_edit` · `file_list` · `file_transfer` · `upload_ticket` |
| 搜索 | `search` | `grep` · `find` |
| 监控 | `monitor` | `host_status` |
| 多媒体 | `image` | `image_view` |
| 记忆 | `memory` | `memory_remember` · `memory_recall` · `memory_list` · `memory_update` · `memory_forget` · `memory_stats` · `memory_sleep` |
| 脚本库 | `scripts` | `script_save` · `script_list` · `script_get` · `script_delete` · `script_run` |

常用编码工具是完整对齐的：`file_read`、`file_write`、`file_edit`、`exec`、`grep`、`find`、`file_list` 分别对应 read、write、edit、bash、grep、find、ls。

三段与「把脚本送上远端」直接相关的行为：

- **`exec` 支持 `stdin`**：脚本正文走 SSH 数据通道，远端用 `bash -s`、`sh -s`、`python3 -` 或 `cat > 文件` 接收，不必把内容拼进 `command` 字符串，脚本里的引号、`$`、反斜杠不会再被本地或工具层提前解释。`stdin_encoding=base64` 可传二进制（压缩包、证书），上限 4MiB。
- **`file_write` 支持 `append`**：长脚本可分多次追加写完而不截断已有内容；追加路径没有「临时文件 + rename」的原子性，中断会留下半截，需要回滚时先 `file_read` 备份。
- **`file_edit` 保留原文件权限**：改写 `0755` 的运维脚本不会丢掉执行位，改写 `0600` 的私钥不会放宽到 `0644`。需要改权限请显式用 `file_write` 的 `mode`。

脚本库是网关侧持久资产：`script_save` 按名字保存（同名覆盖并保留 id），`script_run` 通过 stdin 把正文交给解释器执行，`params` 以 `ONESSH_PARAM_<key>` 环境变量传入（**不做文本替换**），解释器按 shebang 推断、没有 shebang 用 bash。脚本正文在审计里只记长度、在库中明文存储，因此不要写不可轮换的密码；`params` 的值在审计里会打码（只留键名）。参数值不进入脚本文本，因此不存在引号、`$`、反引号被 shell 二次解释的问题；脚本里用 `$ONESSH_PARAM_<key>` 读取，必需参数建议写成 `${ONESSH_PARAM_x:?缺少参数 x}`。脚本库按实例共享（与记忆的全局 bank 一致）：**所有有效令牌都能读，但只有创建它的令牌能覆盖或删除**，管理员在控制台维护的脚本对 MCP 侧只读——否则任一令牌都能改写管理员常用脚本，等另一个令牌在核心主机上 `script_run` 时执行它的代码。`script_run` 仍然需要目标主机的授权。WebUI 的「脚本」页可以直接新建、编辑、删除。`script_run` 与 `exec` 一样生成 `run_id` 并写入命令记录，记录里带脚本名以便追溯。

Agent 自带记忆系统时，用 `ONESSH_DISABLED_TOOLS=memory` 让网关只做 SSH 运维；关闭仅影响 MCP 暴露面，WebUI 的记忆页与 `/api/v1/memories` 仍可查看与清理既有记忆。多 Agent 共用同一实例时，可在令牌创建/更新或 OAuth 同意页按相同工具组再收紧：对该 Bearer 隐藏 `tools/list`、拒绝 `tools/call` 并记审计，无需重启进程；有效禁用为进程级与令牌级的并集。

`GET /api/v1/tool-groups` 返回可选工具组。`PUT /api/v1/tokens/{id}` **全量替换**令牌的名称与权限，不是部分更新：请求应提交 `name`、`all_hosts`、`manage_hosts`、`host_ids` 和 `disabled_tools`；未提供的布尔字段按 `false`、列表按空列表处理。`all_hosts=true` 时忽略 `host_ids`。编辑当前 OAuth 访问令牌也会同步其尚未使用、未撤销的刷新令牌，使后续刷新继承更新后的权限。

工具组限制不是主机操作沙箱：保留 `exec` 仍可通过命令读写文件，`fanout` 和 `jobs` 也有独立的命令执行入口。不要仅靠禁用 `files` 或 `exec` 一组来实现主机只读权限；远程账号本身仍应遵循最小权限原则。

`file_edit` 支持 `expected_sha256` 乐观锁，冲突时应重新读取；写回时保留文件原有权限。大输出会返回 `artifact_id`，再用 `output_read` 分段读取或正则过滤。
主机配置支持可选的 `jump_host`（REST/MCP 输入使用跳板主机名，列表输出仍以稳定 ID 关联）。连接会复用连接池中的跳板并通过 SSH TCP 隧道到达目标，对命令、文件、任务、终端和监控工具透明；最多串联 5 级且禁止成环。被其他主机依赖的跳板不能直接删除，需先把依赖者改回直连或切换到其他跳板。
`hosts_list` 会返回每台授权主机的 `tags`（无标签时为 `[]`），普通执行令牌无需 `manage_hosts` 即可据此按环境或用途筛选目标；标签本身的增删改仍归主机管理工具。
主机可在 WebUI 主机列表的「⋯」菜单中归档（REST：`POST /api/v1/hosts/{id}/archive`、`/unarchive`）。归档保留配置、凭据、令牌授权、记忆与历史记录，但会断开连接池中的连接、停止监控轮询、停止刷新其后台任务，并对所有令牌隐藏：`hosts_list` 不再返回它，按主机或 `job_id` 调用的 MCP 工具返回 `host archived`；`hosts_manage_list` 以 `archived` 字段标出。仍被未归档主机用作跳板的主机不能归档，跳板处于归档状态时其依赖者也不能取消归档。取消归档后一切恢复，运行中任务的 7 天失联判定从取消归档时刻重新起算。

WebUI 的「活动」页会为每次 `exec`、`job_start`，以及 `exec_many` 中的每台目标主机生成独立 `run_id`。点击对应审计记录即可从右侧查看真实退出码和输出。记录先进入 `running`，再按真实退出码落为成功、失败、超时、取消或失联；同步命令的 stdout / stderr 分开保存并支持分段读取，后台任务页可增量查看合并日志。网关异常重启时，无法确认结果的同步命令会明确标为失联，远端仍可能继续运行的后台任务则由后续状态刷新收敛。


记忆按 `host_id` 绑定到主机 bank；主机改名不会丢失，删除主机时对应记忆一并清理。不带 `host` 写入或召回全局 bank；指定主机召回时会同时合并该主机与全局记忆。`memory_sleep` 不调用 LLM，只执行确定性去重、长期未使用记忆衰减和低分旧记忆清理。正文参数在审计中只记录长度。

默认召回使用 trigram FTS5、重要度和 72 小时时近度衰减。配置 OpenAI 兼容 embedding 后自动加入余弦相似度；embedding 写入或查询失败会记录服务端日志并退化到纯 FTS，不中断 Agent 调用。

<details>
<summary><b>搜索的原生路径、临时 helper 与 SFTP 降级</b></summary>

`grep` 和 `find` 优先在目标主机上运行 `rg` 与 `fd`（Debian 的 `fdfind` 也识别），保留原生性能。命令不可用且目标为 Linux amd64/arm64 时，OneSSH 会经 SFTP 上传一个随机命名的临时静态 helper，在远端本地完成遍历；helper 启动即自删除，网关在运行结束后也会再次清理，不安装任何常驻组件。

`/tmp` 不可写、禁止执行、平台不受支持或 helper 基础设施失败时，会自动切换到纯 SFTP + Go 实现。两条降级路径共享同一搜索内核：遵循项目内的忽略文件，跳过二进制、大文件和符号链接，并保留 30 秒搜索超时、256 KiB 输出上限和 100,000 项遍历上限。可设置 `ONESSH_SEARCH_HELPER=off` 禁用临时 helper。

结构化结果里的 `engine` 字段标明实际路径：原生为 `rg` / `fd`，远端临时遍历为 `helper`，最终降级为 `sftp`。降级时返回 `warning`，说明临时文件行为或纯 SFTP 的性能影响。

</details>

### 上传大文件（走 HTTP，不经 MCP 参数）

MCP 工具的参数是模型自己写出来的 JSON：文件内容一旦走参数，就得从模型上下文里流过，所以 `file_write` 与 `exec` 的 `stdin`（4MiB 上限）实际只适合几十 KB 到几 MB 的文本，调大上限也不会改变这一点。大文件让 Agent 直接走 HTTP——内容从磁盘进网关，经 SFTP 落到目标主机，全程不经过模型。

Agent 不用自己拼 URL，调一次 `upload_ticket` 就能拿到一次性地址和可直接执行的命令：

```json
{"host": "web", "path": "/opt/app/"}
```

```json
{
  "url": "https://onessh.example/upload/ut_...",
  "command": "curl -F 'file=@<本地文件>' 'https://onessh.example/upload/ut_...'",
  "expires_in": 900,
  "note": "票据一次性：上传一旦成功即作废；传输失败会把票据放回去，可以用同一个 URL 重试。"
}
```

票据默认 15 分钟有效、一次性、只对签票时的那台主机生效；`path` 一旦写进票据，上传时用 query 也改不到别处。没有可执行 shell 的 Agent 可以把 `command` 原样交给用户执行。

```sh
# 令牌即凭据，不需要管理员密码；主机段写名字或 id 都可以
curl -H "Authorization: Bearer $ONESSH_TOKEN" \
     -F "file=@./app.jar" \
     "https://onessh.example/api/v1/sftp/web/upload?path=/opt/app/"
```

- **目标路径**用 query 的 `path`：以 `/` 结尾表示「放进这个目录、沿用原文件名」，否则整串就是完整目标路径；省略时落到登录用户的家目录。
- **流式转发**：网关不把文件读进内存，单请求上限 64GiB，实际能传多大由目标主机磁盘决定；返回 `{"bytes":…,"sha256":…}`，可以直接和本地 `sha256sum` 对齐。
- **令牌只有这一个端点**：同一把令牌请求 `/api/v1/hosts` 会得到 403，管理面（主机配置、密钥、令牌）仍然只认管理员会话。
- **范围与 denylist 沿用令牌**：可用主机由 `/api/v1/tokens` 的 `host_ids` / `all_hosts` 决定；令牌禁用了 `files` 工具组时，上传也一并拒绝，HTTP 不能绕过 MCP 侧的禁用。

WebUI 的文件页用的是同一条接口，只是它把 `path` 放在表单字段里，兼容老客户端（此时网关会先把文件暂存到本地临时目录，等 `path` 到齐再推远端）。



工具选得对不对，取决于服务器把话说清楚了没有。OneSSH 在三处提供说明，都会随 `initialize` 和 `tools/list` 一次性交给客户端：

- **服务器 instructions**：网关整体工作协议——`hosts_list` 是所有 `host` 参数的唯一来源、`manage_hosts` 是独立权限、优先用专用工具而不是拿 `exec` 拼命令、长任务走 `job_start`、截断输出走 `output_read`、破坏性操作前先确认现状，以及记忆的读写与安全红线。说明按工具组拼装：`ONESSH_DISABLED_TOOLS` 关掉的组，其段落一并消失，避免提示词指向不存在的工具。
- **工具 `description` 与 `title`**：每个工具写清适用场景、与相邻工具的取舍、默认值和硬上限、失败时该怎么办。
- **参数 `description` 与 `annotations`**：每个入参都有说明，每个工具都标注 `readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint`，客户端据此决定是否需要用户确认。

`TestToolCatalogGivesAgentsEnoughContext` 把这套说明固化为契约：新增工具若缺标题、描述过短、没有注解或有参数没写说明，测试直接失败。注意 `jsonschema` 标签的首个空格前不能出现 `=`，否则 schema 推导会 panic。

### 权限模型

令牌的 `all_hosts` / `host_ids` 只约束命令、文件、任务这类**远程执行**工具能访问哪些主机。

记忆工具沿用同一主机授权：令牌可读写其 `host_ids` 范围内的主机 bank，不能通过记忆 ID 越权更新或删除其他主机记忆。全局 bank 对所有有效令牌开放读写；`memory_stats` 只返回当前令牌可见的 bank。

`manage_hosts` 是一项独立的全局配置管理权限，默认关闭。开启后可以维护全部 SSH 目标（建、改、删、重置指纹、轮换密钥），但**既不扩大执行范围，也不会把新建的目标自动加进该令牌的授权列表**；`host_test` 会在目标机上执行 `uptime`，属于使用而非配置，因此同样要求主机在令牌执行范围内。主机密码经管理工具只写不读；所有管理调用和权限拒绝都会写入审计，密码参数固定脱敏。

## 配置

| 变量 | 必填 | 默认值 | 说明 |
|---|:---:|---|---|
| `ONESSH_MASTER_KEY` | * | — | 64 位十六进制字符串，即 32 字节主密钥 |
| `ONESSH_MASTER_KEY_FILE` | * | — | 主密钥文件路径，内容同上（允许首尾空白与换行）；适合 Docker secrets、systemd credential 等只读文件注入，避免明文出现在环境变量 |
| `ONESSH_ADMIN_PASSWORD` | ✅ | — | WebUI 管理员密码，至少 12 个字符（启动时校验：这是进入全部主机配置与凭据的唯一凭据） |
| `ONESSH_LISTEN` | | `:8866` | HTTP 监听地址 |
| `ONESSH_TRUSTED_PROXIES` | | — | 允许透传 `X-Forwarded-For` 的来源网段（逗号分隔的 CIDR 或 IP，如 `10.0.0.0/8,127.0.0.1`）。**放在反向代理后面必须设置**，否则所有请求的来源都是代理地址，登录限速会退化成全局共享一个额度；不设置时不采信任何转发头，客户端无法靠伪造这个头绕过限速 |
| `ONESSH_PUBLIC_URL` | | 按请求推导 | 对外访问来源，如 `https://ssh.example.com`；生产 OAuth 部署应显式设置，同时决定是否发布 MCP 服务器图标 |
| `ONESSH_DATA_DIR` | | `/data` | SQLite 与 artifact 数据目录 |
| `ONESSH_POLL_INTERVAL` | | `60` | 监控轮询秒数，设为 `0` 关闭；单轮最多并发采样 5 台，上一轮未结束时跳过新一轮 |
| `ONESSH_MCP_APPS` | | `on` | `on` 为全部工具发布 MCP Apps 交互卡片资源与 `_meta.ui`；`off` 完全关闭卡片 |
| `ONESSH_SEARCH_HELPER` | | `auto` | `auto` 在 Linux amd64/arm64 上启用临时搜索 helper；`off` 强制使用原生工具或纯 SFTP |
| `ONESSH_AUDIT_RETENTION_DAYS` | | `180` | 审计保留天数，`0` 表示永久保留。审计表只增不减，不清理等于把磁盘当无限资源；每小时清理一次 |
| `ONESSH_DESTRUCTIVE_COMMANDS` | | `block` | `block` 拦截删除文件、毁磁盘与停机重启类的命令（`rm` / `dd` / `mkfs` / `shutdown` 等），`allow` 关闭拦截。这是**误操作护栏**，不是安全边界：base64、变量拼接、写进文件再执行都能绕过；它挡的是「模型顺手 rm -rf 了生产目录」这类事故 |
| `ONESSH_DISABLED_TOOLS` | | — | 逗号分隔的工具组名（见工具清单），列出的组不注册为 MCP 工具，服务器 `instructions` 里的对应说明同时移除；未知组名启动即报错 |
| `ONESSH_EMBEDDING_API_URL` | | — | OpenAI 兼容 API 根地址，如 `https://api.example.com/v1`；需同时设置模型才启用 |
| `ONESSH_EMBEDDING_API_KEY` | | — | embedding 服务 Bearer 密钥；服务不需要鉴权时可留空 |
| `ONESSH_EMBEDDING_MODEL` | | — | embedding 模型名；换模型后旧向量自然不参与召回 |

生成主密钥：

```sh
openssl rand -hex 32
```

> `ONESSH_MASTER_KEY` 与 `ONESSH_MASTER_KEY_FILE` 必须且只能设置其一，同时设置会在启动时报错。

## 本地开发

需要 Go 1.26+ 与 Node.js 22+。项目以 CGO-free 方式构建；官方发布覆盖 Linux、macOS、Windows、FreeBSD 的 amd64 与 arm64，容器镜像覆盖 `linux/amd64` 与 `linux/arm64`。

```sh
cd web && npm install && npm run build && cd ..
CGO_ENABLED=0 go build -o onessh ./cmd/onessh
```

```sh
export ONESSH_MASTER_KEY="$(openssl rand -hex 32)"
export ONESSH_ADMIN_PASSWORD='replace-with-a-strong-password'
export ONESSH_DATA_DIR="$PWD/data"
./onessh
```

原生二进制必须把 `ONESSH_DATA_DIR` 指向当前用户可写目录；容器内继续使用 `/data`。网关部署平台与 SSH 目标平台彼此独立，但内置 CPU、内存和负载监控目前只采集 Linux 目标机的 `/proc`。

前端热更新用 `cd web && npm run dev`，Vite 会把 `/api` 与 `/mcp` 代理到 `:8866`。

## 测试

单元测试与前端生产构建：

```sh
go test -count=1 ./...
(cd web && npm run build)
```

WebUI 行为回归测试使用 Playwright，在独立浏览器中运行真实前端并模拟 API，无需启动网关或连接真实 SSH 主机：

```sh
cd web
npm ci
npx playwright install --with-deps --only-shell chromium
npm test
```

卡片预览画廊（不依赖 Go 与宿主，直接在浏览器里逐张验收 32 张卡片的浅色、深色、错误态与窄屏表现）：

```sh
python3 -m http.server 8877 --directory internal/mcpserver/apps
# 打开 http://localhost:8877/preview/
```

卡片运行时的协议与安全路径另有一份零依赖的一致性测试，CI 里随前端检查一起跑：

```sh
node --test internal/mcpserver/apps/runtime.test.mjs
```

它在 Node 里把 `runtime.js` 真的执行起来，覆盖 `ui/*` 握手与通知的报文形状、只读回调白名单（破坏性工具一律不能由卡片发起）、以及 32 张卡片对真实样例数据在成功态与错误态下的渲染。

画廊会用与 Go 侧完全相同的方式拼装卡片 HTML，并扮演宿主完成 `ui/initialize` 握手、推送 `preview/fixtures/<工具>.json` 里的样例结果、应答卡片发起的只读回调。三个页面各有分工：`preview/index.html` 逐张挑选并切换浅色、深色、错误态与窄屏；`preview/one.html` 用查询参数直接定位一张卡片，便于截图；`preview/sheet.html` 把 32 张一次性铺开做总览。

样例数据里的时间戳按「相对现在」生成，放久了「3 小时前」会退化成绝对日期，重跑一次即可贴回当下：

```sh
python3 internal/mcpserver/apps/preview/fixtures/generate.py
```

预览目录不参与 `go:embed`（`internal/mcpserver/apps.go` 里的嵌入清单只列了 `shell.html`、`style.css`、`runtime.js` 和 `views/*.js`），不会进入二进制。

<details>
<summary><b>四主机端到端测试</b></summary>

完整 E2E 会拉起 OneSSH、两个带 `rg` / `fd` 的 OpenSSH 容器、一个刻意不装搜索二进制的容器，以及一个将 `/tmp` 挂载为 `noexec` 的容器。测试固定使用管理员密码 `test-password-12345`，并通过管理 API 创建 `ssh1`、`ssh2`、`ssh-no-tools`、`ssh-noexec` 和测试令牌：

```sh
export ONESSH_MASTER_KEY="$(openssl rand -hex 32)"
export ONESSH_ADMIN_PASSWORD='test-password-12345'
docker compose -f docker-compose.yml -f docker-compose.test.yml down -v
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d --build
ONESSH_URL=http://localhost:8866/mcp \
  go test -count=1 -tags e2e -run TestEndToEnd -v ./e2e
```

覆盖范围：持久 cwd、大输出 artifact、后台任务、结构化文件编辑、跨主机传输、原生搜索、临时 helper 搜索、noexec 时的纯 SFTP 回退与清理、图片、记忆写入/召回/删除与 bank 鉴权、主机授权、现场监控、审计脱敏和 WebSocket 终端。

</details>

## 持续集成与镜像

`.github/workflows/ci.yml` 在 push、指向 `main` 的 PR 以及手动触发时运行六组检查：

- **security** — `govulncheck`（只拦代码里真正调用到的漏洞）、`gosec`（高危 + 中置信度起）；e2e 依赖它，扫描没过不进入端到端
- **backend** — `gofmt`、`go mod tidy` 差异、`go vet`、单元测试、CGO-free 构建
- **compatibility** — 在 Linux 上交叉编译 Linux、macOS、FreeBSD 的 amd64 与 arm64
- **windows** — 分别使用 `windows-latest` x64 与 `windows-11-arm` ARM64 原生虚拟机执行单元测试、构建、启动进程并请求 `/healthz`
- **frontend** — 锁定依赖安装、TypeScript 检查、生产构建、`npm audit --omit=dev`（生产依赖有高危直接失败；devDependencies 不拦）
- **e2e** — Docker Compose 四主机端到端（覆盖原生、临时 helper 与 noexec 纯 SFTP 回退）

只有 `v*` 标签的 push 会进入正式发布链路，普通分支 push 只运行检查，不写入任何镜像仓库。发布先独立构建并校验八个平台压缩包与 `checksums.txt`，随后把完整资产上传到隐藏的 GitHub Draft Release；草稿准备成功后，一次构建同时把 `linux/amd64`、`linux/arm64` 镜像推送到 GHCR 与 Docker Hub（两边摘要一致），再分别附加 provenance，最后公开对应的 GitHub Release。两个 Windows 压缩包由对应架构的 Windows runner 原生构建，其余六个平台压缩包由 Linux runner 交叉构建。

整条链路没有事务，可能出现部分发布：两个镜像仓库的推送互相独立，可能一边的标签（含 `latest`）已经更新、另一边失败；provenance 在镜像推送之后才附加，它失败时两边镜像都已公开；最后公开 Release 失败时，镜像已更新而 Release 仍是草稿。任何一步失败都不会回滚已公开的镜像，排除原因后重跑整个工作流即可补齐——构建产物按标签重新推送，草稿资产以 `--clobber` 覆盖上传。默认的 `docker-compose.yml` 使用 `latest` 标签；更新部署时先拉取新镜像再重建容器：

```sh
docker compose pull
docker compose up -d
```

也可以直接拉取镜像，GHCR 与 Docker Hub 任选其一：

```sh
docker pull ghcr.io/lynricsy/onessh:latest
docker pull lynricsy/onessh:latest
```

每次正式发布会在两个仓库同时更新 Git 标签、`sha-<commit>` 和 `latest` 三类镜像标签；分支名不再作为镜像标签发布。

另有 `.github/workflows/codeql.yml`：Go 与 TypeScript 的语义扫描，结果进仓库 Security 标签页，不阻塞 PR。`.github/dependabot.yml` 负责 Go 模块、npm、GitHub Actions 与基础镜像的每周/每月更新。

安全问题请走私密渠道报告，范围与免责说明见 [SECURITY.md](SECURITY.md)；不要在公开 issue 里贴 PoC。

**发布凭据**：GHCR 使用仓库自带的 `GITHUB_TOKEN`；Docker Hub 需要在 GitHub 仓库 *Settings → Secrets and variables → Actions* 中配置：

- 变量 `DOCKERHUB_USERNAME` — Docker Hub 用户名，镜像发布为 `<用户名小写>/onessh`
- Secret `DOCKERHUB_TOKEN` — Docker Hub 个人访问令牌，权限至少为 *Read & Write*

缺少任一项时，发布在推送任何镜像之前就会失败，只留下可重试的草稿 Release。

> [!NOTE]
> GHCR 首次发布的包默认私有。需要匿名拉取的话，要在 GitHub Packages 设置里显式改为公开。Docker Hub 仓库在首次推送时自动创建，可见性取决于账号的默认仓库设置。

## 数据与安全

**存储布局**

- `/data/onessh.db` — 容器内的主机、加密凭据、令牌哈希、记忆、任务、审计与指标数据库；原生部署使用 `ONESSH_DATA_DIR/onessh.db`。记忆正文和可选 embedding 向量同库存储。
- `/data/artifacts/` — 容器内被截断的命令输出；原生部署使用 `ONESSH_DATA_DIR/artifacts/`。启动时以及每小时清理超过 7 天的文件，指标数据同样保留 7 天。该清理独立于监控轮询，`ONESSH_POLL_INTERVAL=0` 也照常执行。
- `/data/command-runs/` — `exec` / `exec_many` 的完整 stdout 与 stderr，文件权限为 `0600`，保留 7 天；到期后数据库仍保留命令、状态、退出码和耗时，但清除输出预览并标记为已过期。命令输出可能包含敏感数据，应像数据库与主密钥一样保护整个数据目录。
- 容器内 `/data` 与库文件权限为 `0700` / `0600`，进程以非 root 的 `onessh`（uid 10001）运行：入口脚本先把手上的数据目录交接给该用户，再 `exec su-exec` 降权。升级上来的旧数据卷属主是 root，由同一条 `chown` 一并修正。
- 后台任务记录 — 启动约 1 分钟后以及此后每小时，网关会登录主机刷新所有运行中任务；连续 7 天无法确认状态的任务标为 `lost`（之后不再跟踪，即使主机恢复），结束超过 30 天的任务记录从数据库删除，关联的命令记录保留但日志不再可读。远端 `~/.onessh/jobs/<job_id>/` 目录不会被自动删除。
- 升级既有数据目录会自动执行数据库迁移；迁移失败时不会跳过，也不会部分登记版本号。

**凭据与令牌**

- 手工令牌、OAuth 访问令牌、授权码、刷新令牌一律只以 SHA-256 哈希入库，明文不落盘。
- OAuth 访问令牌绑定到授权请求中的 `/mcp` 资源，换到其他资源不可复用；授权码 5 分钟过期且只能用一次。
- 刷新令牌属于稳定的授权族：轮换后的旧值一旦被重放，该族现存的访问令牌与刷新令牌会被全部撤销。

**浏览器侧的出口**

- 终端里的 OSC 8 链接内容由远端主机提供。`window.open` 在应用入口包了一层协议白名单：只放行 `http(s)` 与站内相对路径，`javascript:` / `data:` 一律拒绝——否则终端输出就能变成一次同源脚本执行。

**进程与响应**

- 收到 SIGTERM / Ctrl-C 后优雅停机：停止接受新请求，最多等 15 秒让在途请求收尾。`docker stop` 不再直接把在写的文件打断。
- 所有响应带 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer` 与 `Permissions-Policy`；只有确认走 HTTPS 时才发 HSTS。
- 服务端对请求头与请求体都有读超时；上传路径自行放宽，不受 10 分钟限制。

**Web 会话**

- WebUI 使用 24 小时服务端会话：Cookie 携带「会话 id + 过期时间 + HMAC 签名」，能否登录以 `admin_sessions` 表为准，因此可以登出（顶部按钮或 `POST /api/v1/logout`）与立即吊销；改口令重启时旧会话按口令指纹自动作废。OAuth 同意页复用同一个管理员会话。
- WebUI 的每一个响应（含登录页与 OAuth 同意页）都带 `Content-Security-Policy: frame-ancestors 'none'` 与 `X-Frame-Options: DENY`，阻断第三方页面嵌入发起的点击劫持。
- 生产环境必须通过 HTTPS 反向代理访问。

**运维约束**

- 首次连接会接受并保存主机指纹；指纹变化即拒绝连接，确认主机确实重装后才能在 WebUI 重置。
- SSH TCP 建连与协议握手均限制为 15 秒；调用上下文更早取消或到期时立即中断，避免失常目标长期占用连接与监控槽位。
- 令牌与 OAuth 授权都按最小权限分配主机，不再使用立即删除。
- 不要把 `ONESSH_MASTER_KEY`、`master.key` 等主密钥文件、管理员密码、Agent 令牌、OAuth 令牌或导出的数据卷提交到版本控制。

## 友情链接

- [LINUX DO](https://linux.do/)

## Star History

<div align="center">

<a href="https://github.com/Lynricsy/OneSSH/stargazers">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/star-history-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/star-history-light.svg" />
    <img alt="OneSSH Star History" src=".github/assets/star-history-light.svg" width="720" />
  </picture>
</a>

</div>

## 许可证

[GNU General Public License v3.0](LICENSE)。你可以自由使用、修改和分发本项目；分发修改版或基于它的衍生作品时，必须同样以 GPL-3.0 提供完整对应源码。
