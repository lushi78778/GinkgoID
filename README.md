# GinkgoID

GinkgoID 是一个单实例、自托管的 OpenID Connect 身份提供方（OP）。多个网站各自保管应用密钥和登录会话，用户可以用同一个 GinkgoID 账号登录。2.0 使用 Go，部署时选择 SQLite 或 MySQL 8。

[本地启动](#quickstart) · [接入 OIDC](#oidc) · [工程架构](#architecture) · [开发与测试](#development) · [升级与恢复](#upgrade) · [变更记录](docs/CHANGELOG.md)

| 开发者需要知道 | 当前能力 |
| --- | --- |
| 适用场景 | 有服务端后端的网站。支持机密客户端、授权码、S256 PKCE 和 `client_secret_basic`。客户端密钥由网站后端保管。 |
| 账号身份 | RP 用 `(iss, sub)` 识别用户。用户名可改，邮箱不作为 OIDC 声明提供。 |
| 账号安全 | 本地密码、通行密钥、密码后的动态码和恢复码。GitHub 与 Gitee 可分别配置。 |
| 管理与治理 | 应用申请、域名验证和审批，账号策略、管理员交接、个人导出、注销及隔离恢复。 |
| 部署边界 | 2.0 需要显式选择存储，默认仅开放探针。Web、OIDC 和门户分别启用。1.x 的账号库、客户端和主体标识不能直接搬到 2.0。 |

<a id="quickstart"></a>
## 本地启动

首次使用请选独立检出目录、Compose 项目名和空数据卷。已有 2.0 数据时跳到[升级与回退](#upgrade)。

1. 使用 [配置模板](.env.example) 创建私有 `.env`。可执行 `umask 077` 和 `test -e .env || cp .env.example .env` 保留已有配置。选定稳定的 HTTPS issuer，并取消注释下列两项。SQLite 数据文件、WAL、SHM 和锁文件随同一个持久卷保存。

   ```dotenv
   GINKGOID_DB_DRIVER=sqlite
   GINKGOID_SQLITE_PATH=/data/ginkgoid-v2.db
   ```

2. 确认容器 UID/GID 10001 能读取 `.env` 并写入数据卷。例如把配置设置为 UID 10001 属主的 `0600` 文件，或授权给运行组只读的 `0640` 文件。使用仓库的 [Dockerfile](Dockerfile) 和 [Compose](compose.yaml) 构建并初始化。

   ```sh
   docker compose -p ginkgoid-v2 config --quiet
   docker compose -p ginkgoid-v2 build ginkgoid
   docker compose -p ginkgoid-v2 run --rm -T ginkgoid init
   docker compose -p ginkgoid-v2 run --rm -T ginkgoid doctor
   docker compose -p ginkgoid-v2 up -d ginkgoid
   curl -fsS http://127.0.0.1:8080/readyz
   ```

`init` 只用于空库。`/livez` 检查 HTTP 进程，`/readyz` 检查实例锁与数据库，启用可写模式后还会定期试写。负载均衡应使用就绪结果摘流，避免因短时 503 循环重启。

### 使用 MySQL 8

选择 `GINKGOID_DB_DRIVER=mysql`，清空 SQLite 路径。为应用准备专用的 `utf8mb4` 空库，容器须能访问其 TCP 地址。将单行 DSN 以 `0600` 或 `0640` 只读挂载至 `GINKGOID_MYSQL_DSN_FILE`，私有 CA 通过 `GINKGOID_MYSQL_TLS_CA_FILE` 挂载。连接会校验证书与主机名。可以在独立的 Compose 覆盖文件中为 `ginkgoid` 服务加只读挂载，后续所有命令使用同一组 `-f` 参数和项目名。

### 启用网页与管理员

- 将反向代理转发到 Compose 发布的回环端口，保留与 issuer 一致的 Host。由代理覆盖 `X-Real-IP`，应用通过 `GINKGOID_TRUSTED_PROXY_CIDRS` 信任实际代理来源。公网仅发布 HTTPS。不要记录授权查询串、请求体、Cookie 或 Authorization。[Nginx 配置参考](deploy/nginx)
- 设置 `GINKGOID_CORE_WEB=true` 和 `GINKGOID_CORE_JOBS=cleanup-mail`。将独立生成的 32 字节 MFA 密钥和至少 32 字节的邮箱 HMAC 密钥，以标准 Base64 分别填入 `GINKGOID_MFA_KEY_B64`、`GINKGOID_EMAIL_HMAC_KEY_B64`。2.0 直接读取模板中的 SMTP 地址、用户名、发件人和密码字段。`cleanup` 只启用清理和到期处置。公开注册由 `GINKGOID_ALLOW_REGISTRATION` 控制，默认关闭。
- 创建首位管理员时先停止应用，签发票据后再启动。准备好接收验证码时再执行，票据只在当前终端保留，30 分钟有效。

  ```sh
  docker compose -p ginkgoid-v2 stop ginkgoid
  docker compose -p ginkgoid-v2 run --rm -T ginkgoid bootstrap create owner
  docker compose -p ginkgoid-v2 up -d ginkgoid
  ```

在同一浏览器打开 `/setup`，输入票据和邮箱，确认邮件验证码并设置密码。再次登录，登记动态码并保存恢复码。原管理员仍处于待设置状态时，可用 `bootstrap reissue` 替代创建命令。公开启用前核对 `/terms`、`/privacy` 展示的站点主体、联系邮箱与实际处理范围，使用已核实且允许公开的值。

页脚从 `GINKGOID_ICP_RECORD_NUMBER` 和 `GINKGOID_PSB_RECORD_NUMBER` 读取备案。用原域名由 1.x 切到 2.0 时，核对并沿用该站点已有备案值，独立保存在部署配置中。

<a id="oidc"></a>
## 接入 OIDC

先启用 `GINKGOID_CORE_OIDC=true`，配置独立的 RSA 签名密钥。使用至少 2048 位 RSA、PKCS#8 PEM 的标准 Base64，填入 `GINKGOID_SIGNING_KEY_B64`。启用 `GINKGOID_CORE_PORTAL=true` 后可在 `/developer` 创建应用草稿，提交后按页面添加 `_ginkgoid.<域名>` TXT 记录，再由管理员在 `/admin/apps` 审批。修改证明相关资料后重新验证。批准后由申请人领取一次性客户端密钥，保存在 RP 后端。

1. 请求 `/.well-known/openid-configuration`，以返回的端点配置客户端。每次登录分别生成 `state`、`nonce` 和 PKCE verifier，关联 RP 的浏览器会话。
2. 浏览器跳转到 `/authorize`，传入 `response_type=code`、客户端 ID、精确登记的 HTTPS 回调、scope、state、nonce 和 S256 challenge。先用 `openid` 跑通，需用户名时加 `profile`。获准的客户端才可请求 `offline_access`。
3. RP 回调核对并一次性消费 `state`。由后端在 `/token` 使用 Basic 客户端认证和原 verifier 换码。回调地址须与发起授权时及登记值一致。
4. 用 JWKS 校验 ID Token 签名与 `iss`、`aud`、`exp`、`nonce`。如调用 `/userinfo`，确认其 `sub` 与 ID Token 相同，再以 `(iss, sub)` 建立 RP 会话。
5. RP 退出时清除本站会话。可用 Discovery 公布的退出端点携带 `id_token_hint`，并使用精确登记的退出回调。用户确认后，GinkgoID 撤销当前浏览器关联的授权。其他浏览器及其他 RP 的本地会话各自管理。

访问令牌为不透明串。内省需单独授权，只允许查询自己的令牌。刷新令牌每次使用后轮换，客户端应串行刷新。修改回调或撤回单应用会使该应用既有授权失效。

### 可选上游登录

GitHub 或 Gitee 应用各自配置客户端 ID 和密钥，回调为 `<issuer>/auth/github/callback` 或 `<issuer>/auth/gitee/callback`。同邮箱不会自动合并账号，绑定走站内确认，缺少符合要求的上游邮箱时需在本站验证。首次启用时从发起上游授权到回调确认做一次真实联调。

<a id="accounts"></a>
## 账号与数据治理

| 操作 | 入口与边界 |
| --- | --- |
| 账号与授权管理 | `/account` 管理绑定邮箱、密码、通行密钥、动态码和应用授权。已登记的动态码用于第二因素。管理操作和高敏操作要求近期强认证。 |
| 账号与客户端管理 | `/admin/users` 查看脱敏账号清单并处理策略，`/admin/apps` 审批和管理客户端。受限账号按策略限制身份修改、外部绑定、导出和注销。共享策略还限制可登录的客户端。 |
| 管理员交接与因素恢复 | 从账号页交接，接任人需具备可用强认证，双方交接后重新登录。管理员丢失动态码需原密码、恢复码及停服签发的 `bootstrap approve-recovery <主体标识> --confirm` 票据。 |
| 导出与注销 | 从账号页先下载资料再申请注销。15 天内停止普通登录，可凭撤销票据核对和撤销。到期清除登录材料、绑定和授权并匿名化，保留去关联处置事实。 |

<a id="architecture"></a>
## 工程架构

### 运行结构

GinkgoID 以一个 Go 进程部署。HTTP 服务、账号业务、OIDC 和后台任务共享站点配置与实例锁。反代负责终止 TLS，OP 管理认证与授权，RP 后端负责换码、验签和本站会话。部署时在 SQLite 与 MySQL 8 中选一种。

```mermaid
flowchart LR
    B["用户浏览器"]
    R["RP 后端"]
    E["HTTPS 反向代理"]
    H["authweb · 页面与 HTTP"]
    I["identity · 账号与认证"]
    P["provider · OIDC 授权与令牌"]
    J["cmd/ginkgoid · 后台任务"]
    S["storage · 事务与迁移"]
    D[("SQLite 或 MySQL 8")]
    B -->|登录、同意、账号操作| E
    R -->|换码、UserInfo、撤销| E
    E --> H
    H --> I
    H --> P
    J --> I
    I --> S
    P --> S
    S --> D
```

### 源码入口

| 目录 | 职责 |
| --- | --- |
| [`src/cmd/ginkgoid`](src/cmd/ginkgoid) | 程序入口。按配置选择 2.0 服务，装配 HTTP、后台任务、探针和离线维护命令。 |
| [`src/internal/config`](src/internal/config) | 校验 issuer、存储选择、可信代理、文件权限和启用的功能。 |
| [`src/internal/authweb`](src/internal/authweb) | 校验请求 Host、Origin、CSRF 与 Cookie，解析表单，把业务结果映射为页面、跳转或协议响应。 |
| [`src/internal/identity`](src/internal/identity) | 注册、邮箱、密码、通行密钥、动态码、账号策略、应用审批和个人数据治理。 |
| [`src/internal/provider`](src/internal/provider) | 校验客户端与回调，维护待同意授权、授权码、令牌族和会话撤销边界。[`oidc`](src/internal/oidc) 负责签名、JWKS 和 PKCE 相关原语。 |
| [`src/internal/storage`](src/internal/storage)、[`src/migrations`](src/migrations) | 连接池、事务、实例锁、迁移校验和与结构检查。两套编号 SQL 随程序内嵌。 |
| [`src/internal/mailer`](src/internal/mailer)、[`upstream`](src/internal/upstream) | 分别承担 SMTP 传输和第三方 OAuth 平台交互。 |
| [`src/web`](src/web)、[`docs`](docs) | 模板、静态资源和生成后的公开文章。Node.js 用于样式构建和浏览器验收，部署二进制无需 Node.js。 |

旧版入口使用 `router → controller → service → dao`。显式选择 `GINKGOID_DB_DRIVER` 时从 `cmd/ginkgoid` 启动 2.0，业务请求进入 `authweb`。修 2.0 行为时先确定实际请求走的入口。

### 关键链路和数据边界

| 修改内容 | 从哪里读起 | 必须守住的行为 |
| --- | --- | --- |
| 登录、MFA 与会话 | [HTTP 处理](src/internal/authweb/handler.go) → [密码登录](src/internal/identity/login.go) | 密码首验与正式会话分开。会话绑定浏览器和安全版本，改密、停用或角色变化后旧凭据失效。 |
| OIDC 授权与刷新 | [浏览器授权](src/internal/authweb/portal.go) → [授权状态](src/internal/provider/grants.go) → [换码与刷新](src/internal/provider/tokens.go) | 同意与核销时复核客户端、回调和账号状态。授权码一次性消费，刷新保持单一后继，重放触发相应撤销。 |
| 门户与账号处置 | [管理入口](src/internal/authweb/management.go) → [业务操作](src/internal/identity/portal.go) | 服务端重查角色、近期强认证与修订号。DNS 查询在事务外，提交时重查证明对应的修订。 |
| 迁移与恢复 | [存储命令](src/cmd/ginkgoid/storage.go) → [迁移器](src/internal/storage/migrate.go) → [离线命令](src/cmd/ginkgoid/offline.go) | 普通启动核对结构，迁移须独占实例锁。历史恢复先隔离，新管理员复核和备份后才解除隔离。 |

SQLite 使用 WAL、单写连接和独立读池。MySQL 使用有限连接池及数据库命名锁。两种引擎需要保持业务约束一致，锁语义和 DDL 失败后的处置可以不同。已提交的业务事实由事务保护，SMTP、DNS 和上游换码放在写事务之外。只对明确可重试的事务错误做有界重试，提交结果未知时先核对状态。

服务启动核对 issuer、迁移记录和实际结构。结构变更同时维护 SQLite 和 MySQL 两份迁移，已发布的 SQL 保持原校验和。后台任务独立处理通知和过期数据，就绪探针反映数据库与实例锁，存活探针用于区分进程故障与短时存储阻塞。

<a id="development"></a>
## 开发与测试

使用 [go.mod](go.mod) 指定的 Go 工具链。包内测试使用标准 `*_test.go`，可以直接用 Go 或 IDE 运行。需要访问未导出状态的测试留在对应包内，浏览器脚本和运维演练独立存放。

| 位置 | 跑什么 |
| --- | --- |
| 与被测包同目录的 `*_test.go` | 单元、事务和 HTTP 集成测试。[`authweb` 的 Go 测试](src/internal/authweb/browser_test.go) 负责启动临时 HTTPS 服务和测试库。 |
| [`test/browser`](test/browser) | Chromium 交互、跨站 OIDC，以及已部署站点的只读浏览器烟测。 |
| [`test/architecture`](test/architecture) | 依赖方向和旧版路由注册约束。 |
| [`test/ops`](test/ops) | Docker 双库部署、换版、回退、Nginx 限流及隔离慢盘演练。 |

```sh
make check
go test -race -count=1 -run 'Test(Protocol|GrantLifecycle|OfflineCommands)$' ./...
go test -coverprofile=coverage.out ./src/internal/authweb ./src/internal/provider
```

- **真实双库**。用隔离的 MySQL 8.0 和 8.4 TLS 测试实例。设置 `GINKGOID_TEST_MYSQL_DSN` 和 `GINKGOID_TEST_MYSQL_CA_FILE` 后运行 `make test-race`。测试账号需要在隔离实例建删 `gidtest%` 临时库的权限。缺少 MySQL 环境时相关子用例会跳过。实例配置可参考 [CI](.github/workflows/op-tests.yml)。
- **真实浏览器**。准备 Node.js、Playwright 和 Chromium，必要时用绝对路径设置 `NODE_PATH`、`CHROMIUM_PATH`。执行 `GINKGOID_TEST_BROWSER=1 go test -race -count=1 -run 'Test(Chromium|CrossSite)' ./src/internal/authweb`。对已部署站点可执行 `node test/browser/public-browser.cjs <HTTPS地址> <实际版本>`，只访问公开页面和协议元数据。
- **运维演练**。运行 `bash test/ops/linux.sh` 和 `sh test/ops/nginx.sh`，覆盖隔离双库部署、权限、断连和限流。将上一版 Linux 同架构二进制作为 `GINKGOID_TEST_PREVIOUS_BINARY` 传入，额外测试换版和程序回退。
- **网页和公开内容**。改 CSS 后执行 `npm ci` 和 `npm run build:css`。改协议、处理规则或站内指南后运行 `go generate ./docs` 和 `make docs-check`。协议与处理规则的版本分别取各自修订日期，与软件标签独立。

<a id="upgrade"></a>
## 升级、回退与恢复

| 场景 | 运维动作 |
| --- | --- |
| 升级 2.0 | 固定 issuer、配置、密钥和挂载。停止原实例，保留镜像并校验一致备份。SQLite 备份整个数据目录，MySQL 备份专用库。用候选版运行 `migrate plan`，确有待应用迁移再离线执行 `migrate apply`。用 `doctor` 核对结构、站点和隔离状态后启动。 |
| RC1 到 2.0.0 | 结构同为 13，预计无待执行迁移。公网查版本、就绪、Discovery、JWKS，实测已启用的登录和邮件功能。未计划签名轮换时公钥应保持一致。 |
| 程序回退 | 摘流并停止新版。已验证的兼容镜像先对当前库离线运行 `doctor`，再接管该库及现有密钥。RC1 和 2.0.0 已分别在 SQLite、MySQL 上演练。 |
| 恢复历史数据 | 将备份放入隔离环境。旧快照可能缺失后续注销、改密、撤权和管理员交接，直接公开会使旧状态重新生效。按下方流程核对并放行。 |

出现迁移校验和偏差、未完成迁移或待复核恢复标记时保持隔离。MySQL 部分 DDL 失败需要核对现场，禁止手改结构版本或直接覆盖现库。1.x 维护请按 [RC1 标签中的旧版运维章节](https://github.com/lushi78778/GinkgoID/blob/v2.0.0-rc.1/docs/部署与运维.md#升级和回退)处理。

### 离线恢复

停服时使用独立的 `GINKGOID_BACKUP_KEY_B64` 执行 `ginkgoid backup <文件>`，把加密备份和对应密钥分开保管。恢复目标为原 issuer、同引擎的独立空库。

1. 执行 `init`，再执行 `recover plan <备份>` 检查来源、快照时间和缺失历史。核对后执行 `recover apply <备份> <计划摘要>`。历史账号冻结，旧客户端和旧凭据不能继续使用。
2. 创建新管理员。开启 Web 与邮件验证，关闭公开注册、OIDC、门户和上游登录。运行 `recover review <计划摘要>`，仅通过独立 HTTPS 反代访问回环 18087，完成管理员初始化与强认证。
3. 停止复核进程，在强认证后五分钟内运行 `recover confirm <计划摘要> <新的备份路径>`。新备份成功后才解除隔离，检查 `doctor`、登录和入口，再决定是否切流。

动态码密钥可在停服后先用 `mfa-rotate plan` 核对，再用 `mfa-rotate apply` 轮换。混合密钥期间普通服务拒绝启动，旧备份未核对前保留所需密钥。签名轮换先通过 JWKS 同时发布新旧公钥，等 RP 缓存刷新后切换签名私钥，旧签名对象到期再移除旧公钥。

<a id="verification"></a>
## 验收与容量

| 已核对的版本 | 证据 |
| --- | --- |
| RC1 | 标签 CI、原生 Ubuntu 双库安装与 MySQL 断连、SQLite 慢盘故障恢复、Nginx 27 项断言通过。公网 SQLite 验证健康和页面，真实 SMTP 测试信确认送达。同机隔离实例完成 Chromium 登录、授权、PKCE、验签、UserInfo 与退出。[标签 CI](https://github.com/lushi78778/GinkgoID/actions/runs/49997120053) · [Linux 验收](https://github.com/lushi78778/GinkgoID/actions/runs/49997122791) |
| 2.0.0 定版准备 | SQLite 全仓竞态与 Chromium 测试通过，MySQL 8.0.46、8.4.11 各通过 66 个子用例。两库完成 RC1 → 2.0.0 → RC1 的同库演练。发行镜像构建与 SQLite 冒烟通过，Nginx 仍为 27/27。 |

软件定版记录与某个站点的部署记录分别核对。实际启用上游平台、实体认证器或恢复生产账号要补对应的现场验收记录。

容量复测用 `GINKGOID_TEST_CAPACITY=1 go test -count=1 -v -run '^TestCapacity$' ./src/internal/provider`。SQLite 单写，MySQL 连接池与 Argon2id 并发受限，实际吞吐取决于登录占比、磁盘与连接延迟。早期合成微基准不作为站点容量承诺。

## 随程序发布的文档

[账号服务协议](docs/GinkgoID-账号服务协议.md) · [个人信息处理规则](docs/GinkgoID-个人信息处理规则.md) · [1.x 站内接入指南](docs/GinkgoID-开发者接入指南.md) · [变更记录](docs/CHANGELOG.md)
