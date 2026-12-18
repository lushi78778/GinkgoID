# GinkgoID

GinkgoID 2.0 是一个用 Go 编写的自托管 OpenID Connect 身份提供方（OP）。用户在 GinkgoID 验证身份，接入网站（RP）通过授权码获取身份结果，再建立自己的会话和权限。一个发行版本可在部署时选择 SQLite 或 MySQL 8。

[正式版 v2.0.5](https://github.com/lushi78778/GinkgoID/tree/v2.0.5) · [线上 OP](https://sso.xray.top/) · [独立 Demo RP](https://demo.sso.xray.top/) · [2.0 接入指南](docs/GinkgoID-开发者接入指南.md) · [变更记录](docs/CHANGELOG.md)

- **启动与配置**。按[本地启动](#quickstart)验证探针，按[初始管理员](#first-admin)启用账号和管理入口。
- **接入站点**。阅读 [OIDC 能力与接入](#oidc)，了解客户端申请、授权时序、令牌和退出的实际边界。
- **修改代码**。从[工程架构](#architecture)和[开发与测试](#development)定位入口、事务和测试。
- **维护实例**。从[生产运行](#operations)与[升级、回退和恢复](#upgrade)了解配置、探针、备份与恢复流程。

## 项目解决什么问题

| 谁 | 遇到的问题 | GinkgoID 提供的能力 |
| --- | --- | --- |
| 自托管站点维护者 | 每个站点各自存密码、做验证和处理会话 | 集中身份验证和 OIDC 授权，RP 各自负责本地会话、角色和业务权限。 |
| OIDC 接入开发者 | 回调白名单、密钥发放、授权重放和退出行为需统一 | 域名证明、人工审批、一次性密钥领取、S256 PKCE、短期身份结果、刷新及撤销。 |
| 站点管理员 | 账号停用、管理员交接和旧备份恢复容易影响访问控制 | 账号策略、会话撤销、近期强认证、管理员交接、离线核验及恢复隔离。 |
| 用户 | 如何管理安全因素、撤回站点授权及结束账号 | 邮箱验证、本地密码、通行密钥、TOTP 和恢复码、授权撤回、资料导出及延迟注销。 |

锁定个人账号资料编辑后，用户仍能在账户页撤回已授权站点。公开共享账号只在唯一绑定的 RP 启用时获得最长 8 小时的 OP 会话，尝试预算按来源扣减。应用暂停时停止签发共享会话，既有 RP 授权同时失效。

当前部署模型是**一个活跃 OP 实例**持有同一站点的数据库锁。MySQL 8 可以独立部署，OP 仍需一个活跃实例。2.0 用明确的引擎配置启用新架构。1.x 的账号库、客户端及主体关联需要按 2.0 重新建立。机密客户端是当前支持的 RP 类型。运营选型时请结合[协议能力](#oidc)和[容量复测方法](#verification)。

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
   curl -fsS --retry 8 --retry-connrefused http://127.0.0.1:8080/readyz
   ```

`init` 只用于空库。`/livez` 检查 HTTP 进程，`/readyz` 检查实例锁与数据库，启用可写模式后还会定期试写。负载均衡应使用就绪结果摘流，避免因短时 503 循环重启。

### 从 Go 源码运行

容器之外也可直接编译同一个入口。静态资源和迁移已内嵌到程序，运行只需发行二进制、配置文件和数据目录。使用 [go.mod](go.mod) 指定的工具链。Linux/macOS 的开发环境可按下例创建独立目录，将配置中的 SQLite 路径填为自己机器的绝对路径，监听设置为 `127.0.0.1:8080`。浏览器访问仍需通过可信 HTTPS 反代。

~~~sh
mkdir -p ./bin
go build -trimpath -o ./bin/ginkgoid ./src/cmd/ginkgoid
sandbox_dir="$(mktemp -d)"
install -m 0600 .env.example "$sandbox_dir/config.env"
mkdir -m 0700 "$sandbox_dir/data"
# 编辑配置中的数据库类型、SQLite 绝对路径和监听地址。
export GINKGOID_CONFIG_FILE="$sandbox_dir/config.env"
./bin/ginkgoid init
./bin/ginkgoid doctor
./bin/ginkgoid serve
~~~

程序从 `GINKGOID_CONFIG_FILE` 指定的配置文件读取应用参数，未指定时读取工作目录的 `.env`。Compose 以只读挂载提供容器内配置，应用参数写入被挂载的文件。修改后重新创建容器，让新进程重新读取配置。

### 配置启用顺序

| 想验证什么 | 配置与预期 |
| --- | --- |
| 数据库、镜像、挂载和安全权限 | 设置 `GINKGOID_DB_DRIVER`，先保持 Web 和任务关闭。空库运行 `init`，然后运行 `doctor` 和两个探针。 |
| 管理员初始化与账号登录 | 打开 `GINKGOID_CORE_WEB=true`、`GINKGOID_CORE_JOBS=cleanup-mail`，配置 MFA、邮箱 HMAC、SMTP 和 HTTPS。 |
| 公开注册 | 按运营需要设置 `GINKGOID_ALLOW_REGISTRATION=true`，保留可正常投递验证码的邮件配置。 |
| OIDC 授权 | 打开 `GINKGOID_CORE_OIDC=true`，提供独立签名密钥，通过 Discovery 和 JWKS 验证实际公布的配置。 |
| 应用申请和审批 | 打开 `GINKGOID_CORE_PORTAL=true`，准备一个普通应用所有者和一个管理员。 |
| 运维观察 | 按需设置回环指标监听 `GINKGOID_METRICS_ADDR=127.0.0.1:9090`，由受控采集器访问。 |

### 使用 MySQL 8

选择 `GINKGOID_DB_DRIVER=mysql`，清空 SQLite 路径。为应用准备专用的 `utf8mb4` 空库，容器须能访问其 TCP 地址。使用 MySQL 8.0 或 8.4 的专用库，应用身份需要满足初始化、迁移和日常读写权限。测试账号的建删临时库权限只用于隔离测试实例。将单行 DSN 以 `0600` 或 `0640` 只读挂载至 `GINKGOID_MYSQL_DSN_FILE`，私有 CA 通过 `GINKGOID_MYSQL_TLS_CA_FILE` 挂载。连接会校验证书与主机名。可以在独立的 Compose 覆盖文件中为 `ginkgoid` 服务加只读挂载，后续所有命令使用同一组 `-f` 参数和项目名。

### 启用网页与管理员

- 将反向代理转发到 Compose 发布的回环端口，保留与 issuer 一致的 Host。由代理覆盖 `X-Real-IP`，应用通过 `GINKGOID_TRUSTED_PROXY_CIDRS` 信任实际代理来源。公网仅发布 HTTPS。不要记录授权查询串、请求体、Cookie 或 Authorization。[Nginx 配置参考](deploy/nginx)
- 设置 `GINKGOID_CORE_WEB=true` 和 `GINKGOID_CORE_JOBS=cleanup-mail`。将独立生成的 32 字节 MFA 密钥和至少 32 字节的邮箱 HMAC 密钥，以标准 Base64 分别填入 `GINKGOID_MFA_KEY_B64`、`GINKGOID_EMAIL_HMAC_KEY_B64`。2.0 直接读取模板中的 SMTP 地址、用户名、发件人和密码字段。`cleanup` 只启用清理和到期处置。公开注册由 `GINKGOID_ALLOW_REGISTRATION` 控制，默认关闭。
- 准备好接收邮件验证码后，按下文创建首位管理员。公开启用前核对 `/terms`、`/privacy` 展示的站点主体、联系邮箱与实际处理范围，使用已核实且允许公开的值。

页脚从 `GINKGOID_ICP_RECORD_NUMBER` 和 `GINKGOID_PSB_RECORD_NUMBER` 读取备案。用原域名由 1.x 切到 2.0 时，核对并沿用该站点已有备案值，独立保存在部署配置中。

<a id="first-admin"></a>
### 初始化首位管理员

数据库初始化、管理员引导和管理员启用是三个步骤。`init` 只建立库结构。`bootstrap create` 在尚无管理员时创建待设置账号，签发 30 分钟内有效的一次性引导票据。管理员用邮箱验证码设置自己的密码，再登记动态码并保存恢复码，随后才可以进入管理页。引导不依赖公开注册开关。

**在部署机器操作。** 进入当前线上 2.0 Compose 文件所在目录，沿用原来的 `-p`、`-f`、服务名和持久卷。仓库示例的服务名是 `ginkgoid`，项目名在下面以 `ginkgoid-v2` 为例。先核对 `docker compose ... ps` 确实列出了目标实例。不要在已初始化的线上库再执行 `init`，也不要用新项目名或新数据卷签发票据。

```sh
docker compose -p ginkgoid-v2 stop ginkgoid
docker compose -p ginkgoid-v2 run --rm -T --no-deps ginkgoid bootstrap create owner
docker compose -p ginkgoid-v2 up -d --no-deps ginkgoid
```

把 `owner` 换成所需登录用户名。第二条成功时输出票据，不在命令参数传密码。将票据保留在私有终端，或用 `umask 077` 写入仅运维人员可读的一次性文件。第二条报错时也要执行第三条恢复服务，再排查数据库、配置、实例锁或已有管理员。校验 `/readyz` 返回 200 后开始网页设置。

**在同一个浏览器内操作。**

1. 打开实际 issuer 的 `/setup`。填入引导票据与管理员自己的邮箱，点击「发送验证码」。
2. 在「设置管理员密码」页再次输入同一张票据、收到的 8 位邮件验证码和新密码。密码至少 12 个字符。提交成功消费票据。
3. 从 `/login` 用刚才创建的用户名及密码登录。按页面指引选择设置动态验证码。v2.0.1 可直接扫描二维码，亦可手动输入密钥。手动添加时选择基于时间、6 位、每 30 秒更新。离线保存页面上的恢复码。
4. 填入当前动态码及任意一枚已保存的恢复码来确认启用。用于确认的那一枚会立即失效，保管其余恢复码。再次用密码和动态码登录，到 `/account` 检查管理员入口，再打开 `/admin/users` 核对权限。启用门户后也可访问 `/admin/apps`。
5. 若要用设备验证日常登录，在 `/account` 的「登录方式」添加通行密钥。注册需要近期正式会话。添加后重新登录并验证设备通行密钥可用。管理员仍须保留动态码和恢复码，用于后续管理和恢复。

| 遇到的问题 | 后续处理 |
| --- | --- |
| `/setup` 不可访问 | 核对 2.0 Web 开关、HTTPS issuer 和实际部署版本。 |
| 收不到验证码 | 先核对收件邮箱、垃圾邮件、SMTP 配置和 `GINKGOID_CORE_JOBS=cleanup-mail`，再从同一浏览器重发。 |
| 票据过期或遗失 | 在管理员仍待设置时，按相同的停服和重启流程，把中间的子命令替换为 `bootstrap reissue`。旧票据随补发失效。 |
| 已设置密码，仍进不了管理页 | 登录后按提示完成动态码登记、保存恢复码并重新登录。首次设置票据只用于待设置账号。 |
| 后续丢失动态码 | 使用原密码、尚未使用的恢复码，以及停服签发的 `bootstrap approve-recovery <主体标识> --confirm` 票据。 |

<a id="oidc"></a>
## 接入 OIDC

先启用 `GINKGOID_CORE_OIDC=true`，配置独立的 RSA 签名密钥。使用至少 2048 位 RSA、PKCS#8 PEM 的标准 Base64，填入 `GINKGOID_SIGNING_KEY_B64`。启用 `GINKGOID_CORE_PORTAL=true` 后，由应用所有者在 `/developer` 创建草稿，填写同域的 HTTPS 隐私链接、登录回调和退出回调。提交后按页面添加 `_ginkgoid.<域名>` TXT 记录，验证通过再由另一位拥有管理员权限的账号在 `/admin/apps` 审批。批准后由申请人领取一次性客户端密钥，保存在 RP 后端。字段、协议边界和排查步骤见 [2.0 开发者接入指南](docs/GinkgoID-开发者接入指南.md)。

1. 请求 `/.well-known/openid-configuration`，以返回的端点配置客户端。每次登录分别生成 `state`、`nonce` 和 PKCE verifier，关联 RP 的浏览器会话。
2. 浏览器跳转到 `/authorize`，传入 `response_type=code`、客户端 ID、精确登记的 HTTPS 回调、scope、state、nonce 和 S256 challenge。先用 `openid` 跑通，需用户名时加 `profile`。获准的客户端才可请求 `offline_access`。
3. RP 回调核对并一次性消费 `state`。由后端在 `/token` 使用 Basic 客户端认证和原 verifier 换码。回调地址须与发起授权时及登记值一致。
4. 用 JWKS 校验 ID Token 签名与 `iss`、`aud`、`exp`、`nonce`。如调用 `/userinfo`，确认其 `sub` 与 ID Token 相同，再以 `(iss, sub)` 建立 RP 会话。
5. RP 退出时清除本站会话。可用 Discovery 公布的退出端点携带 `id_token_hint`，并使用精确登记的退出回调。用户确认后，GinkgoID 撤销当前浏览器关联的授权。其他浏览器及其他 RP 的本地会话各自管理。

访问令牌为不透明串。内省需单独授权，只允许查询自己的令牌。刷新令牌每次使用后轮换，客户端应串行刷新。修改回调或撤回单应用会使该应用既有授权失效。

### 协议端点与兼容性

| 端点 | 作用 | 需要留意 |
| --- | --- | --- |
| `/.well-known/openid-configuration`、`/jwks.json` | 发现能力与获取公钥 | 固定可信 HTTPS issuer，按 `kid` 验签，轮换前预发布公钥。 |
| `/authorize` | 浏览器发起授权 | 2.0 的查询参数与回调范围见接入指南。必须有正确的 PKCE、state 和 nonce。 |
| `/token` | 后端换码、刷新 | Basic 认证，表单传输，授权码 60 秒有效。刷新轮换后应保存最新令牌。 |
| `/userinfo` | 读取主体和获准的资料 | 持有效 Access Token 可读 `sub`，获准 `profile` 时可读 `preferred_username`。 |
| `/revoke`、`/introspect` | 主动撤销与查询令牌状态 | 限制在当前客户端。内省权限需要单独审批。 |
| `/end-session` | RP 发起退出 | 使用与当前 OP 浏览器会话对应的 ID Token 提示，退出重定向匹配独立登记值。 |

2.0 发布版使用 RS256，ID Token 有效期 5 分钟，Access Token 最长 10 分钟。默认授权可随 OP 会话结束而失效。获准的离线授权可以超出浏览器会话自然有效期，撤销和安全状态变化仍影响它。RP 应对本地会话设置独立时限。按实际 Discovery 判断是否要求授权回调 `iss`，并始终严格校验 ID Token 中的签发方。浏览器只需要与 OP 交互，Client Secret、Access Token 和 Refresh Token 留在 RP 后端。

### Demo RP 与共享账号

[Demo RP](https://demo.sso.xray.top/) 是独立站点。迁入 2.0 时需要重新申请客户端、核对 RP 回调兼容性并部署新凭据。先以普通私有账号持有应用，再在 `/admin/users` 给另一普通账号设置「共享账号（仅允许指定应用）」，填入已启用的完整 Client ID。共享账号用于实际演示登录，身份资料与可访问应用由策略限制。公开共享账号按来源限流，散列计算仍受进程并发上限保护。普通申请通过 DNS 验证后才保留域名。单管理员自托管站点可通过本机独占运维命令登记站点自有 RP 并创建无个人邮箱的共享账号。登记人保留为历史记录，管理权随当前管理员角色，交接后从 RP 管理页处置或轮换密钥。核对一次 Demo 登录和一次其它客户端被拒绝，再发布演示凭据。具体迁移顺序与版本差异见 [Demo RP 接入](docs/GinkgoID-开发者接入指南.md#9-现有-demo-rp-迁移)。

### 可选上游登录

GitHub 或 Gitee 应用各自配置客户端 ID 和密钥，回调为 `<issuer>/auth/github/callback` 或 `<issuer>/auth/gitee/callback`。同邮箱不会自动合并账号，绑定走站内确认，创建账号必须在本站验证邮箱。首次启用时从发起上游授权到回调确认做一次真实联调。

<a id="accounts"></a>
## 账号与数据治理

未登录的 `/` 是站点首页。已登录用户访问 `/` 或 `/login` 会进入账号中心。公开 `/developers` 提供站内接入说明。配置 `GINKGOID_DEMO_URL` 后，首页显示「体验统一登录」。

| 操作 | 入口与边界 |
| --- | --- |
| 账号与授权管理 | `/account` 管理绑定邮箱、密码、通行密钥、动态码和应用授权。已登记的动态码用于第二因素。管理操作和高敏操作要求近期强认证。 |
| 账号与客户端管理 | `/admin/users` 查看脱敏账号清单并处理策略，`/admin/apps` 审批和管理客户端，`/admin/audit` 查看最近的管理操作。受限账号按策略限制身份修改、外部绑定、导出和注销。共享策略还限制可登录的客户端。 |
| 管理员交接与因素恢复 | 从账号页交接，接任人需具备可用强认证，双方交接后重新登录。管理员丢失动态码需原密码、恢复码及停服签发的 `bootstrap approve-recovery <主体标识> --confirm` 票据。 |
| 导出与注销 | 从账号页先下载资料再申请注销。15 天内停止普通登录，可凭撤销票据核对和撤销。到期清除登录材料、绑定和授权并匿名化，保留去关联处置事实。 |

从 1.x 迁入时，原登录方式、密码和邮箱书签定位到 `/account` 对应区块，接入申请进入 `/developer`，接入审批及 RP 管理进入 `/admin/apps` 的相应区块。2.0 审批按应用进行，操作审计读取 2.0 已记录的事件。独立开发者认证、用户名修改和历史登录明细依赖旧版业务和数据，应按各自能力核对后再迁移。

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

### 工程目录与修改入口

| 目录 | 职责 |
| --- | --- |
| [`src/cmd/ginkgoid`](src/cmd/ginkgoid) | 程序入口。按配置选择 2.0 服务，装配 HTTP、后台任务、探针和离线维护命令。 |
| [`src/internal/config`](src/internal/config) | 校验 issuer、存储选择、可信代理、文件权限和启用的功能。 |
| [`src/internal/authweb`](src/internal/authweb) | 校验请求 Host、Origin、CSRF 与 Cookie，解析表单，把业务结果映射为页面、跳转或协议响应。 |
| [`src/internal/identity`](src/internal/identity) | 注册、邮箱、密码、通行密钥、动态码、账号策略、应用审批和个人数据治理。 |
| [`src/internal/provider`](src/internal/provider) | 校验客户端与回调，维护待同意授权、授权码、令牌族和会话撤销边界。[`oidc`](src/internal/oidc) 负责签名、JWKS 和 PKCE 相关原语。 |
| [`src/internal/storage`](src/internal/storage)、[`src/migrations`](src/migrations) | 连接池、事务、实例锁、迁移校验和与结构检查。两套编号 SQL 随程序内嵌。 |
| [`src/internal/mailer`](src/internal/mailer)、[`upstream`](src/internal/upstream) | 分别承担 SMTP 传输和第三方 OAuth 平台交互。 |
| [`src/web`](src/web) | 2.0 模板使用 `core*.html`。静态 JS 提供表单辅助与通行密钥交互，授权和校验仍由服务端执行。 |
| [`src/internal/view`](src/internal/view) | 页面共用的渲染辅助函数，例如动态验证码二维码生成。 |
| [`docs`](docs) | 开发者指南、服务协议、个人信息处理规则和变更记录。`docs/internal/docgen` 生成嵌入式 HTML 与协议版本常量。 |
| [`test`](test)、[`.github/workflows`](.github/workflows) | 架构约束、浏览器及 Linux 部署脚本，配合自动验收工作流。 |
| [`deploy/nginx`](deploy/nginx)、[`compose.yaml`](compose.yaml)、[`Dockerfile`](Dockerfile) | 反代限流样例、容器和持久卷定义，以及分阶段非 root 镜像构建。 |

旧版入口使用 `router → controller → service → dao`。显式选择 `GINKGOID_DB_DRIVER` 时从 `cmd/ginkgoid` 启动 2.0，业务请求进入 `authweb`。修 2.0 行为时先确定实际请求走的入口。比如 `/login` 的 2.0 表单由 `authweb/handler.go` 处理，`controller` 中的同名逻辑属于旧版。2.0 启用后拒绝调用旧版 `admin`、`user` 和 `maintenance` 命令。

### 关键链路和数据边界

| 修改内容 | 从哪里读起 | 必须守住的行为 |
| --- | --- | --- |
| 登录、MFA 与会话 | [HTTP 处理](src/internal/authweb/handler.go) → [密码登录](src/internal/identity/login.go) | 密码首验与正式会话分开。会话绑定浏览器和安全版本，改密、停用或角色变化后旧凭据失效。 |
| OIDC 授权与刷新 | [浏览器授权](src/internal/authweb/portal.go) → [授权状态](src/internal/provider/grants.go) → [换码与刷新](src/internal/provider/tokens.go) | 同意与核销时复核客户端、回调和账号状态。授权码一次性消费，刷新保持单一后继，重放触发相应撤销。 |
| 门户与账号处置 | [管理入口](src/internal/authweb/management.go) → [业务操作](src/internal/identity/portal.go) | 服务端重查角色、近期强认证与修订号。DNS 查询在事务外，提交时重查证明对应的修订。 |
| 迁移与恢复 | [存储命令](src/cmd/ginkgoid/storage.go) → [迁移器](src/internal/storage/migrate.go) → [离线命令](src/cmd/ginkgoid/offline.go) | 普通启动核对结构，迁移须独占实例锁。历史恢复先隔离，新管理员复核和备份后才解除隔离。 |

SQLite 使用 WAL、单写连接和独立读池。MySQL 使用有限连接池及数据库命名锁。两种引擎需要保持业务约束一致，锁语义和 DDL 失败后的处置可以不同。已提交的业务事实由事务保护，SMTP、DNS 和上游换码放在写事务之外。只对明确可重试的事务错误做有界重试，提交结果未知时先核对状态。

服务启动核对 issuer、迁移记录和实际结构。结构变更同时维护 SQLite 和 MySQL 两份迁移，已发布的 SQL 保持原校验和。后台任务独立处理通知和过期数据，就绪探针反映数据库与实例锁，存活探针用于区分进程故障与短时存储阻塞。

### 从一次请求理解边界

**浏览器登录。** `authweb` 先解析请求并校验 Host、Origin 和 CSRF。用户名识别、密码校验、第二因素和正式会话分段进行。密码由 `identity/password.go` 使用 Argon2id 验证和哈希，耗时计算有并发上限。管理员完成密码验证后还需动态码，初次设置须确认恢复码已保存。浏览器凭据使用 Secure、HttpOnly、SameSite Cookie。登录凭据绑定浏览器和账号安全版本，修改高敏状态后旧版本凭据失效。

**提交 OIDC 授权。** `authweb/portal.go` 验证客户端和回调，再进入交互认证或同意。`provider/grants.go` 保管待确认授权并在写入时重新核对会话、账号策略和客户端。拒绝同意只结束该授权请求。在线同意与授权码、令牌分开存储。个人账号按账号和客户端复用，共享账号限定在本次 OP 会话。账号安全版本、客户端告知、OP 规则、请求范围和当前会话均需匹配。主动撤回同时清除记忆同意、待办和派生授权。签出的短期授权码通过 `provider/tokens.go` 一次性核销，访问令牌与刷新令牌绑定授权族。RP 后端的换码和 UserInfo 请求不依赖浏览器登录 Cookie。

**修改账号或客户端。** `identity/portal.go` 与 `identity/management.go` 在事务内复核调用者角色、账号安全版本、应用修订和近期认证。管理员交接同时复核双方。邮箱、DNS 和上游平台需要网络交互，发信与查询不占用业务写事务。状态变更时写入需要持久化的事实或通知待办，由后台任务异步处理适合延后的对外投递。

### 数据组织与并发设计

| 数据 | 2.0 实现 | 应核对的不变量 |
| --- | --- | --- |
| 账号身份 | `users`、`user_emails`、`user_passwords`、`user_roles` | 主体是稳定的不透明标识，用户名和邮箱按各自规则归一及约束。改名不改变主体。 |
| 账号策略和共享权限 | `account_policies`、`account_allowed_clients` | 共享账号只授权到列入名单的活动客户端。管理操作不接受来自表单的角色声明。 |
| 认证与会话 | `login_credentials`、`login_totp`、通行密钥与恢复码 | 初步认证不能授予正式权限。认证因素变更后旧凭据撤销。 |
| OIDC 客户端、授权和令牌 | `clients`、`op_clients`、`op_grants`、`op_tokens` | 回调精确匹配，核销与刷新具备事务边界，过期、重放与跨客户端访问失败。 |
| 审核与治理 | `portal_apps`、`management_events`、`closures`、`privacy_events`、`privacy_outbox` | 学会区分当前业务状态、已发生事件和仍待投递的通知。 |
| 实例与迁移 | `instance_meta`、迁移记录和实际结构约束 | 启动匹配 issuer 与实例身份，检查 SQL 校验和及物理结构。 |

SQLite 使用 WAL、`synchronous=FULL`、单写连接和最多四条只读连接，写事务使用 `BEGIN IMMEDIATE`。数据库文件、WAL、SHM 和实例锁保留在同一本地持久目录。MySQL 写事务使用 Read Committed，快照读取使用独立只读事务，账户与管理操作使用显式锁约束竞争。运行时使用数据库命名锁持有单实例权。选择引擎时考虑真实部署磁盘与网络延迟。

迁移在 [SQLite](src/migrations/sqlite) 与 [MySQL](src/migrations/mysql) 各有一份编号 SQL。当前迁移从 `0001` 到 `0015`。新增结构时先定义约束，再追加双引擎迁移并更新 [结构契约](src/internal/storage/contract.go)，测空库、上一版升级和两种引擎业务不变量。已发行迁移文件应保持相同字节和校验和。服务启动检查结构，实际变更走独占的 `migrate apply`。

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
- **真实浏览器**。准备 Node.js、Playwright 和 Chromium，必要时用绝对路径设置 `NODE_PATH`、`CHROMIUM_PATH`。执行 `GINKGOID_TEST_BROWSER=1 go test -race -count=1 -run 'Test(Chromium|CrossSite|SharedSiteBrowser)' ./src/internal/authweb`。共享账号浏览器用例以两个启用的客户端核对允许与拒绝路径。对已部署站点可执行 `node test/browser/public-browser.cjs <HTTPS地址> <实际版本>`，只访问公开页面和协议元数据。
- **运维演练**。运行 `bash test/ops/linux.sh` 和 `sh test/ops/nginx.sh`，覆盖隔离双库部署、权限、断连和限流。将同结构的上一版 Linux 二进制作为 `GINKGOID_TEST_PREVIOUS_BINARY` 传入，可演练同库切换。SQLite 跨结构备份回退使用 [独立演练](#sqlite-rollback)。
- **网页和公开内容**。改 CSS 后执行 `npm ci` 和 `npm run build:css`。改协议、处理规则或站内指南后运行 `go generate ./docs` 和 `make docs-check`。协议与处理规则的版本分别取各自修订日期，与软件标签独立。

<a id="operations"></a>
## 生产运行

### 反代、配置文件与密钥

生产流量从可信 HTTPS 反代进入，应用端口只暴露到回环或反代所在的私有网络。先确定最终 issuer，再初始化数据库。客户端校验、WebAuthn 和数据库站点标识都依赖它。以实际域名配置证书，保留原始 Host。客户端来源地址由反代覆盖，OP 只从 `GINKGOID_TRUSTED_PROXY_CIDRS` 中配置的实际反代地址读取 `X-Real-IP`。

下面是 Nginx 的最小转发片段，放入使用所选域名与有效证书的 HTTPS `server` 段。若 Nginx 前还有负载均衡，先在 Nginx 配置可信来源和真实 IP 解析，再标记来源。按主机拓扑配置回环端口和实际受信任代理网段。

~~~nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
}
~~~

公开请求日志用 `$uri` 记录路径，避免 `$request` 或 `$request_uri` 记录授权和退出参数。保留浏览器所需的安全响应头。需要入口防护时，可使用 [Nginx 429 与限流片段](deploy/nginx) 并跑 [Nginx 演练](test/ops/nginx.sh)。反代限流与应用内的预算分别生效，代理返回的 429 要保持协议客户端可读取的响应。

| 配置或材料 | 如何管理 |
| --- | --- |
| `GINKGOID_CONFIG_FILE` 与 SQLite `/data` | 配置私有只读，UID/GID 10001 可以读。SQLite 数据目录允许应用 UID 写入，并持续挂载同一卷。 |
| MySQL DSN 与 CA | 通过只读文件挂载。服务器至少为 MySQL 8.0.16，或使用 8.4 LTS。应用核对 UTC 会话、严格 SQL 模式和 `utf8mb4`。连接必须验证证书链与主机名。 |
| `GINKGOID_MFA_KEY_B64` | 32 字节独立随机密钥，用于验证器密钥保护。与数据库中的密钥引用一起管理。 |
| `GINKGOID_EMAIL_HMAC_KEY_B64` | 至少 32 字节独立随机密钥，用于邮件验证码以及 Web 相关的签名上下文。 |
| `GINKGOID_SIGNING_KEY_B64` | 至少 2048 位 RSA PKCS#8 PEM，用标准 Base64 编码。附加验签公钥用 `GINKGOID_JWKS_EXTRA_PEMS_B64`。 |
| `GINKGOID_BACKUP_KEY_B64` | 独立 32 字节密钥。加密备份与密钥分别保管，并记录所需 MFA 密钥版本。 |
| SMTP 和上游 OAuth | 在部署配置中保管实际凭据。2.0 邮件任务使用显式 SMTP 地址、用户名、发件人和标准 Base64 密码。 |
| 公开站点信息 | 按已核实资料配置备案号、运营者、联系邮箱和隐私披露。账号协议和处理规则的版本各取其修订日期。 |

Base64 是编码格式。环境文件、私钥、SMTP 密码、DSN、备份数据及演示库均属于部署资料，不进 Git、镜像构建上下文或验收日志。

### 观察健康、拥塞与任务

| 指标或诊断 | 怎样使用 |
| --- | --- |
| `/livez` | HTTP 进程仍在运行，用于区分进程故障与存储问题。 |
| `/readyz` | 检查实例锁和读池，写入模式还抽样试写。连续写拥塞可能使它返回 503。此时从流量入口摘除，排查锁、慢盘和 MySQL 连通性。 |
| `healthcheck` | 容器内访问本机就绪地址，监听端口须与 `GINKGOID_LISTEN_ADDR` 一致。 |
| `doctor` | 输出引擎、站点匹配、迁移和结构状态，以及需要关注的处置待办，适合故障核对和上线前检查。 |
| `/metrics` | 在单独的回环监听器提供请求数、并发、429/5xx、连接池等待、WAL 体积、写探针错误以及清理、通知和隐私队列统计。采集器应部署于同一受控网络边界内。 |

常见现象可以从最靠近故障的边界开始排查。端口不通先查容器监听与反代，探针健康但登录异常时查 issuer、Host、Cookie 和邮件，只有协议端点失败时查 OIDC 开关和签名配置。遇到锁冲突时先找是否同时运行了第二个 OP 或离线写命令。慢盘或远端数据库抖动时结合就绪状态、数据库等待和通知队列定位，待恢复后再切回流量。

### 上线检查

1. 记录候选镜像摘要或程序标签，确认期望引擎、配置来源和持久卷。
2. 新库执行 `init`，旧库执行 `migrate plan` 并按迁移计划操作。上线前运行 `doctor`，核对唯一运行实例与备份位置。
3. 从外部 HTTPS 检查证书、就绪、实际版本、登录和账号页面、备案与规则页。检查内部指标没有通过公网反代发布。
4. 用真实邮件完成一次批准的收件验证，用隔离账号和客户端跑一轮真实浏览器 OIDC 登录、拒绝授权、换码、UserInfo 和退出。启用第三方登录或通行密钥时补对应实测。
5. 核对备份可在隔离环境读取，记录回退版本和处理人。上线验收证据仅写必要的元数据。

<a id="upgrade"></a>
## 升级、回退与恢复

| 场景 | 运维动作 |
| --- | --- |
| 升级 2.0 | 固定 issuer、配置、密钥和挂载。停止原实例，保留镜像并校验一致备份。SQLite 备份整个数据目录，MySQL 备份专用库。用候选版运行 `migrate plan`，确有待应用迁移再离线执行 `migrate apply`。用 `doctor` 核对结构、站点和隔离状态后启动。 |
| 2.0.3 到 2.0.4 | 停服并验证一致备份后执行 `migrate apply`，结构 13 升至 15。核对原 Client ID、签名密钥和共享账号绑定。首次访问应用重新同意一次。2.0.3 拒绝接管结构 15，升级前的物理备份只可在未放流且未发生业务写入时直接回退。 |
| 2.0.4 到 2.0.5 | 停服并验证一致备份，结构 15 升至 16。旧授权缺少授权修订证据，升级后旧码、访问令牌、刷新令牌和可复用同意失效。用户下次进入 RP 须重新同意一次。核对 Client ID、OP 会话、密钥和站点身份后放流。 |
| RC1 到 2.0.0 | 结构同为 13，预计无待执行迁移。公网查版本、就绪、Discovery、JWKS，实测已启用的登录和邮件功能。未计划签名轮换时公钥应保持一致。 |
| 程序回退 | 摘流并停止新版。已验证的兼容镜像先对当前库离线运行 `doctor`，再接管该库及现有密钥。RC1 和 2.0.0 已分别在 SQLite、MySQL 上演练。 |
| 恢复历史数据 | 将备份放入隔离环境。旧快照可能缺失后续注销、改密、撤权和管理员交接，直接公开会使旧状态重新生效。按下方流程核对并放行。 |

出现迁移校验和偏差、未完成迁移或待复核恢复标记时保持隔离。MySQL 部分 DDL 失败需要核对现场，禁止手改结构版本或直接覆盖现库。

### 同库程序升级示例

以下使用本仓库的 Compose 服务名。升级前固定目标镜像或检出对应标签，并做一致备份。命令均指向同一份运行配置和数据库。

~~~sh
docker compose -p ginkgoid-v2 stop ginkgoid
# 在这里备份当前数据、配置与镜像标识，然后准备候选镜像。
docker compose -p ginkgoid-v2 run --rm -T --no-deps ginkgoid migrate plan
# 仅在计划列出待执行迁移且备份已验证时执行 migrate apply。
docker compose -p ginkgoid-v2 run --rm -T --no-deps ginkgoid doctor
docker compose -p ginkgoid-v2 up -d --force-recreate --no-deps ginkgoid
~~~

原生二进制部署使用相同子命令并保留同一 `GINKGOID_CONFIG_FILE`。升级后失败时先保留现场和候选日志。旧程序可接管当前库的前提是对该库离线运行诊断通过。恢复较旧的数据可能回退注销和安全策略，需要按隔离恢复流程处理。

<a id="sqlite-rollback"></a>
### SQLite 跨结构回退

1. **停流并停写。** 摘除公网入口，停止 OP、后台任务和离线写命令。保存镜像标识、issuer、配置和密钥引用。复制整个 SQLite 数据目录。保留随库存在的 WAL 文件，避免单独复制主库或把不同副本的文件混合。另存用于隔离恢复的加密逻辑备份。
2. **在副本上验收。** 保存备份校验和。用支持当前结构的 SQLite 执行 `PRAGMA integrity_check` 和 `PRAGMA foreign_key_check`，分别要求返回 `ok` 和空结果。用候选版执行 `migrate plan`、`migrate apply` 和 `doctor`，核对迁移终态、站点身份及快照可读性。放流前用独立副本完成有写入的测试。
3. **未放流且无业务写入。** 保留失败现场，在新的数据目录还原升级前完整备份。用旧版 `doctor` 核对通过后，才切换到旧镜像和还原目录。旧库已经变为新结构时，禁止手工删迁移记录或把旧程序指向升级后的库。
4. **已经放流或无法核实写入。** 保留现库并优先向前修复。旧物理副本可能重新启用已撤销会话、旧凭据和旧管理员，也会丢失快照后的写入。必须回到历史数据时，在独立环境执行下方隔离恢复流程，复核快照后的账号、角色和客户端处置后再决定切流。

运行 `bash test/ops/sqlite-rollback.sh` 可用已发布的 2.0.3 和 2.0.4 构建物演练迁移、旧程序拒绝接管、备份可恢复，以及历史副本重新满足旧会话校验的情形。脚本只使用临时库，需要本地已有对应标签。

### 离线恢复

停服时使用独立的 `GINKGOID_BACKUP_KEY_B64` 执行 `ginkgoid backup <文件>`，把加密备份和对应密钥分开保管。恢复目标为原 issuer、同引擎的独立空库。

1. 执行 `init`，再执行 `recover plan <备份>` 检查来源、快照时间和缺失历史。核对后执行 `recover apply <备份> <计划摘要>`。历史账号冻结，旧客户端和旧凭据不能继续使用。
2. 创建新管理员。开启 Web 与邮件验证，关闭公开注册、OIDC、门户和上游登录。运行 `recover review <计划摘要>`，仅通过独立 HTTPS 反代访问回环 18087，完成管理员初始化与强认证。
3. 停止复核进程，在强认证后五分钟内运行 `recover confirm <计划摘要> <新的备份路径>`。新备份成功后才解除隔离，检查 `doctor`、登录和入口，再决定是否切流。

动态码密钥可在停服后先用 `mfa-rotate plan` 核对，再用 `mfa-rotate apply` 轮换。混合密钥期间普通服务拒绝启动，旧备份未核对前保留所需密钥。签名轮换先通过 JWKS 同时发布新旧公钥，等 RP 缓存刷新后切换签名私钥，旧签名对象到期再移除旧公钥。

### 推进 OIDC 授权修订

全站处理目的或授权范围发生实质变化时，在确认新说明、备份和摘流后，把 `GINKGOID_OIDC_AUTHORIZATION_REVISION` 调至更高的正整数并重启。首次默认为 `1`，推进后保留显式配置。启动时将修订写入数据库，低于库中已启用的值会阻止 OIDC 服务启动。推进会撤销旧码和在线、离线令牌，并要求重新同意。说明文字改动可以保留原授权修订，协议和个人信息处理规则继续各用自己的修订日期。单一应用的变更通过应用管理页发布，不影响其他 RP。

<a id="verification"></a>
## 验收与容量

| 已核对的版本 | 证据 |
| --- | --- |
| RC1 | 标签 CI、原生 Ubuntu 双库安装与 MySQL 断连、SQLite 慢盘故障恢复、Nginx 27 项断言通过。公网 SQLite 验证健康和页面，真实 SMTP 测试信确认送达。同机隔离实例完成 Chromium 登录、授权、PKCE、验签、UserInfo 与退出。[标签 CI](https://github.com/lushi78778/GinkgoID/actions/runs/49997120053) · [Linux 验收](https://github.com/lushi78778/GinkgoID/actions/runs/49997122791) |
| [2.0.0 正式版](https://github.com/lushi78778/GinkgoID/tree/v2.0.0) | 标签 CI 覆盖 SQLite 与 MySQL 8.0、8.4；原生 Linux 验收覆盖两库部署、断连、SQLite 慢盘恢复与 Nginx 27 项断言。公网 SQLite 核对页面、备案和健康状态，同机隔离实例完成 Chromium 登录、换码及退出。[标签 CI](https://github.com/lushi78778/GinkgoID/actions/runs/50073456197) · [Linux 验收](https://github.com/lushi78778/GinkgoID/actions/runs/50073458551) |

软件定版记录与某个站点的部署记录分别核对。实际启用上游平台、实体认证器或恢复生产账号要补对应的现场验收记录。

容量复测用 `GINKGOID_TEST_CAPACITY=1 go test -count=1 -v -run '^TestCapacity$' ./src/internal/provider`。SQLite 单写，MySQL 连接池与 Argon2id 并发受限，实际吞吐取决于登录占比、磁盘与连接延迟。早期合成微基准不作为站点容量承诺。

## 随程序发布的文档

[账号服务协议](docs/GinkgoID-账号服务协议.md) · [个人信息处理规则](docs/GinkgoID-个人信息处理规则.md) · [2.0 开发者接入指南](docs/GinkgoID-开发者接入指南.md) · [变更记录](docs/CHANGELOG.md)
