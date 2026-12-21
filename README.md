<p align="center">
  <img src="src/web/static/logo.png" width="112" height="112" alt="GinkgoID Logo">
</p>

<h1 align="center">GinkgoID</h1>

<p align="center">基于 Go 的自托管 SSO 单点登录与 OpenID Connect 身份认证服务</p>

<p align="center">
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.26.12-00ADD8?logo=go&logoColor=white" alt="Go 1.26.12"></a>
  <a href="#license"><img src="https://img.shields.io/badge/License-undeclared-lightgrey" alt="License 尚未声明"></a>
  <a href="https://github.com/lushi78778/GinkgoID/actions/workflows/op-tests.yml"><img src="https://github.com/lushi78778/GinkgoID/actions/workflows/op-tests.yml/badge.svg" alt="OP CI"></a>
  <a href="https://github.com/lushi78778/GinkgoID/tags"><img src="https://img.shields.io/github/v/tag/lushi78778/GinkgoID?label=Release&sort=semver" alt="Release tags on GitHub"></a>
  <a href="#development"><img src="https://img.shields.io/badge/Coverage-local-lightgrey" alt="Coverage 可本地复测"></a>
</p>

<p align="center">
  <a href="https://github.com/lushi78778/GinkgoID/tree/v2.3.1">v2.3.1</a> ·
  <a href="https://sso.xray.top/">线上 OP</a> ·
  <a href="https://demo.sso.xray.top/">Demo RP</a> ·
  <a href="docs/GinkgoID-开发者接入指南.md">开发者接入指南</a> ·
  <a href="docs/CHANGELOG.md">变更记录</a> ·
  <a href="https://github.com/lushi78778/GinkgoID/releases">GitHub Releases</a> ·
  <a href="CONTRIBUTING.md">参与开发</a>
</p>

[快速开始](#quickstart) · [OIDC 接入](#oidc) · [工程架构](#architecture) · [配置参考](#configuration) · [生产运维](#operations) · [开发与测试](#development)

## 1. 项目简介

### 1.1 GinkgoID 是什么

GinkgoID 是一个基于 Go 语言开发的 SSO（Single Sign-On，单点登录）与身份认证项目，致力于为多应用系统提供统一的身份入口，降低重复登录和账号体系分散带来的维护成本。项目设计强调轻量、可部署、可扩展，希望成为开发者可信赖的身份基础设施。

多个独立网站可以共用一套 GinkgoID 身份服务。用户在身份提供方完成注册、登录、安全验证与授权，网站通过 OpenID Connect（OIDC）取得经过验证的身份结果，再建立本站的登录会话、角色与业务权限。用户可以集中管理自己的认证方式和已授权站点。维护者可以集中管理账号风险、应用接入、签名密钥、审计及数据处置。

### 1.2 项目定位与设计理念

- **统一身份入口**。身份验证、邮箱验证、认证因素、授权及凭据失效由 OP 统一管理；各应用负责自己的会话、资料、角色和业务权限。
- **自托管与简单部署**。以单 Go 进程、关系型数据库和 HTTPS 反向代理为部署基础。站点可根据规模选择 SQLite 或 MySQL 8.4。
- **明确的业务边界**。以稳定主体标识关联账号，以精确回调、客户端身份、授权范围和修订版本约束协议，以事务保护账号和授权状态。
- **最小化数据出站**。RP 获得必要的主体标识及经同意的资料。个人邮箱、密码、认证器与第三方身份关联由 OP 管理。
- **可维护与可恢复**。结构迁移、密钥轮换、数据导出、延迟注销、故障诊断和隔离恢复是系统的组成部分。关键路径需要双数据库及并发一致性验证。

### 1.3 命名由来：银杏与身份底座

> “Ginkgo”取自银杏。银杏历经漫长岁月而保持稳定，叶片呈独特扇形，常被视为坚韧、长久与可靠的象征。GinkgoID 将这种语义融入项目命名：身份系统应当像银杏一样，安静、稳定、长期运行，成为所有应用背后可信的“身份底座”。

### 1.4 目标用户

GinkgoID 主要面向个人开发者、小型团队、自托管应用维护者，以及需要通过自有域名为多个后端网站提供统一登录的开发者。适合已有自己的 RP 后端、可以维护 HTTPS 和私有配置、希望自行管理账号与应用接入的场景。

### 1.5 问题与能力对照

| 遇到的问题 | GinkgoID 的处理方式 |
| --- | --- |
| 不同应用重复实现密码登录、邮件验证和认证器 | 集中认证，RP 使用 OIDC 授权码流程接入。 |
| 每个站点有独立账号关联规则 | RP 通过稳定的 `(iss, sub)` 关联用户，用户名仅作为可展示资料。 |
| 应用回调、密钥和接入资格难以管控 | 域名 TXT 验证、接入审批、精确回调、一次性密钥领取、密钥轮换和暂停。 |
| 用户频繁重复授权 | 有效 OP 会话与匹配的在线同意支持静默续接，离线范围独立确认。 |
| 用户无法集中处理认证因素、站点授权与注销 | 账号中心、通行密钥、TOTP、恢复码、按应用撤权、资料导出与延迟注销。 |
| 过期备份导致账号状态、角色或凭据回退 | 显式迁移、独占维护锁、恢复隔离以及恢复后的重新确认。 |

### 1.6 核心能力概览

| 能力域 | 实现 |
| --- | --- |
| 认证 | 用户名或已验证邮箱登录、Argon2id 密码、邮件验证、忘记密码、可选 TOTP、WebAuthn 通行密钥、恢复码、GitHub 和 Gitee。 |
| OIDC | Authorization Code、S256 PKCE、RS256 ID Token、UserInfo、离线刷新、撤销、受控内省、RP 发起退出。 |
| 账号治理 | 账号状态与策略、共享演示范围、近期强认证、安全版本、授权复用和撤回、数据导出与注销匿名化。 |
| 应用治理 | 开发者申请、DNS 验证、审批、启停、回调维护、授权说明修订、常规及泄露密钥轮换。 |
| 运维 | SQLite / MySQL 8.4、实例锁、编号迁移、健康探针、内置入口限流、回环指标、备份及隔离恢复。 |

完整能力和限制见[功能能力](#features)及[协议接入](#oidc)。

### 1.7 当前版本与成熟度

2.0 系列已于 `v2.0.0` 定版，随后 `2.1.x` 继续完善账号体验、第三方登录和入口限流。版本记录以 [CHANGELOG](docs/CHANGELOG.md)、[Git 标签](https://github.com/lushi78778/GinkgoID/tags)及[发布流程](#verification)为准。

| 版本信息 | 本次文档草案核对结果 |
| --- | --- |
| 2.0 正式基线 | [v2.0.0](https://github.com/lushi78778/GinkgoID/tree/v2.0.0) |
| 当前标签 | [v2.3.1](https://github.com/lushi78778/GinkgoID/tree/v2.3.1) |
| 程序内嵌版本 | [version.Release](src/internal/version/version.go) 为 `v2.3.1`，具体改动见[变更记录](docs/CHANGELOG.md)。 |
| 数据库迁移版本 | `17`（SQLite、MySQL 各有 17 个编号迁移） |
| Go 工具链 | [go.mod](go.mod) 声明 `1.26.12` |

历史正式版验收见[第 15 节](#verification)。本地标签、GitHub 发布、线上站点运行版本和现场验收属于不同记录，阅读任一项时都应核对其适用版本。

### 1.8 部署模型与约束

- 每个站点同一时刻只有一个活跃 OP 实例持有数据库实例锁。MySQL 服务器可以独立部署，OP 仍为单活跃实例。
- 启动前显式选择 `sqlite` 或 `mysql`。SQLite 数据目录需要稳定本地持久存储。MySQL 需要专用数据库和可验证的 TLS 连接。
- **版本兼容。** 项目采用语义化版本。跨主版本允许对公开接口和部署方式作不兼容调整。发布规则见[贡献指南](CONTRIBUTING.md#versioning)。
- 目前支持可保管客户端密钥的服务端机密客户端。一个 RP 可管理自己的用户关系和应用权限。
- 公网访问需要固定 HTTPS issuer，开发环境同样通过可信 HTTPS 入口验证浏览器流程。

### 1.9 快速链接

| 场景 | 资料 |
| --- | --- |
| 启动自己的 OP | [快速开始](#quickstart)、[生产运维](#operations) |
| 初始化管理员 | [首位管理员](#first-admin) |
| 接入已有网站 | [OIDC 接入](#oidc)、[独立开发者指南](docs/GinkgoID-开发者接入指南.md) |
| 了解源码和提交 PR | [工程架构](#architecture)、[开发与测试](#development)、[贡献指南](CONTRIBUTING.md) |
| 查看线上实例 | [站点首页](https://sso.xray.top/)、[Discovery](https://sso.xray.top/.well-known/openid-configuration)、[Demo RP](https://demo.sso.xray.top/) |

## 2. 目录

- [3. 快速开始](#quickstart)
- [4. 首位管理员初始化](#first-admin)
- [5. 核心概念与术语](#concepts)
- [6. 功能能力](#features)
- [7. OIDC 接入](#oidc)
- [8. 账号与数据治理](#accounts)
- [9. 工程架构](#architecture)
- [10. 配置参考](#configuration)
- [11. 生产部署与运维](#operations)
- [12. 安全](#security)
- [13. 升级、回退与恢复](#upgrade)
- [14. 开发与测试](#development)
- [15. 验收与容量](#verification)
- [16. FAQ 与故障排查](#faq)
- [17. 路线图](#roadmap)
- [18. 文档索引](#documents)
- [19. License 与致谢](#license)
- [20. 联系与支持](#support)

<a id="quickstart"></a>
## 3. 快速开始

### 3.1 前置条件与运行方式

| 运行方式 | 前置条件 | 数据库 |
| --- | --- | --- |
| Docker Compose（推荐） | 支持 Compose 的 Docker、持久卷、HTTPS 反代 | SQLite 或外部 MySQL 8.4 |
| Go 源码 | [go.mod](go.mod) 指定的 Go 工具链、Linux/macOS、可信 HTTPS 入口 | SQLite 或 MySQL 8.4 |
| 开发测试 | Go；界面构建另需 Node.js/npm；浏览器测试另需 Playwright 和 Chromium | 默认测试 SQLite，按配置测试真实 MySQL |

初次运行使用独立检出目录、独立 Compose 项目名和空数据卷。已有数据库应使用[升级流程](#upgrade)。

### 3.2 Docker Compose 快速启动（SQLite）

**第一步，准备配置与持久目录。**

~~~sh
git clone https://github.com/lushi78778/GinkgoID.git
cd GinkgoID
# 实际部署请选择已核对的发布版本。
umask 077
test -e .env || cp .env.example .env
~~~

编辑私有 `.env`，将 issuer 替换为自己可控制的固定 HTTPS 域名。首次快速验证可以先开启探针模式：

~~~dotenv
GINKGOID_ISSUER=https://id.example.org
GINKGOID_DB_DRIVER=sqlite
GINKGOID_SQLITE_PATH=/data/ginkgoid-v2.db
GINKGOID_LISTEN_ADDR=:8080
GINKGOID_HOST_PORT=8080
GINKGOID_CORE_WEB=false
GINKGOID_CORE_JOBS=off
~~~

Docker 镜像以 UID/GID `10001:10001` 运行。宿主机上的 Compose 需要读取 `.env` 来展开端口，容器进程也要能读取挂载的同一个文件。在未启用用户命名空间重映射的原生 Linux 上，可以让部署用户保有文件属主权限，授予容器运行组只读权限：

~~~sh
sudo chgrp 10001 .env
chmod 640 .env
~~~

也可由具备读取权限的运维进程运行 Compose，并使用容器运行用户拥有的 `0600` 文件。Rootless Docker 或用户命名空间重映射环境需按宿主机映射后的 UID/GID 设置权限。数据卷也必须可由容器运行用户写入。默认新命名卷从镜像预建的 `/data` 初始化。自建 bind mount 时需自行设置目录属主与权限。

**第二步，构建、初始化、诊断、启动。**

~~~sh
docker compose -p ginkgoid-v2 config --quiet
docker compose -p ginkgoid-v2 build ginkgoid
docker compose -p ginkgoid-v2 run --rm -T ginkgoid init
docker compose -p ginkgoid-v2 run --rm -T ginkgoid doctor
docker compose -p ginkgoid-v2 up -d ginkgoid
curl -fsS --retry 8 --retry-connrefused http://127.0.0.1:8080/readyz
~~~

`init` 只初始化空库并建立完整的编号迁移及站点身份。`doctor` 检查连接、实际结构、迁移状态和离线隔离状态。`serve` 拒绝自动迁移业务库。此时 `/livez`、`/readyz` 可用，启用 Web 才会提供账号页面。

**第三步，启用账号能力。**

确保 HTTPS 反代保留 Host 和可信来源，配置独立 MFA 密钥、邮箱 HMAC 密钥和 SMTP：

~~~dotenv
GINKGOID_CORE_WEB=true
GINKGOID_CORE_JOBS=cleanup-mail
GINKGOID_ALLOW_REGISTRATION=false
GINKGOID_MFA_KEY_B64=
GINKGOID_EMAIL_HMAC_KEY_B64=
GINKGOID_SMTP_ADDR=
GINKGOID_SMTP_USER=
GINKGOID_SMTP_FROM=
GINKGOID_SMTP_PASSWORD_B64=
~~~

其中空值必须替换为真实私有配置。密钥的生成和保管见[第 10 节](#configuration)。重建进程以读取新配置，并按[第 4 节](#first-admin)签发管理员引导票据。

~~~sh
docker compose -p ginkgoid-v2 up -d --no-deps --force-recreate ginkgoid
curl -fsS https://id.example.org/readyz
~~~

### 3.3 从 Go 源码运行

静态资源、内嵌公开文档及双引擎迁移文件随二进制构建。无需运行时 Node.js 服务。

~~~sh
mkdir -p ./bin
CGO_ENABLED=0 go build -trimpath -o ./bin/ginkgoid ./src/cmd/ginkgoid
dev_dir="$(mktemp -d)"
install -m 0600 .env.example "$dev_dir/config.env"
mkdir -m 0700 "$dev_dir/data"
# 编辑 config.env：显式选择 sqlite，将数据库路径设为上述 data 目录中的绝对路径。
# 调整 issuer、监听和所需开关，开发模式的浏览器仍使用可信 HTTPS。
export GINKGOID_CONFIG_FILE="$dev_dir/config.env"
./bin/ginkgoid init
./bin/ginkgoid doctor
./bin/ginkgoid serve
~~~

应用使用 `GINKGOID_CONFIG_FILE` 指定的文件。未指定则读取工作目录的 `.env`。所有子命令使用同一配置来识别站点和数据库。

### 3.4 使用 MySQL 8.4

从 v2.2.5 起最低要求为 MySQL 8.4，当前支持 8.4.x LTS 系列。其他主版本和 MariaDB 未纳入支持范围。准备专用的 `utf8mb4` 空库及应用账号，初始化和迁移所需的 DDL 权限应按实际库授予。实例必须可通过 TCP 访问，TLS 证书链与连接主机名必须匹配。

~~~dotenv
GINKGOID_DB_DRIVER=mysql
GINKGOID_MYSQL_DSN_FILE=/run/secrets/ginkgoid_mysql_dsn
GINKGOID_MYSQL_TLS_CA_FILE=/run/secrets/mysql_ca
~~~

选择 MySQL 时清除 SQLite 路径。DSN 文件仅包含一行实际连接串，例如 `appuser:<密码>@tcp(mysql.example.org:3306)/ginkgoid?tls=true`。私有 CA 使用独立 PEM 文件，公开可信 CA 可按部署情况省略 CA 项。程序会建立强制校验 TLS 的配置。

使用 MySQL 时，需要自行准备数据库服务。可在 `secrets/compose.mysql.yaml` 中增加两个只读文件挂载。私有 DSN 文件使用与 `.env` 相同的文件权限策略，并确保源文件已创建。仅使用系统信任的证书时，省略 CA 配置和挂载。Compose 按 `-f` 的顺序加载文件，挂载的相对路径以第一份配置所在目录为准。[Compose 配置合并规则](https://docs.docker.com/compose/how-tos/multiple-compose-files/merge/#merging-rules)

~~~yaml
services:
  ginkgoid:
    volumes:
      - type: bind
        source: ./secrets/mysql.dsn
        target: /run/secrets/ginkgoid_mysql_dsn
        read_only: true
        bind:
          create_host_path: false
      - type: bind
        source: ./secrets/mysql-ca.pem
        target: /run/secrets/mysql_ca
        read_only: true
        bind:
          create_host_path: false
~~~

统一使用同一组 `-f` 和项目名执行 `config --quiet`、`build`、`init`、`doctor` 和 `up`。例如空库初始化使用 `docker compose -p ginkgoid-v2 -f compose.yaml -f secrets/compose.mysql.yaml run --rm -T ginkgoid init`。本地覆盖文件与凭据放在 Git 忽略的 `secrets/` 目录。

### 3.5 配置启用顺序

| 阶段 | 必要条件 | 验收 |
| --- | --- | --- |
| 数据库与探针 | 选择引擎、固定 issuer、私有配置、空库 `init` | `doctor`、`/livez`、`/readyz` |
| Web 与后台任务 | `CORE_WEB=true`、`CORE_JOBS=cleanup` 或 `cleanup-mail`、独立密钥 | 账号页面、Cookie 和 HTTPS |
| 邮件与公开注册 | `cleanup-mail` 及有效 SMTP；按需 `ALLOW_REGISTRATION=true` | 邮件送达、验证码核销及注册 |
| OIDC | `CORE_OIDC=true`、Web、RSA 签名密钥 | Discovery 与 JWKS |
| 门户与审批 | `CORE_PORTAL=true`，实际启用 OIDC 后接入应用 | 草稿、TXT、审批、领取密钥 |
| 指标 | `GINKGOID_METRICS_ADDR=127.0.0.1:9090` | 回环 `/metrics` |

表中缩写均以 `GINKGOID_` 为实际配置名前缀。详细参数见[配置参考](#configuration)。

### 3.6 首次启动常见问题

- `config --quiet` 通过但程序拒绝读配置，检查普通文件类型、属主和权限。
- `init` 提示已存在结构时，使用 `migrate plan` 与 `doctor` 核对当前库，保留原数据。
- 探针返回 200 但首页 404，检查 Core Web 是否已启用。
- 反代返回 400 或登录循环，检查实际 issuer、Host、Secure Cookie、浏览器使用的 URL。
- MySQL 建连失败，检查私有网络、账号权限、CA 与证书主机名。
- 未收到邮件，检查 SMTP 与 `cleanup-mail`，并使用真实收件地址核验送达。

<a id="first-admin"></a>
## 4. 首位管理员初始化

### 4.1 流程概要与命令边界

~~~mermaid
flowchart TD
    A["init：建立空库"] --> B["停服后 bootstrap create"]
    B --> C["签发 30 分钟一次性引导票据"]
    C --> D["启动 OP，访问 /setup"]
    D --> E["验证本人的邮箱"]
    E --> F["设置本地密码并核销票据"]
    F --> G["登录并进入账户中心"]
    G --> H["按需登记 TOTP、恢复码、通行密钥"]
    G --> I["核对 /admin/users 与管理权限"]
~~~

`init` 建立库结构；`bootstrap create` 只在没有管理员时创建待设置账号并签发票据。票据补发由 `bootstrap reissue` 管理。管理员与普通个人账号使用统一登录流程，TOTP 和通行密钥可按需启用。管理操作仍校验正式会话、角色、策略和近期本地强认证。

### 4.2 创建待设置管理员与引导票据

在实际部署机进入 OP 的 Compose 目录，核对当前项目名、服务名、配置和持久卷。下例使用仓库默认的 `ginkgoid` 服务与示例项目名：

~~~sh
docker compose -p ginkgoid-v2 stop ginkgoid
docker compose -p ginkgoid-v2 run --rm -T --no-deps ginkgoid bootstrap create owner
docker compose -p ginkgoid-v2 up -d --no-deps ginkgoid
~~~

替换 `owner` 为管理员希望使用的用户名。输出是一张 30 分钟有效的引导票据，保留在私人终端或只允许运维人员读取的临时文件中。引导命令失败时也要恢复服务并定位失败原因。已有初始化的生产库直接执行上述引导步骤，无需再次 `init`。

原生程序使用同一子命令 `./bin/ginkgoid bootstrap create owner`，并保持线上服务与离线写命令互斥。

### 4.3 `/setup` 网页设置流程

1. 从实际 HTTPS issuer 打开 `/setup`，填入一次性引导票据、管理员自己的邮箱，发送验证码。
2. 保持同一个浏览器，在下一页输入相同票据、收到的 8 位邮件验证码及至少 12 个 Unicode 字符的新密码。
3. 校验成功后正式设置密码、邮箱和账号状态，消费引导票据。
4. 使用用户名或者已验证邮箱、刚设置的密码登录。进入 `/account`，核对角色以及管理员入口。

该流程依赖邮件投递；公开注册即使关闭，也可以初始化首位管理员。

### 4.4 动态验证码、恢复码与通行密钥

- 在 `/account` 的账号安全区自愿启用动态验证码，使用验证器扫描 OP 本地生成的二维码，或者手动配置基于时间的 6 位、30 秒周期验证码。
- 离线保存页面生成的恢复码，输入当前动态码及其中任意一枚确认启用。用于确认的恢复码随即失效。
- 在近期本地认证后添加 WebAuthn 通行密钥。设备需要支持相应认证器，浏览器来源必须与 issuer / RP ID 匹配。
- 个人账号可关闭 TOTP，须通过近期强认证并提交当前密码确认。启停、恢复与凭据变更按各自策略处理会话。

### 4.5 管理员入口核对

| 入口 | 用途 |
| --- | --- |
| `/account` | 确认账号信息、认证方式及管理入口 |
| `/admin/users` | 账号列表、账号策略和角色管理 |
| `/admin/apps` | 应用审批与接入管理 |
| `/admin/audit` | 最近的管理员及应用管理事件 |
| `/reauth` | 使用本地登录方式重新认证，刷新敏感操作窗口 |

### 4.6 票据过期、因素恢复与管理员交接

- **票据过期或遗失。** 待设置阶段停止 OP，使用同一数据库执行 `bootstrap reissue`，再恢复服务。旧票据被替换。已完成设置的管理员使用正常账号恢复流程。
- **忘记密码。** 从 `/forgot` 使用已验证邮箱完成验证码与新密码设置。验证码仅适用于申请时的浏览器、账号、邮箱绑定和安全版本。换绑后即使换回原地址也要重新申请。一次重置成功后，旧会话、旧授权和同一安全版本下其他重置码失效，系统排队发送恢复通知。已启用的 TOTP 仍按登录规则校验。
- **丢失动态码。** 密码首验后从验证页进入 `/recover`，使用未消费的恢复码确认恢复，清除旧认证器及设备通行密钥并重新登记。管理员与普通个人账号采用同一恢复流程。恢复中断后可用另一枚未使用的恢复码重新开始。
- **管理员交接。** 确认接任者为活跃、具有个人邮箱和本地密码的可编辑个人账号。接任者须先用本地密码（如启用动态码则完成二次验证）或通行密钥登录，并保持正式会话有效。在 `/admin/users` 提升接任者后，原会话立即失效。接任者重新登录并核实管理权限，再由其降级原管理员。每次角色变更都检查最后可用管理员条件。交接后检查会话和应用管理权。

| 常见问题 | 检查 |
| --- | --- |
| `/setup` 404 | Web 与邮件是否启用 |
| 票据无效 | 票据仍在有效期、尚未消费且指向同一数据库 |
| 验证码失效 | 同一浏览器、邮件地址和有效挑战，避免超过 10 分钟 |
| 管理操作要求再认证 | 重新完成 `/reauth`，在 5 分钟内操作 |
| 不能降级或停用管理员 | 需先确保至少有一名其他可用管理员 |

<a id="concepts"></a>
## 5. 核心概念与术语

| 概念 | 在 GinkgoID 中的含义 |
| --- | --- |
| OP（OpenID Provider） | 统一身份认证和 OIDC 授权服务，例如线上 GinkgoID。 |
| RP（Relying Party） | 信赖 OP 身份结果的接入网站，独立管理本站用户与会话。 |
| OAuth 2.0 / OIDC | OAuth 2.0 定义授权框架；OIDC 在此基础上加入身份验证与 ID Token。 |
| Issuer | 初始化时登记的签发方 HTTPS 地址，必须与 Discovery 和 ID Token 的 `iss` 一致。 |
| Subject（`sub`） | OP 签发的稳定不透明用户标识。使用 16 字节随机值，以无填充 Base64URL 表示。RP 使用 `(iss, sub)` 作为账号关联键。 |
| Client ID / Secret | 应用编号及后端认证密钥。Client ID 可用于公开授权请求，Secret 由 RP 后端保管。 |
| Redirect URI | RP 预先登记的完整登录回调地址，授权与换码逐字符匹配。退出回调单独登记。 |
| Authorization Code | 短期、一次性授权码，绑定客户端、回调和 PKCE。 |
| PKCE / S256 | RP 保存随机 verifier，授权时携带其 SHA-256 Base64URL challenge，换码时证明掌握 verifier。 |
| State | RP 为一次浏览器授权生成并保存的随机关联值，用于验证返回与请求对应。 |
| Nonce | RP 发起授权时生成的随机值，ID Token 需返回原 nonce 以绑定此次认证。 |
| ID Token | RS256 签名的身份断言，用于 RP 验证用户身份。 |
| Access Token | 短期不透明访问凭据，可用于 OP UserInfo 或获准内省。 |
| Refresh Token | 获准离线范围后的刷新凭据，每次使用轮换。 |
| JWKS / `kid` | OP 公布的验签公钥集合及密钥标识，RP 据此匹配签名密钥。 |
| UserInfo / Introspection / Revocation | 分别获取获准身份资料、查询本客户端 Access Token 状态、撤销授权族。 |
| 同意与授权修订 | 记录用户同意范围及全站、应用修订，用于决定何时可以复用、何时必须重新确认。 |
| 账号安全版本 | 账号安全状态的单调版本，旧会话与授权必须匹配当前版本才有效。 |
| 近期强认证 | 服务端检查过去 5 分钟内签发的已验证正式会话。密码流程、通行密钥或完成第二因素后的会话可满足此条件，各操作仍可要求当前密码等额外证明。 |
| 实例锁 | 保证同一数据库仅由一个 OP/离线写维护过程操作的互斥约束。 |
| 受限账号 | 锁定身份修改、第三方绑定、导出和注销等个人治理能力的账号。 |
| 共享账号 | 受限能力及唯一活动客户端白名单的演示账号；可通过离线登记创建无个人邮箱账号。 |
| 离线授权 | 经应用审批及用户显式同意的 `offline_access`，允许 OP 会话自然到期后继续刷新。 |
| 引导票据 / 恢复隔离 | 一次性管理员设置凭据；恢复历史快照时冻结旧状态并限定复核接口。 |

<a id="features"></a>
## 6. 功能能力

| 功能 | 当前行为 |
| --- | --- |
| OIDC / OAuth 2.0 | 机密客户端、Authorization Code、强制 S256、RS256、公开 Discovery / JWKS、`openid`、`profile`、获批 `offline_access`。 |
| 撤销、内省与联动退出 | 按授权族撤销、仅本客户端获准 Access Token 内省、RP-Initiated Logout 用户确认。 |
| 本地密码和邮箱 | 用户名/验证邮箱登录，Argon2id，邮件验证码注册、换绑和忘记密码。 |
| TOTP 动态码 | 自愿启用的第二因素，可登记、关闭及恢复，已启用时密码等登录流程按要求验证。 |
| WebAuthn 通行密钥 | 设备认证器登记、独立登录、查看与移除。 |
| 恢复码 | 一次性离线恢复凭据，使用后失效；恢复过程替换旧因素并约束会话。 |
| 会话与安全版本 | 浏览器绑定、首验凭据、正式会话、近期再认证、安全状态变化撤销旧版本。 |
| 账号策略 | 普通个人账号、受限个人账号、共享账号、管理员角色与最后可用管理员保护。 |
| 共享演示账号 | 唯一允许的活动 RP、来源预算、8 小时最长会话、身份资料与个人治理受限。 |
| 开发者门户 | 草稿、送审、退回及修改、DNS TXT 验证、批准后领密。 |
| 客户端管理 | 暂停、恢复、删除、修改回调、应用修订发布、常规轮换及泄露轮换。 |
| 上游 OAuth | GitHub、Gitee 分别启用，已有绑定直接登录，独立注册与站内主动绑定/解绑。 |
| 管理后台及审计 | 账号及应用管理、角色与策略变更、近期管理事件查询、受控账号 CSV。 |
| 个人资料治理 | 个人 ZIP 导出、15 天注销冷静期、主动撤销、到期匿名化和去关联处置事实。 |

当前协议边界集中于服务端 OIDC 网站集成。Discovery 公布当前实现的能力，未实现的协议和平台能力列于[7.6](#protocol-endpoints)与[路线图](#roadmap)。

<a id="oidc"></a>
## 7. OIDC 接入

### 7.1 启用服务与签名密钥

在完成站点初始化与 Web 登录后，将 `GINKGOID_CORE_OIDC=true` 写入配置，提供至少 2048 位 RSA PKCS#8 PEM 私钥的标准 Base64 编码（`GINKGOID_SIGNING_KEY_B64`）。私钥与邮箱、MFA 密钥独立保管。启用 `GINKGOID_CORE_PORTAL=true` 以提供申请和管理能力。

~~~sh
curl -fsS https://id.example.org/.well-known/openid-configuration
curl -fsS https://id.example.org/jwks.json
~~~

RP 配置固定可信的 issuer，服务发现成功后核对实际端点、算法以及客户端认证方式。

### 7.2 应用草稿、DNS 证明与审批

已验证邮箱的个人账号通过 `/developer` 创建草稿，可修改或撤回。每项应用登记独立域名，隐私链接、登录回调和退出回调全部采用 HTTPS，主机与登记域名完全一致，无端口、用户信息及片段。回调不能预置 OIDC 保留参数。

| 字段 | 示例 |
| --- | --- |
| 应用名称 | 示例应用 |
| 精确域名 | `app.example.org` |
| 隐私链接 | `https://app.example.org/privacy` |
| 登录回调 | `https://app.example.org/callback` |
| 退出回调 | `https://app.example.org/signed-out` |
| 离线刷新 / 内省 | 各自按实际需求申请 |

提交草稿后依据页面提供的证明添加 TXT：

~~~text
记录名：_ginkgoid.app.example.org
记录值：ginkgoid=<页面生成的一次性证明>
~~~

~~~sh
dig +short TXT _ginkgoid.app.example.org
~~~

DNS 证明有效 24 小时，修改并重提后同步更新记录。未验证的草稿不保留域名资源。验证并送审后管理员通过 `/admin/apps` 审核，管理员可审核本人申请，审计中记录自审原因。批准后申请人在门户领取 Client Secret，密钥通过当前 POST 响应展示一次。将它写入 RP 的后端私有配置，按页面状态核对应用已启用。

个人门户每账号最多保留 10 条待处理申请（草稿、待 DNS 验证、待审核），有效应用与待处理申请合计最多 50 条，暂停及待领取密钥的应用仍占用额度。删除、拒绝、退回或撤回的申请释放额度，历史记录按处置规则保留。退回或撤回后重新保存或提交需重新核对两项额度。站点自有应用属于管理域，不计入登记人的个人门户配额。 管理员与开发者应用列表每页 30 条，可按应用名称、域名或客户端编号的字面子串检索，并按状态筛选。名称区分大小写，域名和编号按小写检索。管理列表待审核申请优先；普通开发者的尚未送审草稿继续只对本人可见。分页保留检索条件，完成写操作后返回默认列表。创建频率仍受每账号 10 分钟窗口最多 10 次成功创建的限制。

### 7.3 授权码流程时序

~~~mermaid
sequenceDiagram
    participant B as 用户浏览器
    participant R as RP 后端
    participant O as GinkgoID OP
    R->>O: GET Discovery 与 JWKS
    B->>R: 登录
    R->>R: 生成 state、nonce、verifier
    R-->>B: 303 至 /authorize
    B->>O: 客户端、回调、范围、S256 challenge
    O->>O: 校验客户端与 OP 会话，按需登录和同意
    O-->>B: 303 到登记的 RP 回调
    B->>R: code、state、iss
    R->>R: 核对并消费 state、核对 iss
    R->>O: POST /token，Basic、code、verifier
    O-->>R: ID Token 与 Access Token
    R->>R: 核验 RS256 签名、iss/aud/exp/nonce
    R->>O: 按需 GET /userinfo
    O-->>R: sub 与获准资料
    R-->>B: 建立 RP 本地会话
~~~

1. RP 后端生成独立随机 `state`、`nonce` 和 `code_verifier`，随自己的浏览器会话保存。使用 verifier 的 SHA-256 无填充 Base64URL 作为 challenge。
2. 浏览器发出授权请求，参数包含 `response_type=code`、`client_id`、`redirect_uri`、`scope`、`state`、`nonce`、`code_challenge`、`code_challenge_method=S256`。可按需加入 `prompt`、`max_age`。
3. 首次授权显示同意页。符合复用条件时自动回跳。收到回调后 RP 一次性消费 state，校验回调 `iss`，在后端将原 verifier 与授权码提交 `/token`。
4. 使用 HTTP Basic 提交客户端名和密钥，`Content-Type: application/x-www-form-urlencoded`，以 `grant_type=authorization_code` 换码。
5. 验证 ID Token 签名及 issuer、audience、过期时间、签发时间、nonce，使用 `max_age` 时核验 `auth_time`。需要 UserInfo 时以 Bearer Token 请求并核对 `sub`。
6. 最终使用 `(iss, sub)` 映射业务用户并建立 RP 自身的安全会话。

### 7.4 同意复用与静默续接

**首次授权后**，只要 OP 会话有效、账号安全版本匹配、客户端可用、全站和应用授权修订一致、请求范围为已同意范围的子集，就可以复用在线同意。个人账号按账号和客户端记录同意；共享账号仅复用当前 OP 会话的同意。

| 请求或事件 | 行为 |
| --- | --- |
| 省略 `prompt`，同意覆盖当前范围 | 直接签发新的短期授权码 |
| `prompt=none` | 无交互返回授权码，缺少登录或同意时返回协议错误 |
| `prompt=login` / `max_age` 超过期限 | 重新认证 |
| `prompt=consent`、范围扩大 | 重新显示同意 |
| 请求 `offline_access` | 需要显式同意，离线授权范围不进入静默复用缓存 |
| 撤回授权、应用暂停或修订推进 | 清理相应同意、待办流程、旧码及派生授权，后续按新状态处理 |

更细的参数与返回码见[开发者接入指南](docs/GinkgoID-开发者接入指南.md)。

### 7.5 RP 退出

RP 先销毁本站会话。需要联动 OP 时，导航至 Discovery 的 `end_session_endpoint`，带当前 OP 会话对应且仍有效的 `id_token_hint`、精确登记的 `post_logout_redirect_uri` 和由 RP 保存的一次性退出 `state`。确认表单绑定本页提示、退出地址和 `state`。用户提交后，OP 在同一事务中核对当前登记地址、会话及授权族状态，撤销当前浏览器相关会话与派生授权，RP 核对退出 state。其他浏览器以及其他网站的本地会话仍按各自生命周期管理。

<a id="protocol-endpoints"></a>
### 7.6 协议端点与兼容性

| HTTP 端点 | 方法 | 协议角色 |
| --- | --- | --- |
| `/.well-known/openid-configuration` | GET | OIDC 元数据 |
| `/jwks.json` | GET | RS256 验签公钥 |
| `/authorize` | GET | 授权码流程入口 |
| `/token` | POST | 换码与刷新，`client_secret_basic` |
| `/userinfo` | GET 或空请求体 POST | Bearer Access Token，`sub`、获准的 `preferred_username` |
| `/revoke` | POST | RFC 7009 风格令牌撤销，限制客户端归属 |
| `/introspect` | POST | 获批客户端内省自己的 Access Token |
| `/end-session` | GET（随后确认 POST） | RP 发起退出 |

当前 `response_type=code`，`response_mode=query`，`client_secret_basic`、`S256` 和 `RS256`。公有 SPA / 移动端应通过 RP 后端接入。现有实现未提供 SAML、LDAP、SCIM、动态客户端注册、客户端凭据授权、设备码、公开客户端或 OIDC Back-Channel Logout。个人邮箱留在 OP，不提供 `email` / `email_verified` scope。完整合规测试或第三方 OIDC 认证状态以实际取得的证据为准。

### 7.7 令牌有效期及离线授权

| 对象 | 有效期或条件 |
| --- | --- |
| 授权码 | 60 秒、一次兑换；还需满足授权状态和绑定条件。 |
| ID Token | 5 分钟，签名身份结果，RP 校验全部所需声明。 |
| Access Token | 最长 10 分钟，不透明凭据，活跃状态受账号和授权约束。 |
| Refresh Token | 单枚最长 30 天，获批的离线授权族总期限最长 90 天。 |
| Discovery / JWKS | HTTP 缓存 300 秒。 |

刷新采用单一后继轮换，RP 应串行刷新并原子保存新凭据。重用已消费的授权码或刷新令牌会撤销对应授权族。换码结果未知时重新发起授权，刷新错误应清理失效凭据，避免盲目重放。普通授权依赖现有 OP 会话；离线授权可跨会话自然到期，但主动退出当前浏览器、撤回、账号安全变更或应用处置可以提前终止它。

| 操作 | 影响范围 | 保留内容 |
| --- | --- | --- |
| 同意页拒绝 | 结束本次待办，不签码 | 其他授权族和原有同意 |
| RP 调用 `/revoke` 或已消费凭据重放 | 结束该凭据所在的授权族，包括已轮换的后继 | 其他授权族、账号的在线同意和 OP 会话 |
| 账号中心撤回 | 本人对指定客户端的在线同意、待办、未消费码和全部授权族 | 其他客户端及 OP 会话 |
| 主动退出 | 当前浏览器历次会话及在线、离线授权族，共享账号在这些会话下的同意 | 其他浏览器和个人账号已记住的在线同意 |
| 全站授权修订前进 | 旧修订的同意和授权失效，下次需重新同意 | 有效的 OP 登录会话 |

刷新响应的 `expires_in` 会随授权族剩余时间缩短。客户端应以实际返回值为准。到期判定独立于后台清理，库里尚未删除的记录也可能已经失效。

### 7.8 Demo RP 与共享账号演示

[Demo RP](https://demo.sso.xray.top/) 是独立部署的示例网站。OP 中需要建立对应客户端并在 RP 使用新凭据。普通应用由个人账号持有、管理员审批。已有共享账号可由管理员改绑唯一活动 Client ID。首次创建共享账号走下方站点自有应用流程，不能将普通账号改成共享账号。

站点拥有自己的 Demo 域名，且仅有一名可用管理员时，可在停服、备份、独占访问数据库条件下使用以下 `site-app` 命令：

~~~sh
ginkgoid site-app prepare owner 'Demo' demo.example.org \
  https://demo.example.org/terms \
  https://demo.example.org/callback \
  https://demo.example.org/
~~~

按输出添加 DNS TXT 后执行 `site-app activate owner <应用编号> demo`，通过标准输入交付演示密码，密钥输出写入权限受控文件。`prepare` 输出应用编号及 TXT 名和值，`activate` 输出演示用户名与客户端密钥。仅在自行核实的站点自有域名场景下可附加 `--confirm-domain-owned` 并记录原因。该操作同时启用站点自有应用与无个人邮箱的共享账号。应用管理权随当前管理员角色，登记人保留为历史事实。

站点自有应用维护同样要求停服、备份、独占实例锁和唯一可用管理员。使用 `ginkgoid site-app rotate-password owner demo` 从标准输入传入新密码，不将密码写入命令行或日志。轮换保留主体和指定 RP，立即使旧登录与授权失效。永久退役使用 `ginkgoid site-app retire owner demo --confirm-retire`，移除密码及白名单，保留停用主体、用户名和审计，不能重新启用。临时停用请在用户管理页操作。两项命令均不轮换 RP 密钥。

共享账号启用前实测允许的 Demo RP 和另一活动客户端的拒绝路径。应用暂停则停止为共享账号签发新的会话，对应既有授权失效。

### 7.9 上游登录（GitHub / Gitee）

OP 可作为两家平台的 OAuth 客户端。每家分别在平台创建应用，使用同一 OP issuer 配置回调：

| 平台 | 回调地址示例 | 配置键 |
| --- | --- | --- |
| GitHub | `https://id.example.org/auth/github/callback` | `GINKGOID_GITHUB_CLIENT_ID`、`GINKGOID_GITHUB_CLIENT_SECRET` |
| Gitee | `https://id.example.org/auth/gitee/callback` | `GINKGOID_GITEE_CLIENT_ID`、`GINKGOID_GITEE_CLIENT_SECRET` |

一组 ID 与 Secret 同时配置才启用对应平台。登录、注册与绑定各有独立发起路径；GitHub/Gitee 账号已在 OP 绑定后，从登录入口完成授权回调可直接建立适用的登录凭据，已启用 TOTP 的账号继续第二因素。尚未绑定时通过提示选择注册或已有账号绑定。注册仍需本站验证邮箱、设定本地密码并同意规则；邮箱相同不会自动合并身份。绑定需从账户中心通过近期本地认证发起，回调后确认本站密码。解绑后发送安全通知并按当前安全版本续签当前会话。

实际配置需核对平台应用后台的回调、原凭据及 HTTPS 来源，完成真实账号授权、首次注册、绑定、解绑、再次登录及 TOTP 验收。[GitHub OAuth 文档](https://docs.github.com/zh/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps) · [Gitee OAuth 文档](https://gitee.com/api/v5/oauth_doc)。

### 7.10 常见接入错误

| 错误或现象 | 检查 |
| --- | --- |
| Discovery 404 | OIDC 开关、签名材料与 Web 状态 |
| 授权请求 400 | 客户端状态、完整回调、S256、必需参数、重复及不支持的参数 |
| `login_required` / `consent_required` | `prompt=none` 的前置条件，视情况重新发起交互流程 |
| `invalid_client` | 后端 Basic 认证、轮换后密钥及所用环境 |
| `invalid_request` | 核对令牌表单的必填项、重复字段、内容类型及参数位置。换码结果不明时勿重试旧码。 |
| `invalid_grant` | 授权码时间、是否已消费、回调与 verifier、刷新重放 |
| ID Token 验签失败 | 正确 issuer 和算法、JWKS 缓存及 `kid` |
| 429 / 503 | 遵守 `Retry-After`，核对限流及 OP 就绪状态 |

进一步的字段、请求示例、退出和联调清单见 [GinkgoID 开发者接入指南](docs/GinkgoID-开发者接入指南.md)，站内可访问 `/developers`。

<a id="accounts"></a>
## 8. 账号与数据治理

### 8.1 站点入口与账号中心

未登录的 `/` 提供首页、登录及按配置显示的注册和 Demo 入口。已有正式会话的用户访问首页或登录入口会进入账号中心。`/developers` 提供公开接入说明；`/terms`、`/privacy` 提供当前内嵌规则和适用站点披露。

| 页面 | 职责 |
| --- | --- |
| `/account` | 账号信息、安全因素、第三方关联、已授权应用及退出 |
| `/account/privacy` | 个人资料导出、注销申请 |
| `/reauth` | 本地再认证 |
| `/forgot` | 邮箱找回密码 |
| `/developer` | 应用申请、领密、维护 |
| `/admin/users` | 脱敏账号列表及管理动作 |
| `/admin/apps` | 应用审批与客户端管理 |
| `/admin/audit` | 近期管理事件 |
| `/closure` | 用注销票据核对期限和撤销 |

### 8.2 账号安全与授权管理

个人账号可换绑邮箱、修改密码、启停 TOTP、登记与移除通行密钥以及绑定/解绑已启用的上游平台。部分操作要求 5 分钟内本地强认证以及密码、验证码或确认项。

通过正式会话修改密码、换绑邮箱、启停动态码、移除通行密钥或解绑第三方登录，成功后当前浏览器会收到新会话。变更和续签在同一事务提交，旧会话、其他设备会话及原有 OP 授权失效。新增通行密钥保留当前会话。忘记密码和使用恢复码重设验证器需要重新登录，重新登记期间的恢复凭据只能用于设置验证器。

主动绑定成功后保持当前登录。用户可在「已授权站点」按应用撤回授权，受限个人账号也保留这一权利；共享账号按专用策略处理。

### 8.3 用户、客户端与审计

管理员查看用户、审计及全站应用前须完成本站验证。仅上游登录的会话请先进入 `/reauth`。本站密码、通行密钥、上游登录后完成本站 TOTP 均可形成已验证会话，交接同样按此核对。管理写入仍要求五分钟内的强认证。导出配额按生成尝试扣减，打包失败也计入每十分钟三次的额度。

管理员通过 `/admin/users` 分页查看必要的脱敏资料，以主体标识、当前修订号和明确操作进行停用、启用、撤销凭据、切换策略及角色提升/降级。角色变化和最后管理员判断在事务内处理。普通个人账号可按站点公开注册流程建立；管理员管理端通过角色和策略管理现有账号。

`/admin/apps` 负责批准、退回或拒绝申请及后续客户端管理。普通应用由所有者领取和轮换密钥。站点自有应用由当前管理员管理密钥。常规换密保留当前用户授权，泄露处置换密并撤销授权。回调变动、说明修订、暂停及删除均触发相应旧凭据处置。`/admin/audit` 展示近期管理事件。

### 8.4 受限账号、共享账号与管理员

| 策略 | 账号使用范围 |
| --- | --- |
| 普通个人 | 个人认证和数据治理；可以申请应用，经同意访问活动客户端。 |
| 受限个人 | 身份修改、外部绑定、个人导出/注销等能力受限，仍可查看及撤回授权。 |
| 共享 | 仅指定的一个活动 RP；身份编辑、持有应用、第三方绑定、个人导出/注销和新增认证因素受限制。 |
| 管理员 | 活跃的可编辑个人账号、邮箱及本地密码，具备管理角色。管理员按普通个人认证流程登录，高敏操作重新核验角色和近期强认证。 |

共享账号走来源维度预算与进程哈希并发上限，不使用共享的个人账号登录预算。停止使用或暂停绑定应用时，服务端阻止继续登录及授权。个人账号和共享账号不能互转，已有邮箱的历史共享账号也遵守此限制。通过 `site-app` 创建独立演示账号。在账号管理中更换指定 RP 会撤销旧会话和授权，更换时请先核实新 RP 能够接收该共享主体。升级前若有共享账号已转回个人模式，应隔离站点并核验身份及绑定，重置已公开的密码、撤销旧会话后再开放访问。

处于动态码恢复中的账号不能接任管理员。最后可用管理员不可停用、降级或申请注销。管理员自助注销前，另一名可用管理员必须具有当前安全版本下有效的本地验证会话。

网页管理员操作由 `Operator.ManageUser` 统一处理。每次写入都核对操作者的浏览器会话、近期认证、管理资格及目标账号的安全版本。交接分两次操作，先提升接任者，待其重新登录后再降级原管理员。每一步单独提交角色、会话失效、双方通知与操作审计。旧页面重复提交时，请先刷新核对结果。离线 `site-app` 仍要求实例锁和唯一可用管理员。

### 8.5 数据导出

个人账号从 `/account/privacy` 发起资料 ZIP 下载。内容来自显式白名单查询，包括账号与邮箱、认证方式状态、第三方绑定平台、协议记录、应用、同意及处置记录。敏感凭据本身不导出。管理员可从 `/admin/users` 下载受控的账号 CSV。

导出读取一致快照，限制未压缩数据总量为 8 MiB。最多同时处理两份，同一账号最多一份，生成和发送分别限时 15 秒与 1 分钟。发送前重新核对权限和近期认证并提交生成审计，发送后记录交付结果。

### 8.6 注销申请、15 天冷静期与匿名化

~~~mermaid
stateDiagram-v2
    [*] --> Active
    Active --> Closing: 申请注销，立即限制登录和撤销凭据
    Closing --> Active: 15 天内持专用票据取消
    Closing --> Anonymized: 到期后台处置
    Anonymized --> [*]
~~~

用户需要先处理仍持有的活动应用及待办接入申请。申请成功后进入 15 天冷静期，普通登录和既有凭据随账号状态失效。专用撤销票据可在期限内核对或撤销申请，不具备登录权限。到期后后台分批处理，清除账号身份资料、密码、绑定、认证材料、协议记录和授权，匿名化主体、释放原用户名，保留去关联的必要处置事实。

### 8.7 数据保留与处置事实

业务库持久化当前账号、授权、管理员操作、隐私事件及通知待办。验证码、安全预算、会话凭据与临时授权按各自时间窗口清理。授权到期后按批清理令牌，清空后再删除授权。未到期令牌族保留旧令牌摘要以识别重放。运行和网络日志、只读备份按实际部署与适用保留要求管理。历史快照恢复依靠隔离与冻结复核，避免在缺失后续注销、改密或交接信息时直接恢复旧账号能力。

站点的具体个人信息处理方式和披露由[个人信息处理规则](docs/GinkgoID-个人信息处理规则.md)及运营配置提供。

<a id="architecture"></a>
## 9. 工程架构

### 9.1 运行结构

~~~mermaid
flowchart LR
    B["用户浏览器"] --> E["HTTPS 反向代理"]
    R["RP 后端"] --> E
    subgraph OP["单进程 GinkgoID OP"]
      C["cmd/ginkgoid：配置、HTTP、实例锁"]
      L["入口限流、并发控制"]
      H["authweb：HTTP 与页面"]
      I["identity：认证、账号、门户、治理"]
      P["provider：OIDC 授权和令牌"]
      K["oidc：签名、JWKS、PKCE"]
      J["后台清理与通知"]
      S["storage：双引擎事务、迁移"]
      C --> L --> H
      C --> J
      H --> I
      H --> P --> K
      I --> S
      P --> S
      J --> I
    end
    E --> C
    S --> D[("SQLite / MySQL 8.4")]
    I --> M["SMTP / DNS / GitHub / Gitee"]
    C --> Metrics["回环指标"]
~~~

### 9.2 单 Go 进程模型

`cmd/ginkgoid` 是装配层。运行时先解析私有配置、打开数据库、取得实例锁、检查迁移与结构，再装配探针和按需启用的账号 Web、OIDC、入口限流、指标与后台任务。HTTP 进程的并发槽位为 64，后台任务每 30 秒运行一轮，清理和通知具备单轮工作量与时间边界。

业务入口 `authweb` 负责请求地址、方法、来源、CSRF、Cookie、表单与协议响应；`identity` 管理账号域；`provider` 管理 OP 授权及令牌域；`storage` 负责关系库访问、事务及结构契约。通过 `oidc`、`mailer`、`upstream` 共用具体协议原语、SMTP 和上游 OAuth 适配器。

启动时，`identity.LoadSite` 从实例记录读取并校验一次 issuer。HTTP Host、同源检查、OIDC 发现文档、通行密钥和第三方回调都由同一站点地址派生。例如 `https://id.example.org:8443` 的 WebAuthn RP ID 是 `id.example.org`，浏览器来源和第三方回调仍保留端口。

`authweb.IsMachinePath` 用于协议分派、入口限流分类和 429 响应选择。`IsMetadataPath` 只匹配发现文档和 JWKS。这两个端点无需访问业务数据，授权、换码和用户资料仍经过实例锁检查。离线恢复复核使用独立的最小路径白名单，新增网页不会自动开放给复核进程。

### 9.3 存储引擎选择

| 项目 | SQLite | MySQL 8.4 |
| --- | --- | --- |
| 典型部署 | 本地持久卷，单机自托管 | 独立数据库，可在私有网络部署 |
| 驱动 | `modernc.org/sqlite`，纯 Go | `go-sql-driver/mysql` |
| 写入 | WAL、`synchronous=FULL`、单写连接、`BEGIN IMMEDIATE` | Read Committed 写事务、显式行锁 |
| 读取 | 独立 `query_only` 读池，最多 4 个连接 | 有界连接池，快照读取使用 Repeatable Read 只读事务 |
| 连接池 | 写 1，读 4 | 最多 8 个连接，最多 4 个空闲连接 |
| 互斥 | 与 SQLite 文件同路径的 `.lock` 文件，`flock` | 数据库名派生的 MySQL 命名锁，绑定专用连接 |
| 迁移 | SQL 与迁移记录按事务维护 | DDL 隐式提交，记录未完成迁移并拒绝自动接管 |
| 数据目录 | DB/WAL/SHM/锁文件共同持久化 | 专用 `utf8mb4` 库，严格 SQL 模式、UTC、TLS |

共享业务不变量在两种真实引擎中验证，连接与锁实现由存储层封装。生产选择取决于磁盘、网络、维护与故障恢复条件。

### 9.4 工程目录

~~~text
GinkgoID/
├── src/
│   ├── cmd/ginkgoid/        # HTTP 服务、装配、探针、运维 CLI
│   ├── internal/
│   │   ├── authweb/         # HTTP 页面、会话、协议入口
│   │   ├── identity/        # 账号认证、应用管理和治理业务
│   │   ├── provider/        # OIDC 同意、码、令牌族
│   │   ├── storage/         # 双数据库、事务、锁与迁移
│   │   ├── config/          # 配置解析与校验
│   │   ├── oidc/            # 签名、验签公钥和协议基础逻辑
│   │   ├── upstream/        # GitHub / Gitee OAuth HTTP 适配
│   │   ├── mailer/          # SMTP
│   │   ├── model/           # 公共校验、协议与页面辅助类型
│   │   ├── view/            # 页面共用渲染辅助
│   │   └── version/         # 程序版本
│   ├── migrations/
│   │   ├── sqlite.sql       # SQLite 0001–0017
│   │   └── mysql.sql        # MySQL 0001–0017
│   └── web/                 # 内嵌 HTML、CSS、JavaScript、Logo
├── docs/                    # 指南、协议、隐私规则、变更记录
│   ├── internal/docgen/     # 文档生成器
│   └── generated/           # 随程序内嵌的生成 HTML
├── test/
│   ├── architecture/        # 依赖方向与 HTTP 层数据库调用约束
│   ├── browser/             # Chromium / Playwright 脚本
│   └── ops/                 # Linux 部署、慢盘和 SQLite 回退
├── .github/                 # CI 与贡献模板
├── .env.example             # 公开模板（无实际凭据）
├── go.mod / go.sum          # Go 工具链与依赖
├── Dockerfile / compose.yaml
├── Makefile
├── CONTRIBUTING.md
└── README.md
~~~

包级测试按 Go 通用布局与源文件同目录，浏览器和部署演练统一在 `test/`。更详细的修改入口见下表。

| 目录 | 典型职责与阅读起点 |
| --- | --- |
| [src/cmd/ginkgoid](src/cmd/ginkgoid) | `main.go` 分派命令，`core.go`/`core_web.go` 装配服务，`storage.go`/`offline.go` 管理命令，`core_jobs.go` 后台任务。 |
| [authweb](src/internal/authweb) | `handler.go` 装配和入口分流，`browser.go` 浏览器请求校验，`routes.go` 路径分派，`render.go` 响应与模板。账号、登录、协议和门户的具体入口见下表。 |
| [identity](src/internal/identity) | `login.go`/`password.go` 认证，`mfa.go`/`passkeys.go` 因素，`registration.go`/`password_reset.go` 邮箱流程，`challenge_mail.go` 邮件投递，`operator.go` 正式会话与管理鉴权，`management.go`/`portal.go` 账号和应用，`governance.go` 注销。 |
| [provider](src/internal/provider) | `grants.go` 授权状态，`decision.go` 确认与签码，`consents.go` 在线同意，`tokens.go` 换码/刷新/撤销，`revision.go` 授权修订，`logout.go` 退出确认与会话清理。 |
| [storage](src/internal/storage) | `sqlite.go`/`mysql.go` 引擎实现，`storage.go` 事务，`lock.go` 实例锁，`migrate.go` 与 `contract.go` 迁移/结构，`snapshot.go` 备份恢复。 |
| [src/web](src/web) | `core*.html` 模板、`core*.css`/`core*.js`、`passkeys.js` 与公共静态资源。 |
| [docs](docs) | 文档源码、公开内容生成器和生成 HTML。 |
| [test](test) | 独立浏览器、架构和运维验收。 |

#### 浏览器与协议请求如何分派

| 要修改的行为 | 先看哪些文件 | 需要保留的约束 |
| --- | --- | --- |
| 站点与入口 | `handler.go`、`machine.go` | 先检查 Host 和路径编码，再分流已启用的机器端点。机器端点使用协议响应，不写浏览器 Cookie。 |
| 浏览器表单 | `browser.go`、`routes.go` | 表单提交统一核对来源、媒体类型、大小、重复字段和 CSRF，通过后才进入各业务处理器。会话与浏览器通过 `identity.Operator` 一起传递，权限在业务层复核。 |
| 密码、动态码、通行密钥 | `login.go`、`account.go`、`recovery.go` | 首验、正式登录、凭据变更分别处理。正式登录可继续未完成的授权，凭据变更只续签当前浏览器并返回账号页。 |
| 注册、改绑与上游登录 | `registration.go`、`email.go`、`external.go` | 注册和密码找回使用不同的用途密钥及挑战 Cookie。邮件发送失败时不替换原 Cookie。上游回调另行核对发起意图。 |
| OIDC 与管理 | `portal.go`、`machine.go`、`management.go`、`privacy.go` | 浏览器授权与机器协议分开处理。管理权限、撤权和注销条件以提交时的业务状态为准。 |
| 页面与文档 | `render.go`、`documents.go` | 按页面生成错误响应和内容安全策略。重定向、下载或 JSON 已写出后不再渲染模板。 |

### 9.5 启动入口与版本边界

`serve` 通过 `cmd/ginkgoid` 装配服务。`GINKGOID_DB_DRIVER` 必须明确设为 `sqlite` 或 `mysql`，缺失或无效时启动报错。数据库初始化只接受空库。已初始化的实例按编号迁移升级，结构检查与恢复步骤见[第 13 节](#upgrade)。

### 9.6 关键业务链路

`authweb` 把表单和 Cookie 转成交给业务层的参数。涉及账号权限的页面先由 `identity` 校验操作者。需要同一请求内状态一致的列表使用 `storage.WithReadTx` 提供的只读快照。后续写请求必须在自己的事务中重新鉴权，不能沿用列表页的权限判断。

OIDC 授权通过 `identity.Operator.Session` 读取正式会话的用户和认证时间。首验会话不能用于授权。`provider` 统一判断是否需要再次登录，在签码或创建待办前持锁复核，并在换码时组装 ID Token 声明。`authweb` 负责跳转和响应，刷新令牌时不补发 ID Token。

| 链路 | 实现层 | 一致性约束 |
| --- | --- | --- |
| 验证邮件 | `authweb` → `identity/challenge_mail.go` → `mailer` | 先提交预算和挑战，再发信。注册和重置密码分别计数。网页仅在投递成功后更新挑战句柄，占位挑战的提示只发给邮箱。上游注册还要复核父流程的期限和修订。 |
| 登录 | `authweb/login.go → identity/login.go → storage` | 来源与账号预算独立提交；密码计算在写锁外；发会话时重查账号、密码版本和共享客户端。 |
| MFA / 会话 | `identity/mfa.go`、`passkeys.go`、`account.go` | 首验凭据与正式会话区分，浏览器、安全版本及因素重放约束。 |
| 账号与隐私页 | `authweb/account.go`、`privacy.go` → `identity/overview.go` | 每次请求在一个只读快照内校验正式会话、账号策略并读取所需资料。授权清单由 `provider.Applications` 在同一事务读取。受限个人账号仍能撤回授权，共享账号不查询个人授权。 |
| 授权 | `authweb/portal.go → provider/grants.go/decision.go/consents.go` | 有效确认页由单条只读查询生成。用户提交或失效待办需要结束时，先锁账号、再锁客户端，重查绑定、策略、修订与期限。 |
| 令牌兑换 | `authweb/machine.go → provider/tokens.go` | 账号与客户端锁顺序一致，已消费码/刷新令牌重放终止授权族。仅首次换码在提交后按该授权族的受众、主体、认证时间和 nonce 签发 ID Token。 |
| 注册与初始化 | `identity/registration.go`、`external_signup.go`、`account.go`、`users.go` | 网页注册在同一事务核销邮箱证明、建号并记录两份协议版本，第三方注册还需绑定上游身份。管理员引导、个人注册与站点共享账号共用主体分配，只有主体冲突才重试。 |
| 应用与账号管理 | `authweb/management.go` → `identity/operator.go`、`portal.go`、`management.go`、`roles.go` | 开发者应用、管理员应用、用户和审计列表分别在单个只读快照内鉴权和取数。写操作按管理锁、操作者账号锁的顺序复核会话、角色和操作条件。 |
| 注销与通知 | `identity/governance.go`、`maintenance.go`、`core_jobs.go` | 冻结账号、处置事实、通知待办共用事务，SMTP 网络调用在事务外。 |
| 迁移与恢复 | `cmd/ginkgoid/storage.go`、`offline.go`、`storage/migrate.go` | 唯一实例、迁移校验和、结构契约和恢复隔离。 |

账号页、隐私页和管理列表按请求读取快照。若管理员在读取期间修改策略，本次展示只反映快照建立时的状态。后续请求重新校验安全版本，旧会话失效。快照结束后才渲染模板，页面展示不授予后续操作权限。注销提交仍在管理锁内复核接任资格及应用处置条件。

`identity.Operator` 只传递浏览器与会话凭据。授权开始时由 `Operator.Session` 一次读取正式会话的账号编号和认证时间，`provider.Start` 判断是否需要重认证。进入写事务后按当前时间复核会话、策略、修订和正数 `max_age`。对于 `prompt=login` 和 `max_age=0`，浏览器必须提交不同的新凭据才能恢复流程。`prompt=none` 缺少合格会话时返回 `login_required`，不会打开登录页。

打开授权确认页时，查询按一次性句柄定位待办，并检查浏览器、会话和登记回调。正常查看不持有写锁，不签码、不记同意。若锁外发现待办失效，进入写事务重新判断，仍需拒绝时只结束一次。回调地址含大小写在内必须逐字相同，不能依赖数据库排序规则。撤回请求先用只读查询定位本人，再在账号锁内复核正式会话和撤权资格。

### 9.7 数据组织与并发

| 数据域 | 主要表 |
| --- | --- |
| 实例与结构 | `instance_meta`、`schema_migrations`、`offline_guards` |
| 身份与角色 | `users`、`user_emails`、`user_passwords`、`user_roles` |
| 账号策略 | `account_policies`、`account_allowed_clients` |
| 认证与会话 | `login_credentials`、`login_totp`、`login_passkeys`、`login_recovery_codes` |
| 临时挑战、安全额度 | `email_challenges`、`security_budgets`、`passkey_challenges`、`bootstrap_tokens` |
| 上游登录 | `external_links`、`external_flows`、`unlink_notices` |
| OIDC | `clients`、`op_clients`、`op_grants`、`op_tokens`、`op_consents` |
| 接入与管理 | `portal_apps`、`site_owned_apps`、`management_events` |
| 个人数据治理 | `signup_agreements`、`closures`、`privacy_events`、`privacy_outbox`、`security_notices` |

多步写入通过 `Store.WithTx` 统一提交。可整体重试的 MySQL 死锁或锁等待超时使用有界 `RetryTx`，网络调用及不可重复的外部副作用留在事务之外。SQL 使用绑定参数与明确排序、到期窗口和批量限制。业务变更应同步验证 SQLite 和 MySQL 的受影响行数、唯一约束、并发及事务回滚。

[过期清理](src/internal/identity/cleanup.go)从读池按到期时间选取每张表的候选主键，关闭游标后再执行有界条件删除。每批每表最多删除 128 行（函数上限 256），查询多读一个主键来判断是否还有候选，不做全表计数。有积压才继续，每轮最多四批，同一表合计最多删除 512 行。每批核对实例锁并沿用本轮截止时间。清理开始满三秒后不再调度额外批次，已开始的批次仍受整轮超时约束。到期时间相同的记录无需规定先后顺序。安全预算按 `(bucket, key_digest, window_start)` 整组匹配，每批一次删除，并再次核对 `window_end`。不同表独立提交，本轮中断后下轮继续清理。清理延迟不改变凭据或预算的过期判定。

启用后台任务后，每轮先处理最多 8 条到期注销申请，再将超过 120 秒仍未写回交付结果的导出审计标为 `unknown`，最多 128 条。更新时重查原状态，保留已确认的交付结果。完成过期清理后，`cleanup-mail` 模式再处理注销、账号安全和解绑三个通知队列。每轮三类各取最多一条，轮换起始队列，减少 SMTP 慢响应对末尾队列的影响。任务共享 15 秒上下文，调度间隔 30 秒，单实例串行运行。

通知发送前先记录下次可领取时间，失败后从 60 秒开始退避，最长一小时。注销与账号安全通知有过期时间，解绑通知最多尝试 24 次。SMTP 接收后进程若在删除队列记录前退出，收件人可能收到重复提醒。请结合通知错误计数与队列积压排查，勿在日志记录收件地址或邮件正文。

### 9.8 迁移文件与启动结构检查

每个引擎维护一个 SQL 文件，[SQLite](src/migrations/sqlite.sql) 与 [MySQL](src/migrations/mysql.sql) 均按标题分段，从 `0001` 至 `0017`。`schema_migrations` 记录迁移编号、引擎、名称、校验和、状态与时间。启动校验 issuer、实例标识、迁移一致性及实际结构契约；未知版本、校验和变化、未完成迁移或模型不匹配阻止继续启动。

新增结构时追加两个引擎对应的迁移，并更新 [contract.go](src/internal/storage/contract.go) 及有关测试。已经发布的迁移保持字节一致，`migrate plan` 只做规划检查，`migrate apply` 持有独占锁执行待应用迁移。实际操作见[升级与恢复](#upgrade)。



<a id="configuration"></a>
## 10. 配置参考

### 10.1 配置来源、优先级与文件

程序入口读取进程环境中的 `GINKGOID_CONFIG_FILE` 以选择配置文件。未设置时使用工作目录的 `.env`。其余应用参数从该文件解析，文件中的值是实际配置。Compose 使用宿主机 `.env` 中的 `GINKGOID_HOST_PORT` 展开主机端口，并把同一文件只读挂入容器 `/run/ginkgoid/config.env`。覆盖容器内某个应用环境变量不能替代修改实际配置文件。

[.env.example](.env.example) 给出部署参数。显式填写数据库驱动与对应路径。配置中密码、密钥和用户资料使用受控私有文件，避免运行时打印整个环境或未脱敏的 Compose 展开结果。

### 10.2 核心配置与功能开关

| 配置名 | 默认或要求 | 职责 |
| --- | --- | --- |
| `GINKGOID_ISSUER` | 必填，固定 HTTPS | 站点标识、回调、WebAuthn 与签发方 |
| `GINKGOID_DB_DRIVER` | 必填 | `sqlite` 或 `mysql` |
| `GINKGOID_SQLITE_PATH` | SQLite 必填 | 绝对文件路径 |
| `GINKGOID_MYSQL_DSN_FILE` | MySQL 必填 | 私有单行 DSN 的绝对路径 |
| `GINKGOID_MYSQL_TLS_CA_FILE` | 私有 CA 所需 | PEM CA 文件绝对路径 |
| `GINKGOID_LISTEN_ADDR` | `:8080` | OP HTTP 监听 |
| `GINKGOID_HOST_PORT` | Compose `8080` | 宿主机回环公布的端口 |
| `GINKGOID_TRUSTED_PROXY_CIDRS` | 空 | 接受 `X-Real-IP` 的反代来源网段 |
| `GINKGOID_METRICS_ADDR` | 空（关闭） | 独立回环监听，例如 `127.0.0.1:9090` |
| `GINKGOID_RATE_LIMIT` | `on` | 全站入口限流，支持 `off` |
| `GINKGOID_CORE_WEB` | `false` | 启用账号与页面功能 |
| `GINKGOID_CORE_JOBS` | `off` | `off` / `cleanup` / `cleanup-mail` |
| `GINKGOID_ALLOW_REGISTRATION` | `false` | 开放账号自助注册 |
| `GINKGOID_CORE_OIDC` | `false` | 装配签名、协议端点及授权业务 |
| `GINKGOID_CORE_PORTAL` | `false` | 开放开发者门户 |
| `GINKGOID_DEMO_URL` | 空 | 首页可选 Demo HTTPS 地址 |

Web 开启后至少启用清理任务，并提供独立的 MFA 和邮件 HMAC 密钥。需要注册、初始化管理员、忘记密码、更换邮箱及安全通知时配置 `cleanup-mail` 和可用 SMTP。开放门户后还应启用 OIDC 完整服务。

### 10.3 密钥材料

| 配置名 | 格式 | 用途 |
| --- | --- | --- |
| `GINKGOID_MFA_KEY_B64` | 32 随机字节的标准 Base64 | TOTP 验证器密钥保护 |
| `GINKGOID_NEXT_MFA_KEY_B64` | 32 随机字节的标准 Base64 | 离线动态码密钥轮换 |
| `GINKGOID_EMAIL_HMAC_KEY_B64` | 至少 32 随机字节的标准 Base64 | 邮件验证码、Web 安全上下文 |
| `GINKGOID_SIGNING_KEY_B64` | 至少 2048 位 RSA PKCS#8 PEM 的标准 Base64 | RS256 签发 |
| `GINKGOID_JWKS_EXTRA_PEMS_B64` | 各 SPKI 公钥 PEM 的标准 Base64，逗号分隔 | 预发布与过渡验签公钥 |
| `GINKGOID_BACKUP_KEY_B64` | 独立 32 随机字节的标准 Base64 | 加密逻辑备份 |

首次部署可用 `openssl rand -base64 32` 分别生成 MFA、邮件 HMAC 和备份密钥，使用不同的随机值填入私有配置。签名私钥生成示例：

~~~sh
umask 077
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out signing-key.pem
openssl base64 -A -in signing-key.pem -out signing-key.b64
~~~

`signing-key.b64` 是填入对应配置的值。两个文件均含私钥材料，应保存在受控私有位置。现有实例升级时沿用原材料，只有显式密钥轮换操作才替换。Base64 只是编码，配置仍需要访问控制。

### 10.4 SMTP 与第三方 OAuth

| 配置名 | 职责 |
| --- | --- |
| `GINKGOID_SMTP_ADDR` | SMTP 服务地址及端口 |
| `GINKGOID_SMTP_USER` | SMTP 用户 |
| `GINKGOID_SMTP_FROM` | 发送邮件的地址 |
| `GINKGOID_SMTP_PASSWORD_B64` | SMTP 密码的标准 Base64 |
| `GINKGOID_GITHUB_CLIENT_ID` / `GINKGOID_GITHUB_CLIENT_SECRET` | GitHub OAuth 应用凭据 |
| `GINKGOID_GITEE_CLIENT_ID` / `GINKGOID_GITEE_CLIENT_SECRET` | Gitee OAuth 应用凭据 |

邮件任务直接使用上述 SMTP 参数。上游登录每家配置一整组有效凭据，详见[上游登录](#oidc)。

### 10.5 公开站点信息与授权修订

| 配置名 | 对外展示或约束 |
| --- | --- |
| `GINKGOID_ICP_RECORD_NUMBER` | ICP 备案号 |
| `GINKGOID_PSB_RECORD_NUMBER` | 公安备案号 |
| `GINKGOID_PRIVACY_CONTROLLER_NAME` | 运营者/个人信息处理者 |
| `GINKGOID_PRIVACY_CONTACT_EMAIL` | 联系邮箱 |
| `GINKGOID_LEGAL_EFFECTIVE_DATE` | 公开规则生效日期（YYYY-MM-DD） |
| `GINKGOID_PRIVACY_STORAGE` | 站点数据存储地域等披露 |
| `GINKGOID_PRIVACY_MAIL_DELIVERY` | 邮件服务处理范围披露 |
| `GINKGOID_PRIVACY_DISTRIBUTION` | 分发等相关披露 |
| `GINKGOID_OIDC_AUTHORIZATION_REVISION` | 全站 OIDC 授权修订正整数，首次默认 `1` |

站点真实备案信息和运营披露须由维护者根据实际站点核实并配置。在已有域名上换版时原样保留相应配置。源码的两份公开规则各自利用 Markdown 修订日期生成版本常量，软件标签、授权修订和法律文本修订分别维护。

### 10.6 环境变量总表

<details>
<summary>展开配置键</summary>

实际应用配置在文件中读取。以下是服务配置项，以及 Compose 使用的宿主机端口参数。

| 类别 | 配置键 |
| --- | --- |
| 地址 | `GINKGOID_ISSUER`、`GINKGOID_DEMO_URL`、`GINKGOID_HOST_PORT`、`GINKGOID_LISTEN_ADDR`、`GINKGOID_TRUSTED_PROXY_CIDRS` |
| 数据库 | `GINKGOID_DB_DRIVER`、`GINKGOID_SQLITE_PATH`、`GINKGOID_MYSQL_DSN_FILE`、`GINKGOID_MYSQL_TLS_CA_FILE` |
| 核心功能 | `GINKGOID_CORE_WEB`、`GINKGOID_CORE_OIDC`、`GINKGOID_CORE_PORTAL`、`GINKGOID_CORE_JOBS`、`GINKGOID_ALLOW_REGISTRATION` |
| 运维 | `GINKGOID_RATE_LIMIT`、`GINKGOID_METRICS_ADDR`、`GINKGOID_OIDC_AUTHORIZATION_REVISION` |
| 密钥 | `GINKGOID_MFA_KEY_B64`、`GINKGOID_NEXT_MFA_KEY_B64`、`GINKGOID_BACKUP_KEY_B64`、`GINKGOID_EMAIL_HMAC_KEY_B64`、`GINKGOID_SIGNING_KEY_B64`、`GINKGOID_JWKS_EXTRA_PEMS_B64` |
| SMTP | `GINKGOID_SMTP_ADDR`、`GINKGOID_SMTP_USER`、`GINKGOID_SMTP_FROM`、`GINKGOID_SMTP_PASSWORD_B64` |
| OAuth 上游 | `GINKGOID_GITHUB_CLIENT_ID`、`GINKGOID_GITHUB_CLIENT_SECRET`、`GINKGOID_GITEE_CLIENT_ID`、`GINKGOID_GITEE_CLIENT_SECRET` |
| 备案与披露 | `GINKGOID_ICP_RECORD_NUMBER`、`GINKGOID_PSB_RECORD_NUMBER`、`GINKGOID_PRIVACY_CONTROLLER_NAME`、`GINKGOID_PRIVACY_CONTACT_EMAIL`、`GINKGOID_LEGAL_EFFECTIVE_DATE`、`GINKGOID_PRIVACY_STORAGE`、`GINKGOID_PRIVACY_MAIL_DELIVERY`、`GINKGOID_PRIVACY_DISTRIBUTION` |

配置文件选择器 `GINKGOID_CONFIG_FILE` 来自进程环境。测试专用变量见[开发与测试](#development)，它们无需写入生产站点配置。

</details>

### 10.7 文件权限与诊断

`config.ReadFile` 要求配置是普通文件，其他用户不得访问，组权限最多只读。常用模式 `0600`/`0640`。数据库、DSN、备份及密钥文件同样需要受控读取权限。敏感材料禁止进 Git、镜像层、公共日志、PR 及测试记录。

`doctor` 可只读地核对数据库连接、引擎、迁移记录、结构、站点身份和离线隔离。实际 Web/OIDC/邮件装配校验需通过启动和功能烟测。不要把诊断成功等同于邮件已送达或第三方 OAuth 已完成真实授权。

<a id="operations"></a>
## 11. 生产部署与运维

### 11.1 部署模型

站点使用一个持有实例锁的活跃 OP，数据库、配置、签名材料和邮件凭据持久保存。Compose 默认只发布宿主机回环 `127.0.0.1:8080`，容器以非 root UID 10001 运行，文件系统只读、去除容器能力、限制进程与内存。SQLite 数据写入 `/data` 持久卷。隐私治理和主体生成由服务通过所选数据库处理。

### 11.2 HTTPS 反向代理

以 Nginx 为例，在实际域名的 HTTPS server 中转发请求：

~~~nginx
# server 段内使用真实域名和有效 TLS 证书。
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
}
~~~

OP 校验的发行方与原始 Host 必须一致。反代负责终止 TLS、覆盖客户端传入的 `X-Real-IP`，如有多层可信代理，应在最前边界解析真实来源，再将其传入 OP。`GINKGOID_TRUSTED_PROXY_CIDRS` 只填 OP 实际看到且受控的上级代理 IP/网段。容器内看到的来源可能是宿主机桥接地址，需要根据实际连接检查。

访问日志使用 `$uri` 记录路径，避免默认记录包含授权码、state 或退出 hint 的完整请求行。Linux 上确认反代有合理的连接、请求体、超时和日志轮转设置，并保留应用安全响应头。服务内置分类入口限流和 429 HTML/JSON 响应，反代无需旧版 Nginx 分流文件。已有前置限流时可按实际全站策略选择是否关闭内置入口桶；领域安全预算仍由 OP 独立执行。

### 11.3 生产材料管理

| 材料 | 保管方式 |
| --- | --- |
| 固定 issuer 与配置 | 受控部署目录，记录当前版本与站点名 |
| SQLite 数据目录 / MySQL 库 | 持久化、限制访问、独占写入及一致备份 |
| 签名密钥和验签公钥 | 私有备份，独立轮换计划，公网 JWKS 仅发布公钥 |
| MFA / 邮件 HMAC / 备份密钥 | 每类独立随机材料，记录引用与对应快照 |
| SMTP、GitHub、Gitee 凭据 | 私有配置，部署环境单独管理 |
| 运营者、备案、个人信息披露 | 以核实的站点公开信息配置，换版核对展示 |

修改配置后用原项目名及原持久卷重建 OP 容器，例如 `docker compose -p ginkgoid-v2 up -d --no-deps --force-recreate ginkgoid`。新容器重新加载只读配置挂载。

### 11.4 健康检查、诊断与指标

| 检测 | 含义 |
| --- | --- |
| `/livez` | 进程 HTTP 存活，不访问业务数据库。 |
| `/readyz` | 实例锁与数据库连通性。可写模式还检查定期写探针与拥塞状态。 |
| `healthcheck` | CLI 请求回环的 `/readyz`，根据监听端口确定地址。 |
| `doctor` | 数据库与迁移结构诊断、站点匹配、处置待办及隔离。 |
| `/metrics` | 仅绑定回环 IP 的独立监听器，采集请求、限流、拥塞、池等待、WAL 与后台错误。 |

指标地址直接访问配置的回环监听器（容器网络命名空间内的回环与宿主机回环不同），对外反向代理无需发布该端口。

| 指标 | 诊断 |
| --- | --- |
| `ginkgoid_http_requests_total`、`ginkgoid_http_active` | 总请求、当前并发 |
| `ginkgoid_http_rejected_total`、`ginkgoid_http_limited_total`、`ginkgoid_http_errors_total` | 过载拒绝、限流、服务端错误 |
| `ginkgoid_db_in_use`、`ginkgoid_db_wait_total`、`ginkgoid_db_wait_seconds_total` | 连接使用量和等待 |
| `ginkgoid_wal_bytes` | SQLite WAL 大小 |
| `ginkgoid_write_probe_errors_total` | 写探针失败或超时 |
| `ginkgoid_cleanup_errors_total`、`ginkgoid_notification_errors_total` | 清理和通知错误 |
| `ginkgoid_hash_active`、`ginkgoid_hash_waiting` | Web 正在计算、等待散列的请求数。关闭 Web 时不输出散列指标。 |
| `ginkgoid_hash_wait_total`、`ginkgoid_hash_wait_seconds_total` | 入队次数、已结束的等待累计秒数（含超时、取消）。 |
| `ginkgoid_hash_queue_full_total`、`ginkgoid_hash_timeouts_total`、`ginkgoid_hash_canceled_total` | 队列已满、等待许可超时、取得许可前后发现请求已取消的次数。 |
| `ginkgoid_cleanup_passes_total`、`ginkgoid_cleanup_seconds_total` | 已执行的清理批次数（含失败）、清理阶段累计秒数（含锁核对）。 |
| `ginkgoid_cleanup_backlog` | 最近成功批次仍有候选时为 1，未观察到或尚未运行时为 0。连续多轮为 1 时结合最近成功时间、错误数、删除速度和连接等待排查。 |
| `ginkgoid_cleanup_rows_total` | 本进程已确认删除的过期或重试耗尽记录数，包含中途失败前已提交的批次。 |
| `ginkgoid_cleanup_last_success_timestamp_seconds` | 最近一次成功完成过期清理的轮次开始时间（Unix 秒）。关闭任务或尚未成功时为 0。 |
| `ginkgoid_privacy_job_errors_total` | 注销处置或导出审计核对返回错误的轮次。 |
| `ginkgoid_closures_due` | 冷静期已结束、仍待处置的注销申请数。与 `doctor` 共用查询，查询失败时两项积压指标均不输出。 |
| `ginkgoid_privacy_outbox_due` | 已到投递时间、尚未过期且仍有关联邮箱的隐私通知数，查询成功时暴露。 |

内存计数随服务重启重新计算，若需要形成长期历史，由实际部署使用监控采集与留存系统。

### 11.5 故障定位与上线清单

当出现故障时，依次核对入口 HTTPS、OP 容器/进程、存活和就绪、数据库与实例锁、功能开关、业务状态。慢磁盘和数据库断连会体现在就绪、连接等待和后台任务中。就绪失败应先摘流定位，不要在连接故障时循环初始化或迁移数据库。

上线前至少确认：

- [ ] 使用经过核对的程序标签或镜像摘要，同一实例的配置、数据库、issuer 和原有密钥均正确。
- [ ] 已备份且核对完整性、迁移计划、回退条件及可用性。
- [ ] 外部 HTTPS 证书、页脚版本、备案、首页、账号、协议及开发者页面正确。
- [ ] 探针健康、指标仅在受控回环监听、访问日志脱敏。
- [ ] 真实收件邮箱确认邮件验证码可达。
- [ ] 实际启用的本地密码、TOTP、通行密钥、GitHub/Gitee 和 OIDC 核心路径逐项验收。
- [ ] 首次授权、静默续接、撤权与旧令牌失效、账号和应用策略拒绝路径符合预期。
- [ ] 将站点部署证据与软件版本验收证据分开记录。

<a id="security"></a>
## 12. 安全

### 12.1 安全模型与信任边界

OP 负责验证用户身份、账号及授权状态；浏览器在可信 HTTPS 与 OP/RP 之间交互；RP 后端持有自己的 Client Secret，核对 OP 身份结果及保护本站会话。反向代理、数据库、系统管理员、SMTP 和上游 OAuth 平台是实际部署的独立信任边界。授权给一个 RP 后由 RP 独立管理其取得的资料及本站访问。

### 12.2 传输、Cookie 与请求校验

- 使用稳定 HTTPS issuer 和原始 Host 校验；生产只从实际可信代理读取所声明的来源。
- 会话 Cookie 使用 `__Host-` 前缀、`Secure`、`HttpOnly`、`SameSite=Lax` 和根路径，浏览器绑定值独立于会话凭据。
- 表单 POST 检查准确 Origin 与 CSRF；表单签名关联浏览器、会话、操作路径及相应流程。OIDC 机器端点以相应客户端或 Bearer 身份认证保护。
- 限制请求大小、查询和表单参数形态，严格检查重复参数、回调地址和不支持字段。页面使用 CSP、HSTS、禁止嵌框、Referrer Policy 与 no-store 等安全响应头。
- 密码经 HTTPS 加密传输，在 OP 服务端验证并执行 Argon2id 散列。日志、URL 查询串、前端存储以及 RP 页面不承载密码和其他明文凭据。

### 12.3 会话、密码与认证器

密码散列采用 Argon2id PHC 编码，默认 64 MiB 内存、3 次迭代、单线程、16 字节随机盐和 32 字节摘要。同时最多两个哈希计算进入 OP 的密码计算器，并在数据库写事务之外计算。真实和虚拟摘要、设密与校验共用 20 个等待位置。队列已满即拒绝，入队后最多等一秒。页面返回 HTTP 503 和 `Retry-After: 1`，账号或来源限流继续返回 429。拒绝不会退还已用的登录预算，请避免自动重试。取消等待会释放队列位置；已开始的计算持有许可直到结束。新设密码至少 12 个 Unicode 码点，最大 1024 字节，禁止无效 UTF-8 与 NUL。

| 对象或行为 | 当前约束 |
| --- | --- |
| 个人正式会话 | 默认最长 30 天；状态、安全版本或主动处置可提前使其失效 |
| 共享账号会话 | 最长 8 小时，绑定唯一活动客户端 |
| 需要 MFA 的首验 | 10 分钟短期凭据，尚未取得正式业务会话 |
| 邮件验证码 | 8 位、最长 10 分钟，绑定用途与浏览器流程，连续尝试受限 |
| TOTP 与恢复码 | TOTP 第二因素、已用时间步防重放，密钥加密保存，恢复码一次性 |
| 通行密钥 | WebAuthn 公钥凭据、正确 issuer/RP ID、一次性挑战及认证器状态校验 |
| 近期强认证 | 5 分钟内签发的已验证正式会话，部分操作另需当前密码或邮件验证码。动态码设置、停用和通行密钥增删会在锁定账号后重新核对时效 |

邮箱验证、找回密码和第三方授权使用分离的目的上下文、有限时间和失败预算。管理员须保持活跃个人账号、已验证邮箱、本地密码和管理角色，可按需启用 TOTP 和通行密钥。仅通过上游登录建立的会话需先完成本地再认证，才能执行要求近期强认证的操作。上游登录后完成本站 TOTP 的会话会升级为已验证正式会话。

### 12.4 令牌、授权修订与撤权

ID Token 使用 RS256 签发。JWKS 可以同时发布新旧公钥。Access/Refresh Token 使用不透明随机串，数据库中使用摘要作为查找凭据。业务授权在账号状态、安全版本、客户端状态和全站及应用授权修订的共同约束下生效。

换码和刷新先按摘要定位，再依次锁定账号、客户端和授权族。MySQL 对账号和客户端持共享锁，对授权族持排他锁。同一用户在同一客户端的不同授权族可以并行换码或刷新，修改账号或客户端仍须等待。SQLite 依靠写事务串行化。离线令牌对通过一条 INSERT 同时写入。持锁后重读当前状态，复核安全版本、授权修订和逐字匹配的回调地址。授权码先确认客户端归属再处理已消费码的重放，首次换码需要原精确回调和 S256 verifier。刷新令牌使用单一后继轮换；同族重放撤销。客户端密钥变化由客户端锁保护；常规轮换与泄露轮换分别确定授权处置。

用户撤回应用授权会同时处理可复用同意、待办、旧码及在线/离线派生授权。应用说明实质变动发布应用修订，OP 全站授权变动推进全站授权修订。两者独立于公开协议文本的修订日期。旧 ID Token 本身为已签名的短期身份结果，RP 应结合独立的会话生命周期和实际 OP 凭据状态处理授权变化。

### 12.5 入口限流与过载

2.1.1 起默认启用进程内分级入口令牌桶，按 IPv4 或 IPv6 `/64` 归一化来源，并在业务并发槽位及数据库访问之前分类限流。

| 入口类 | 每秒补充 | 突发额度 |
| --- | ---: | ---: |
| 静态资源 | 30 | 90 |
| 协议机器端点（Discovery/JWKS、Token、UserInfo 等） | 30 | 60 |
| 普通页面 GET/HEAD | 15 | 45 |
| 其他写操作 | 10 | 30 |

入口桶最多 8192 个条目并定期回收。超额按端点与 Accept 返回统一 HTML/JSON 429 与 `Retry-After: 3`。进程并发过载返回 503。登录、邮件、验证码、操作等领域仍有持久化安全预算及哈希并发上限。共享账号的密码尝试使用来源预算，避免多个陌生浏览器耗尽同一公开账号的个人预算。

### 12.6 审计、隐私事件及已知边界

管理事件和隐私处置事实持久化，相关安全通知通过队列有界重试。后台任务按批清理过期挑战、凭据和预算。备份解密、恢复隔离、密钥材料及主管理员资格纳入离线维护条件。管理审计的可见范围以当前实现为准。

应重点考虑 OP 自身可用性、宿主机及账号凭据泄露、客户端密钥保管、RP 本地会话与已取得数据、配置变动和数据库恢复等边界。OP 当前采用单活跃部署、既有 RP 会话由各自管理、历史快照存在时间差，容量与可用性取决于实际部署验证。漏洞反馈按[联系与支持](#support)及[贡献指南](CONTRIBUTING.md)的私密沟通方式处理。

<a id="upgrade"></a>
## 13. 升级、回退与恢复

### 13.1 先检查版本、备份与回退条件

1. 确认正在升级的发行版本、目标版本、引擎、issuer、物理数据目录或数据库名、密钥引用。
2. 停流并停止所有业务写入与后台任务，保留可重新部署的原镜像或二进制。
3. 生成一致备份。SQLite 复制完整数据目录，包括存在的 WAL/SHM；MySQL 使用专用库的一致备份，维护恢复所需密钥与配置。
4. 如使用 `backup`，保管独立的加密备份和对应密钥，校验备份可在隔离库解读。
5. 核对候选版迁移计划并记载回退条件，在独立副本演练带写入场景后再迁移现有库。

### 13.2 迁移与诊断命令

| CLI | 职责 |
| --- | --- |
| `init` | 空库基线初始化并执行完整迁移 |
| `migrate plan` | 只读列出当前版本、待执行迁移、阻断项和实例信息 |
| `migrate apply` | 独占实例锁应用已确认的迁移 |
| `doctor` | 只读核对引擎、版本、校验和、结构、issuer 和隔离状态 |

未知版本、迁移校验和不符、部分 DDL 失败、未经复核的恢复库均需保持隔离，先核对事实记录和结构状态。已发行迁移保持原 SQL 字节，运维不能只改版本号来强行接管。

### 13.3 同库程序升级示例

下例使用本仓库 Compose 默认服务名。原来的启动、停止、维护和候选版命令都需使用同一实际配置与库。

~~~sh
docker compose -p ginkgoid-v2 stop ginkgoid
# 在此备份数据、配置、密钥引用与原镜像，再准备经过核验的候选镜像。
docker compose -p ginkgoid-v2 run --rm -T --no-deps ginkgoid migrate plan
# 如果计划列出待执行迁移且备份已核验，执行下一条。
docker compose -p ginkgoid-v2 run --rm -T --no-deps ginkgoid migrate apply
docker compose -p ginkgoid-v2 run --rm -T --no-deps ginkgoid doctor
docker compose -p ginkgoid-v2 up -d --force-recreate --no-deps ginkgoid
~~~

候选库结构已相同时可以省略 `migrate apply`。原生二进制采用同名子命令与同一 `GINKGOID_CONFIG_FILE`。启动后复核健康、公钥、业务功能及授权变更再放流。

### 13.4 版本间迁移说明

| 区间 | 结构变化与关键动作 |
| --- | --- |
| `v2.0.0-rc.1` → `v2.0.0` | 结构 13 不变。核对原站点、密钥、实际 Web、邮件和协议。 |
| `v2.0.3` → `v2.0.4` | 13 → 15。在线同意和站点自有应用新增独立表，保留原客户端与账号。首次访问重新同意。 |
| `v2.0.4` → `v2.0.5` | 15 → 16。新增全站及 RP 说明修订，原有同意、旧码及在线、离线令牌失效，账号及有效 OP 会话继续按新策略校验。 |
| `v2.0.5` → `v2.1.x` | 本地当前 2.1.x 仍为结构 16；需核对认证方式、上游入口、管理流程和公开规则变化。 |
| `v2.3.0` → `v2.3.1` | 结构保持 17，配置及密钥不变。可停服后换回 v2.3.0，启动前按同库流程核对 doctor。 |
| `v2.2.10` → `v2.3.0` | 16 → 17。新增历史身份复核记录；升级前冻结账号保持原状。停写并保存引擎级备份，执行迁移和 doctor；升级前尚未消费的密码重置验证码需重新发送。旧程序无法接管结构 17。 |
| `v2.2.9` → `v2.2.10` | 双库结构保持 16，无新增配置；按既有备份与程序回退流程操作。历史申请继续保留，个人门户额度按实际待办和有效应用计算。 |
| `v2.2.8` → `v2.2.9` | 双库结构保持 16。先用 doctor 核对令牌级联外键，另存引擎级备份。回退程序不会恢复退役凭据或撤销已完成的策略变更。 |
| `v2.2.7` → `v2.2.8` | 双库结构保持 16，配置和依赖不变。模板与静态资源随程序升级或回退，如反向代理缓存了静态文件，需同步刷新。核对登录、注册、通行密钥与应用申请页面。 |
| `v2.2.6` → `v2.2.7` | 结构仍为 16，无新增配置。升级后核对最近清理时间、待投递数量和任务失败计数。回退到 v2.2.6 时同步调整新增指标的告警规则。 |
| `v2.2.5` → `v2.2.6` | 两库结构仍为 16。无新增配置和迁移，沿用原数据库和密钥。升级后核对管理员列表、验证邮件、强制重新登录和静默授权。 |
| `v2.2.4` → `v2.2.5` | 结构仍为 16。**MySQL 8.0 不再通过启动检查**。先备份，在隔离环境验证升级到 8.4 LTS，使用原程序核对 `doctor` 和登录后再换程序。可在 8.4 上回退到 v2.2.4，勿用旧数据库进程直接打开升级后的数据目录。SQLite 无此步骤。 |
| `v2.2.3` → `v2.2.4` | 继续使用结构版本 16，按同结构流程换版。核对授权确认、撤回和清理任务，尤其是回调路径大小写与登记值一致。 |
| `v2.2.2` → `v2.2.3` | 数据库结构仍为 16。没有新增配置、迁移或公开入口变更。按同结构流程换版，重点检查站点地址、账号页、授权撤回和第三方回调。 |
| `v2.2.1` → `v2.2.2` | 结构仍为 16。网页、CLI、配置和 OIDC 端点沿用现有入口，按同结构升级与回退。历史交接和恢复表保留在存储契约中，注销清理仍处理历史记录。 |
| `v2.2.0` → `v2.2.1` | 结构仍为 16。核对历史共享账号及 RP 范围。升级或回退后请重新申请密码重置验证码，跨版本签发的重置码不能通用。管理员交接前后接任者各需完成一次本地登录。 |
| `v2.1.x` → `v2.2.0` | 结构仍为 16。升级前备份并运行 `migrate plan` 核对数据库，明确设置数据库驱动，将旧书签和旧 CLI 运维脚本改用当前入口。 |

具体版本历程见 [CHANGELOG](docs/CHANGELOG.md)。同结构不意味着所有业务行为和凭据语义均可回退，需验证旧版诊断及必要业务路径。

### 13.5 程序回退

先摘流、停止候选版，保留故障现场。使用候选前的程序对当前库离线执行 `doctor`，并在独立副本实测兼容基础及写入行为。通过后用原版本接管当前库与密钥。旧运行状态或旧快照可能含安全回退风险，处理数据结构变化见下节。

<a id="sqlite-rollback"></a>
### 13.6 SQLite 跨结构回退

1. **停流并停写。** 停止 OP、后台任务和离线写命令，记录原程序、issuer、配置、密钥引用和数据库目录。备份主文件及随库存在的 WAL/SHM 等完整目录。
2. **副本验证。** 校验备份完整性，用支持现有结构的 SQLite 工具执行 `PRAGMA integrity_check`（`ok`）及 `PRAGMA foreign_key_check`（空结果）。在独立候选库执行迁移、诊断和真实业务写入用例。
3. **尚未放流且未发生业务写入。** 可在新目录还原升级前完整备份，由旧二进制 `doctor` 通过后接管。保留故障后的现有库作为事实记录。
4. **已经放流或发生写入。** 旧快照可能缺失会话撤销、账号改密、角色、客户端和同意变更。使用隔离恢复并复核，保持现有现场备份。任何历史数据副本都须核对旧凭据是否可能重新满足校验。
5. **结构不匹配时保持隔离。** 2.0.3 拒绝结构 15，2.0.4 拒绝结构 16，2.2.10 拒绝结构 17。不要手工删迁移记录、覆盖正在使用的库、混合不同快照的 WAL 或以旧版强接新结构。

真实回退演练入口 `bash test/ops/sqlite-rollback.sh`，使用本地 `v2.0.3`、`v2.0.4` 标签构建旧版二进制和临时测试库。v2.3.0 的 16 → 17 跨结构回退可运行 `bash test/ops/sqlite-rollback.sh --include-2210`，需要本地 `v2.2.10` 标签。

### 13.7 加密逻辑备份与隔离恢复

备份及恢复命令使用独占实例锁，目标为同引擎、原 issuer 的独立空库。准备 `GINKGOID_BACKUP_KEY_B64`，保留动态码密钥引用。容器执行时将备份输出/输入目录显式挂载，使文件离开临时容器后仍持久保存。

~~~sh
# 在停止服务的源实例上备份。
ginkgoid backup /private/backup/ginkgoid.snapshot
# 使用隔离环境中已初始化的空库及其配置执行下列命令。
ginkgoid recover plan /private/backup/ginkgoid.snapshot
# 核对计划，将输出中的 64 字符摘要填入下方变量。
plan_digest='替换为计划摘要'
ginkgoid recover apply /private/backup/ginkgoid.snapshot "$plan_digest"
~~~

MySQL 的离线备份、恢复和 MFA 轮换使用持有实例锁的同一连接。连接断开后命令失败，不能靠换连接续写。检查实例锁、`doctor`、目标库状态和已有备份文件，核对结果后再重试。恢复命令若无法输出计划会在导入前停止。

逻辑备份上限为 32 MiB，按恢复清单及角色、动态码核对需要选择表，不包含会话、令牌和临时挑战。它仍含敏感材料，须加密存放并自行安排轮换。完整回退请另外保留停写后的 SQLite 一致快照或 MySQL 原生备份，以及对应的配置和密钥。

上例后两条应在已初始化的独立恢复目标上执行。恢复后，历史用户处于冻结状态、原客户端和旧凭据不能继续使用，确认恢复不会自动解冻历史账号，原用户名和邮箱仍被占用。恢复计划会列出来源、快照时间和历史缺失风险。

**复核步骤**

1. 为恢复目标创建新管理员引导票据。设置 Web、邮件及新管理员所需的私有配置，关闭公开注册、OIDC、门户和两家上游登录。
2. 执行 `ginkgoid recover review <计划摘要>`，通过受控 HTTPS 入口转发到回环 `127.0.0.1:18087`，Host 保持原 issuer，仅开放必要复核页面。
3. 新管理员完成设置与登录，进入 `/account` 确认登录状态，随后停止复核服务。若该账号已启用 TOTP，应完成第二因素验证。
4. 从完成本地认证起五分钟内执行 `ginkgoid recover confirm <计划摘要> <新的备份文件路径>`。新备份成功后，程序在解除隔离的事务中重新核对同一位可用管理员及五分钟认证时限，再撤销复核会话。若等待备份时验证过期，恢复库继续隔离。重新完成验证并换用新的备份路径重试，保留已创建的文件。
5. `doctor` 核对结构和隔离状态，逐项恢复所需功能配置。审核历史账号与应用，完成必要复核后方可对外放流。

**历史个人账号复核及凭据重建（v2.3.0）**

恢复确认完成后，历史账号仍保持冻结。管理员可在 `/admin/users` 逐项处理符合条件的历史个人账号。

1. 通过快照之外的可信记录核实本人身份、当前邮箱归属，以及该账号在快照后没有注销、被禁用或其他禁止恢复的处置。填写操作原因，避免在审计中写入身份证件、凭据等敏感材料，勾选确认后批准历史账号重建。该操作需要本站近期强认证。
2. 批准有效期为 24 小时，期间账号仍不可登录。管理员可撤销或重新批准，旧验证码随安全版本立即失效。尚有隔离恢复待确认状态时不得批准。
3. 告知用户访问 `/forgot`，使用原绑定邮箱获取验证码。用户必须重新接受当前账号服务协议和个人信息处理规则，创建新密码。核销验证码、更新邮箱绑定与协议记录、建立新密码、解除该主体冻结和记录审计在同一个事务中完成。
4. 用户使用新密码登录后须登记新的动态验证码及保存恢复码，再重新登录。旧会话、授权和认证材料不会复活，历史管理员权限不会恢复，账号按普通个人账号策略重新建立。需要管理权限时按正常角色授予流程另行处理。
5. 共享账号、缺少个人邮箱、快照中有待注销证据的账号继续冻结。身份、后续处置或邮箱归属无法独立核实时保持冻结，原用户名和邮箱仍由历史主体保留。原客户端保持删除，需重新申请接入。
6. 批准、撤销及完成均写入管理审计。逻辑备份排除复核记录，任何后续灾难恢复均重新冻结历史账号，重新进行独立复核。

数据库结构 17 增加复核记录。回退至 2.2.10 前应按停写快照和跨结构回退规程处理；若已开放流量或完成历史账号重建，旧备份可能遗漏处置和新凭据，必须隔离核对，避免直接恢复旧状态。

### 13.8 动态码密钥轮换

准备相互独立的 `GINKGOID_MFA_KEY_B64`（当前）和 `GINKGOID_NEXT_MFA_KEY_B64`（新），停服、备份后执行：

~~~sh
ginkgoid mfa-rotate plan
ginkgoid mfa-rotate apply
~~~

根据输出核对旧、新引用数量，轮换完成后按实际结果将新密钥设为当前密钥，再使用 `doctor` 验证并恢复服务。混合密钥、引用不匹配或离线状态未解除时服务会拒绝启动。旧备份需要旧密钥才能打开其认证材料，保留至相应快照退役和复核完成。

### 13.9 签名轮换与授权修订

**签名密钥常规轮换**

1. 生成新 RSA 私钥和对应 SPKI 公钥，把新公钥加入 `GINKGOID_JWKS_EXTRA_PEMS_B64`。
2. 重启并检查 JWKS 同时公布旧、新公钥，等待 Discovery/JWKS 缓存更新与 RP 预热。
3. 切换 `GINKGOID_SIGNING_KEY_B64` 到新私钥，把旧公钥暂时留在附加公钥列表。
4. 检查新 ID Token 的 `kid` 及现存旧签名对象的校验，在旧对象有效期和相关缓存窗口结束后退役旧公钥。

客户端 Secret 轮换通过门户管理操作完成。常规轮换保留用户授权；泄露处置选择轮换并撤销授权。OP 签名私钥的泄露需根据事件制定紧急切换和验签信任处置。

**推进全站授权修订**

当处理目的或授权范围发生实质变化时，在新说明确定、备份和摘流后，把 `GINKGOID_OIDC_AUTHORIZATION_REVISION` 调至高于当前数据库记录的正整数。重启后推进全站修订、撤销旧码和授权并要求用户重新同意。低于已启用修订的值会阻止 OIDC 装配。仅应用自身说明变更通过其管理页发布单应用修订。只改展示文字时可沿用已有授权修订。

<a id="development"></a>
## 14. 开发与测试

### 14.1 工具链与本地环境

- Go 版本以 [go.mod](go.mod) 为准（当前 1.26.12），仓库构建入口为 `./src/cmd/ginkgoid`。
- 使用 Go 原生包级测试与 IDE/gopls 调试。SQLite 测试使用临时文件，不需要额外数据库服务。
- 真实 MySQL 测试需要专用 8.4 LTS 实例并验证 TLS；前端构建安装 Node.js/npm；真实浏览器演练另装 Playwright 和 Chromium。
- 使用独立临时数据与合成账号，提交中不包含开发机和线上站点的私有配置。

### 14.2 测试组织

| 位置 | 内容 |
| --- | --- |
| `src/**/⟨name⟩_test.go` | 包内单元、参数解析、事务、并发、HTTP 集成及存储真实引擎测试 |
| `docs/embed_test.go` | 内嵌文档及生成物 |
| [test/architecture](test/architecture) | 模块分层与依赖约束 |
| [test/browser](test/browser) | 与真实 Chromium 交互：桌面、移动端、跨站 OIDC、共享演示、公开站点烟测 |
| [test/ops](test/ops) | 原生 Linux/Docker 部署、双库断连、SQLite 慢盘、跨结构回退 |

包测试保留标准 `*_test.go`。浏览器与运维脚本从 `test/` 统一管理。

### 14.3 常用命令

~~~sh
go version
go mod download
make check
go test -count=1 ./...
go test -race -count=1 ./...
go test -count=1 -run '^TestProtocol$' ./src/internal/authweb
go test -coverprofile=coverage.out ./src/internal/authweb ./src/internal/provider
go tool cover -func=coverage.out
~~~

`make check` 包含 `fmt-check`、`docs-check`、`go vet` 和竞态测试。单独 `make test` 执行普通全包测试，`make test-race` 可用 `TEST_FLAGS` 追加参数。覆盖率可以本地生成 HTML（`go tool cover -html=coverage.out`）。当前 CI 未上传统一覆盖率产物或徽章数据。

### 14.4 真实 MySQL 双引擎测试

参考 [CI 工作流](.github/workflows/op-tests.yml) 创建隔离的 MySQL 8.4 测试实例，启用可验证 TLS，测试账号对以 `gidtest` 开头的临时数据库具备建删权限。每条领域测试可以通过 `storage/storagetest.EachDriver` 对同一行为分别运行 SQLite 与 MySQL。

~~~sh
# 以下变量填写隔离测试实例的凭据与 CA 路径。
export GINKGOID_TEST_MYSQL_DSN='ginkgo:<测试密码>@tcp(127.0.0.1:33306)/ginkgoid_test?tls=true'
export GINKGOID_TEST_MYSQL_CA_FILE=/absolute/path/to/test-ca.pem
make test-race TEST_FLAGS=-json
~~~

CI 要求 `provider` 包的 `TestGrantLifecycle/mysql` 实际通过。通过 JSON 或详细输出确认有实际通过的 `/mysql` 子用例，未配置真实 MySQL 时会跳过对应子测试。测试账号不使用线上站点用户和凭据。

### 14.5 真实浏览器

浏览器脚本使用 Node.js 的 `playwright-core`（该依赖独立于项目的 CSS 构建包）。可以单独安装到临时工具目录并提供 Chromium：

~~~sh
# 安装于隔离工具目录，保留项目 package.json 原依赖。
browser_tools="$(mktemp -d)"
npm install --prefix "$browser_tools" playwright-core
"$browser_tools/node_modules/.bin/playwright-core" install chromium
export NODE_PATH="$browser_tools/node_modules"
# 如使用系统浏览器，按需设 CHROMIUM_PATH 为浏览器可执行文件绝对路径。
GINKGOID_TEST_BROWSER=1 go test -race -count=1 \
  -run 'Test(Chromium|CrossSite|SharedSiteBrowser)' ./src/internal/authweb
~~~

测试会启动合成 HTTPS OP 与测试 RP，以真实浏览器验证登录、有效会话、拒绝、静默同意、离线刷新与整族撤销、退出隔离、签名轮换和共享策略。上线后的公开烟测从指定 HTTPS 地址和实际运行版本读回公开页面：

~~~sh
node test/browser/public-browser.cjs https://id.example.org v2.3.1
~~~

示例版本应替换为被测实例实际版本。对真实邮箱、真实上游 OAuth 应用与实体认证器的完整验收，需要使用专用测试身份在目标环境完成授权、验证码与回调。

### 14.6 原生 Linux 运维演练与架构约束

~~~sh
go test -count=1 ./test/architecture
bash test/ops/linux.sh
bash test/ops/sqlite-rollback.sh
bash test/ops/slow-disk.sh
~~~

运维脚本面向隔离 Linux 测试环境、Docker、MySQL 与本地标签。慢盘脚本涉及临时 ext4 文件系统和写入故障注入。`GINKGOID_TEST_PREVIOUS_BINARY` 可传入同结构旧版 Linux 二进制，验证换版流程。不要在生产机直接运行这些故障演练。

### 14.7 文档、CSS 与静态资源

`src/web/templates/core.html` 定义页面骨架，各业务页面使用 `core_fields.html` 中的公共表单片段。由具体表单传入绑定提交路径的 CSRF 令牌。邮箱验证码使用 8 位输入，验证器使用 6 位输入。调整注册、找回、管理员设置和换绑时，运行 `TestPageAssetsAndFields` 并用浏览器实际提交。

`core.css` 处理通用焦点和窄屏行为，`core_portal.css` 补充管理页样式。Tailwind 源文件为 `src/web/styles.css`，修改模板类名后重新构建 `static/app.css`。首页和协议正文无需脚本，通行密钥脚本只在登录和可编辑账号页面加载，应用校验脚本只在应用管理页加载。

新密码输入按 Unicode 码点检查至少 12 个字符，按 UTF-8 编码检查最多 1024 字节。接入页面按表单独立检查域名、HTTPS 链接、显式端口与 OAuth 保留参数。提示随输入更新，纠正后即可重新提交。服务端始终复核输入和权限。

浏览器测试在 390 和 1280 像素下运行关键流程，另外切到 320 像素检查横向溢出、重复 ID 和提示关联。修改表单时还应核对跳至正文、键盘焦点、纠错后提交及敏感字段的历史恢复行为。

~~~sh
go generate ./docs
make docs-check
npm ci
npm run build:css
~~~

修改 `docs/GinkgoID-账号服务协议.md`、`docs/GinkgoID-个人信息处理规则.md` 或 `docs/GinkgoID-开发者接入指南.md` 后生成 HTML 和独立协议版本常量，并提交对应生成物。根目录 README 和贡献规范直接维护 Markdown。改动 Tailwind 样式源后重建 `src/web/static/app.css`，Core CSS/JS 按具体入口修改与测试。

### 14.8 CI 工作流与发布

| 工作流 | 触发方式 | 当前检查 |
| --- | --- | --- |
| [OP 检查](.github/workflows/op-tests.yml) | Push / PR | Go 格式、文档生成物、CSS 构建、脚本语法、go vet、SQLite/MySQL 8.4 竞态测试、govulncheck。标签额外核对程序版本，并逐项要求 SQLite、MySQL 8.4 的桌面和移动主流程、跨站流程、共享账号及历史账号重建 Chromium 用例全部通过。 |
| [Linux 发布验收](.github/workflows/ops-linux.yml) | 手动 workflow_dispatch | Ubuntu 24.04 原生 Linux、双库非 root 容器、断连恢复、SQLite 跨结构回退与 ext4 慢盘。 |

标签 CI 读取 Go JSON 测试事件，任何预期的 12 个浏览器子测试缺失、跳过或失败都无法通过验收。普通 Push / PR 默认运行 Go 竞态测试，原生 Linux 工作流独立手动触发。真实上游 OAuth、实体通行密钥和生产账号端到端联调按实际发布范围补齐。

### 14.9 参加开发（PR 与代码规范）

详细流程集中在 [CONTRIBUTING.md](CONTRIBUTING.md)，PR 统一使用[提交模板](.github/pull_request_template.md)。

1. 先明确问题、受影响版本和预期行为；涉及架构或协议变化时先讨论设计。
2. 从最新主分支创建独立主题分支，按逻辑拆分变更；单个提交可以独立解释与验证。
3. 阅读实际业务入口，保留层次与事务边界。当前服务使用 `authweb`、`identity`、`provider` 和 `storage`。
4. Go 代码经过 gofmt、go vet，必要中文注释说明业务约束、锁序或安全原因，导出符号有准确文档；避免重复实现及不必要依赖。
5. 涉及数据模型时同步双引擎迁移和结构契约；涉及认证、授权、隐私及管理时添加拒绝路径、竞争条件和事务回滚测试。
6. 通过 `make check`，按变更范围附真实 MySQL、浏览器、Linux 验收或明确未执行项。文档与实现同步。
7. 使用清晰中文提交说明，PR 写明变更目的、主要设计、测试结果、兼容影响以及升级/回退条件。讨论与评审保持专业，尊重其他参与者和隐私。

示例提交消息：

~~~text
fix(oidc): 修复撤回授权后的旧码兑换边界
feat(identity): 支持邮箱验证码自助重置密码
docs(readme): 完善双数据库部署和首位管理员引导说明
test(storage): 增加 MySQL 与 SQLite 并发一致性验收
~~~

<a id="verification"></a>
## 15. 验收与容量

### 15.1 已核对的历史版本与证据

下表保留 2.0 正式发布时已记录的结果。

| 版本 | 验收内容 | 记录 |
| --- | --- | --- |
| `v2.0.0-rc.1` | 标签 CI，Ubuntu 双库部署，MySQL 断连、SQLite 慢盘、当时的 Nginx 429 断言；公网 SQLite 健康与页面，真实 SMTP 测试信送达；同机隔离实例 Chromium 登录、授权、换码、UserInfo 与退出 | [标签 CI](https://github.com/lushi78778/GinkgoID/actions/runs/49997120053) · [Linux 验收](https://github.com/lushi78778/GinkgoID/actions/runs/49997122791) |
| `v2.0.0` | 标签 CI 覆盖 SQLite 与 MySQL 8.0/8.4，原生 Linux 双库部署、故障恢复；公网 SQLite 健康、页面与备案，同机隔离实例 Chromium 登录、换码和退出 | [标签 CI](https://github.com/lushi78778/GinkgoID/actions/runs/50073456197) · [Linux 验收](https://github.com/lushi78778/GinkgoID/actions/runs/50073458551) |

新版验收应使用与候选提交对应的 CI 记录和现场证据。上述记录只适用于对应的历史版本。

### 15.2 版本验收清单

| 类别 | 验收目标 |
| --- | --- |
| 代码与文档 | 格式、vet、文档生成物、竞态、依赖安全公告 |
| 双数据库 | 空库、迁移、事务失败、并发登录、授权/换码、身份与客户端管理 |
| OIDC | Discovery/JWKS、正常与异常授权、回调、换码、验签、刷新、撤回、内省、退出 |
| 实际浏览器 | 登录、再认证、注册、账号中心、TOTP、通行密钥、管理页、跨站授权、静默续接、共享账号边界 |
| 生产现场 | 公网健康、版本、备案、邮件送达、真实 GitHub/Gitee 授权回调与绑定（启用时）、配置备份 |
| Linux 与运维 | 部署权限、实例锁冲突、数据库断连、慢盘、结构回退和恢复隔离 |

软件定版记录应注明版本、提交哈希、运行环境、命令与结果。生产部署记录应注明实际镜像/程序、引擎、站点实际开关、备份标识与现场操作结果。合成测试账号与真实生产账号的证据分别注明，禁止将秘密写进记录。

### 15.3 容量复测方法

先按第 14 节配置隔离 MySQL 环境。以下用例检查实际业务 SQL，输出 SQLite 查询计划、MySQL 访问方式和单次测量值。核对两种引擎都显示 PASS，不能把未配置 MySQL 的跳过算作通过。

~~~sh
go test -count=1 -v -run '^TestConsentReadWhileLocked$' ./src/internal/provider
go test -count=1 -v -run '^TestCleanup(BatchCost|BudgetKeySet)$' ./src/internal/identity
~~~

第一项在另一个事务持有账号和客户端锁时读取有效待办，再验证提交前的应用修订变化。第二项构造 4,096 个预算窗口，其中一半同秒过期，计时覆盖 16 次完整清理调用，每次最多 128 行。测试检查索引、过期边界和保留行数，耗时用于相同环境内的版本比较，不作为生产延迟承诺。

仓库提供 provider 容量测试，可分别用 SQLite 和真实 MySQL 运行：

~~~sh
GINKGOID_TEST_CAPACITY=1 go test -count=1 -v -run '^TestCapacity$' ./src/internal/provider
~~~

容量用例在 1 千、1 万和 10 万账号下分别运行 1、8、32 路并发。每组预热一次，再记录三轮。v2.2.10 起，日志中 `CAP` 后依次为引擎、账号数、并发数、场景、轮次，随后是具名指标。

| 字段 | 含义 |
| --- | --- |
| `completed` / `qps` | 成功次数及成功次数除以本轮总耗时 |
| `success_p50_us` / `success_p95_us` / `success_p99_us` | 成功请求延迟的最近秩百分位 |
| `rejected` / `rejected_p50_us` / `rejected_p95_us` / `rejected_p99_us` | 散列许可主动拒绝次数及该类请求延迟 |
| `timed` / `timed_p50_us` / `timed_p95_us` / `timed_p99_us` | 到达请求截止时间的次数及该类请求延迟 |
| `hash_wait_us` / `hash_full` / `hash_timeout` | 本轮累计排队微秒、队满拒绝和许可等待超时次数；后两项均计入 rejected。 |
| `elapsed_us` | 本轮并发操作总耗时 |
| `pool_wait_count` / `pool_wait_us` | 本轮数据库连接池等待次数及耗时增量 |
| `wal_bytes` / `mem_sys_bytes` | SQLite WAL 大小（MySQL 为 0）及 Go 运行时 MemStats.Sys 字节数 |

各类百分位仅使用对应结果的延迟，`-1` 表示该类无样本。成功、拒绝和超时次数相加应等于并发数，拒绝率与超时率以并发数为分母；其他业务错误直接使测试失败。连接池等待为聚合值，实际请求延迟包含整个调用过程。散列等待按请求累计，可能超过整轮耗时。进程常驻内存峰值需另外测量，避免直接将运行时申请的内存量或数据库连接等待视作相应指标。

v2.2.7 本地合成复测使用 macOS arm64、Go 1.26.12、SQLite 3.51.3 和回环 TLS 连接的 Docker MySQL 8.4.13（临时内存卷）。每库共 135 组计时数据，包含 1,845 次操作，超时均为 0。32 路密码校验碰到散列并发保护，SQLite 组拒绝 112 次，MySQL 组拒绝 118 次。换码、刷新、用户信息和混合读写场景无拒绝。这组数据用于核对过载行为，生产容量须用实际磁盘、网络及认证负载重测。

v2.2.10 在本机同类的隔离 SQLite 与 Docker MySQL 8.4.13 环境复测，每库 135 组、1,845 次计时操作，成功 1,737 次，均有 108 次散列许可拒绝，未出现超时或其他业务错误。10 万账号、32 路并发时，三轮成功请求 P95 中位数（毫秒）如下。

| 场景 | SQLite | MySQL 8.4 |
| --- | ---: | ---: |
| 密码校验 | 1039.95 | 1086.61 |
| 授权码交换 | 4.61 | 100.51 |
| 刷新令牌 | 4.59 | 101.11 |
| UserInfo | 1.97 | 7.47 |
| 混合读写 | 0.30 | 6.65 |

该组密码校验每库 96 次请求，拒绝 36 次；成功延迟与拒绝率必须一起阅读。v2.2.7 记录采用旧统计口径（将拒绝及超时计入整体延迟），不宜直接比较百分位差异。

**v2.3.1 本地复测**（macOS arm64、Go 1.26.12、SQLite 和 Docker MySQL 8.4.13 回环 TLS）。同机先测 v2.3.0，再测本次调度和事务变更。10 万账号、32 路并发、同一用户和客户端、各自独立授权族，表内为三轮成功请求 P95 的中位数，单位毫秒。

| 场景 | SQLite 变更前 → 后 | MySQL 变更前 → 后 |
| --- | ---: | ---: |
| 换码 | 5.01 → 4.86 | 169.29 → 53.72 |
| 刷新 | 5.06 → 4.95 | 157.26 → 65.06 |
| 密码校验 | 1060.00 → 1019.48 | 1009.49 → 1091.41 |

每库 135 组、1,845 次操作，均无请求截止超时。SQLite 散列拒绝从 119 次变为 128 次（队满 90、等待超时 38），MySQL 从 126 次变为 126 次（队满 90、等待超时 36）。上述 32 路密码场景的拒绝 P50 三轮中位数在两组均从约一秒降到约 0.12 毫秒。队列限制的目标是尽快释放过载请求占用的 HTTP 槽位，不能据此推断密码吞吐提高。容量测试直接调用业务方法，未计入反向代理、完整浏览器往返或真实用户行为。

记录 CPU、RAM、磁盘、数据库类型与版本、MySQL 网络延迟、数据量、并发数、请求分布、有效吞吐、P50/P95/P99、超时与拒绝计数、连接等待和内存峰值。必要时使用回环指标和实际部署流量复测。

认证散列、SQLite 单写连接、MySQL 连接池、64 个请求槽位、入口/领域限流、邮件与外部平台网络都会影响真实吞吐。历史合成微基准（[RC1 容量记录](https://github.com/lushi78778/GinkgoID/blob/v2.0.0-rc.1/docs/beta%E5%AE%B9%E9%87%8F%E4%B8%8E%E9%99%90%E5%88%B6.md)）只能用于对应环境比较，本站容量按实际压测与可用性目标评估。

<a id="faq"></a>
## 16. FAQ 与故障排查

| 现象 | 定位顺序 |
| --- | --- |
| 初次启动不知道从哪开始 | 选择引擎、固定 issuer、空库 `init`、`doctor`、探针、Web 和邮件，再 `bootstrap create`。 |
| 管理员票据无效 | 核对创建时使用的数据库、有效期、是否已消费。待设置阶段可以停服 `bootstrap reissue`。 |
| 登录后反复回到登录页面 | 核对实际 HTTPS、Host 与发行方、浏览器 Cookie、认证要求和账号状态。 |
| 邮件无送达 | 检查 `CORE_JOBS=cleanup-mail`、SMTP 地址、TLS、发件认证以及真实邮箱垃圾邮件，确认限额和投递结果。 |
| OIDC Discovery/JWKS 不存在 | 检查 Web、OIDC 功能开关及签名材料，验证服务启动日志。 |
| 回调 400 | 确认登记字符串、必需参数和是否重复、state、nonce 与 S256 verifier。上游 GitHub/Gitee 回调由各自应用核对。 |
| 授权后每次仍显示同意 | 是否使用 `prompt=consent`、请求 `offline_access`、扩权、客户端或全站修订变更、账号安全版本变化或共享账号新会话。 |
| 刷新失败 | 客户端归属、授权期限、是否已消费旧令牌、账号/应用处置或用户撤回。 |
| 密钥轮换后换码失败 | 核对 RP 当前客户端配置，签名轮换后检查新 `kid` 与验签缓存。 |
| `/readyz` 503 | 查询 OP 实例锁、数据库、写探针、并发槽位和慢盘，维护或过载期间先摘流。 |
| MySQL 实例锁冲突 | 查是否同时运行旧 OP 或离线写命令，确认锁绑定连接和数据库名。 |
| 迁移校验和或结构异常 | 保持隔离，用 `migrate plan` 和 `doctor` 核对版本及实际结构，检查完整备份。 |
| 共享账号无法给另一 RP 登录 | 核对唯一活动客户端白名单、账号策略和绑定应用状态。 |
| GitHub/Gitee 按钮不存在 | 核对实际生效的私有配置中该平台 ID 与 Secret 均已设置，重建容器，注册入口需开启公开注册。 |
| 上游已登录但 GinkgoID 报未绑定 | 从注册入口独立验证邮箱建号，或登录已有个人账号后在账户页主动绑定。 |
| 端点被限流 | 遵循 429 `Retry-After`，区分内置入口桶和业务安全预算。 |

### 16.1 与其他身份服务如何选型

GinkgoID 的设计取舍是单进程自托管的本地账号与标准 OIDC 网站接入。对于已有其他生态需求，可围绕身份来源、协议种类、账号管理、部署规模和维护成本调查下面项目。

| 项目 | 适合重点评估的需求 |
| --- | --- |
| GinkgoID | Go 单进程、SQLite / MySQL 8.4、统一个人账号、受控网站 OIDC 接入和治理。 |
| [Keycloak](https://www.keycloak.org/) | 多协议身份管理、LDAP/AD、身份联邦、复杂权限及组织级部署。 |
| [Dex](https://dexidp.io/docs/) | OIDC 身份联邦、通过连接器接入已有身份源的部署。 |
| [authentik](https://docs.goauthentik.io/) | 多类应用集成和可定制认证流程、不同身份管理场景。 |

选型应根据各项目当前正式文档、目标版本、安全维护及实测结果作出，表中未进行跨产品性能或完整功能对比。

<a id="roadmap"></a>
## 17. 路线图

### 17.1 已完成能力与版本里程碑

| 阶段 | 已实现的主要能力 |
| --- | --- |
| 2.0 定版 | SQLite / MySQL 8、核心账号认证、OIDC、应用门户、治理、隔离恢复与历史发布验收。 |
| 2.0.1–2.0.5 | 认证器二维码、RFC 9207 回调、公共页面及备案、站点自有应用、在线同意复用、共享账号、授权修订和跨结构回退。 |
| 2.0.6–2.1.1 | 上游 GitHub 回调适配、邮箱登录、密码找回、账号与会话体验调整、管理员流程统一、内置入口限流。 |
| 2.1.2–2.1.4 | 上游授权安全响应头、流程一致性、动态码关闭与通行密钥改进、公开协议及开发指南修订。 |
| 2.2.0 | 明确部署驱动和公开契约，清理历史服务、管理命令与书签跳转。 |
| 2.2.1 | 隔离共享身份，复核管理员接任资格，绑定密码重置凭据并收紧认证时效。 |
| 2.2.2 | 管理写操作统一走网页实际调用的业务入口，统一凭据变更后的会话续签、本地与第三方注册建号事务。 |
| 2.2.3 | 集中站点来源和协议分流，账号页与隐私页按请求使用只读快照，拆分浏览器校验、路由和渲染。 |
| 2.2.4 | 授权确认页只读查询，清理过期安全预算时按联合主键批量删除，补充双库执行计划与持锁测试。 |
| 2.2.5 | MySQL 8.4 LTS 为最低支持系列。统一 OIDC 授权、撤销、退出确认与令牌端点错误处理，覆盖两库精确匹配和并发刷新。 |
| 2.2.6 | 统一管理只读快照、正式会话与授权重认证判断，集中验证码邮件投递，收紧 HTTP 和存储依赖检查。 |
| 2.2.7 | 有界核对导出审计，轮换通知队列，增加清理与失败指标，复核离线命令持锁连接和恢复放行条件。 |
| 2.2.8 | 复用表单模板，按页面加载脚本，精简样式，统一密码与接入申请纠错提示，补充窄屏和键盘回归。 |
| 2.2.9 | 修复跨站重新认证和管理分页，复核管理权限，补齐共享账号处置，限制过期令牌清理批量并精简逻辑备份。 |
| 2.2.10 | 调整个人门户业务额度、核对标签双库 Chromium 验收事件，完善容量统计与文档。 |
| 2.3.1 | 限制密码排队、缩小换码与刷新的互斥范围、分批追赶过期数据并增加运行指标。 |
| 2.3.0 | 应用分页、检索和筛选，支持管理员确认后历史个人身份重新验证邮箱、重建密码及动态码。 |

### 17.2 后续治理计划

持续跟踪双库清理耗时、恢复演练和标签浏览器验收结果。后续结合实际使用中的登录排队、连接等待、过期清理和接入反馈决定改进优先级。具体版本按公开契约的变更范围确定。

### 17.3 长期维护方向（讨论项）

- 版本、配置、公开文档及自动验收持续对齐；完善实际 GitHub/Gitee、实体通行密钥和各类 RP 的现场验收记录。
- 持续审视双库 SQL、热点事务、隔离恢复与凭据失效，量化运行容量并记录回归。
- 依据实际接入需求评估 OIDC 联邦扩展、退出联动、公开客户端和签名算法等协议方向。
- 根据真实维护需求评估运维自动化、审计可观测性及恢复工具的简化。

长期维护方向尚未指定版本或交付日期。项目保持轻量部署目标；多活高可用、跨产品全部协议兼容、承诺 SLA 和固定吞吐等需要独立评估与正式验收。

<a id="documents"></a>
## 18. 文档索引

根目录 README 是项目总入口，面向开发者、部署人员和维护者。独立的对外规则与 RP 接入指南保留其各自阅读对象。

| 文档 | 阅读目的 |
| --- | --- |
| [README.md](README.md) | 目标、工程架构、配置、部署、账号和 OIDC、恢复及测试 |
| [GinkgoID 开发者接入指南](docs/GinkgoID-开发者接入指南.md) | RP 开发者的字段、授权请求、回调、验签、刷新、内省、退出详细说明 |
| [GinkgoID 账号服务协议](docs/GinkgoID-账号服务协议.md) | 面向账号用户的服务规则 |
| [GinkgoID 个人信息处理规则](docs/GinkgoID-个人信息处理规则.md) | 个人信息处理、权利办理与保留说明 |
| [CHANGELOG](docs/CHANGELOG.md) | 版本间变化及历史验收 |
| [CONTRIBUTING](CONTRIBUTING.md) | 参与开发、代码规范、测试规则、提交与 PR |
| [配置模板](.env.example) | 部署参数的公开模板 |
| [GitHub Actions](.github/workflows) · [test](test) | 自动化检查与可复现验收 |

架构与安全、部署与恢复集中在 README 对应章节。此前 2.0 RC1 的改革方案、发布审计及容量资料仍可在 [RC1 的 docs 历史目录](https://github.com/lushi78778/GinkgoID/tree/v2.0.0-rc.1/docs) 查阅。

站内的 `/terms`、`/privacy`、`/developers` 由 `docs/generated` 内嵌 HTML 提供。程序构建内嵌这些公共文档、静态资源与 SQL 迁移，版本与文件变更保持一致。

<a id="license"></a>
## 19. License 与致谢

当前仓库尚未包含项目 LICENSE 文件。项目许可与授权条款由维护者另行明确。需要复用或再分发时，请先向维护者确认授权。

### 19.1 主要依赖

| 依赖 | 用途 |
| --- | --- |
| [Go](https://go.dev/) 标准库 | HTTP、模板、数据库接口、加密原语及命令行 |
| [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) | 纯 Go SQLite |
| [go-sql-driver/mysql](https://github.com/go-sql-driver/mysql) | MySQL 驱动 |
| [go-webauthn/webauthn](https://github.com/go-webauthn/webauthn) | WebAuthn 验证 |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | Argon2id 等密码学原语 |
| [fxamacker/cbor](https://github.com/fxamacker/cbor) | CBOR 编解码 |
| [godotenv](https://github.com/joho/godotenv) | dotenv 配置解析 |
| [go-qrcode](https://github.com/skip2/go-qrcode) | 动态验证码二维码生成 |
| [goldmark](https://github.com/yuin/goldmark) | Markdown 公开文档生成 |
| [Tailwind CSS](https://tailwindcss.com/) | 前端 CSS 构建 |

准确 Go 依赖及版本见 [go.mod](go.mod) 与 [go.sum](go.sum)，前端构建依赖见 [package.json](package.json)。各依赖的授权条款以各自发布的许可证为准。感谢 Go 及相关开源社区、OIDC/OAuth/WebAuthn 标准参与者和项目贡献者提供的基础实现与规范。

目前 README 未声明商业支持或另行计费的托管产品。线上实例的适用范围以实际站点服务协议和运营披露为准。

<a id="support"></a>
## 20. 联系与支持

- 项目仓库：[GitHub · lushi78778/GinkgoID](https://github.com/lushi78778/GinkgoID)。
- 一般 Bug、功能建议与文档纠错通过 [Issue](https://github.com/lushi78778/GinkgoID/issues) 提交，附版本、环境、最小复现、结果与脱敏日志。
- 较大的设计讨论可通过 [Discussions](https://github.com/lushi78778/GinkgoID/discussions)（仓库启用时）或 Issue 与维护者沟通。
- 安全漏洞应联系维护者私下处理，优先使用仓库提供的私密报告渠道（启用时）；报告中仅提供必要的安全复现信息，不公开真实凭据或用户资料。
- 线上实例的账号和个人信息相关请求使用该站点公开的[个人信息处理规则](https://sso.xray.top/privacy)中核实的联系方式。
- 欢迎按[贡献指南](CONTRIBUTING.md)提交可复现、可评审的改进。支持与服务可用范围以实际项目维护及站点协议为准。
