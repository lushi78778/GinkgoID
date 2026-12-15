# GinkgoID

![GinkgoID 银杏标志](src/web/static/logo.png)

GinkgoID 是一个自托管的统一登录服务。用户用一个账号登录多个网站，在账户页管理登录方式、查看授权、下载资料或申请注销。网站通过 OpenID Connect 接入，由自己的服务器校验身份并建立本站会话。

**当前代码为 1.4.0-alpha.1 预览版，SQLite 结构版本为 134。** 从 1.3.0-alpha.5 升级前，请先读[升级与回退](docs/部署与运维.md#升级和回退)。新程序打开旧库时可能自动迁移。处理规则版本变化还会使既有授权失效。仓库版本、线上版本和真实平台联调结果分别记录。

| 我要做什么 | 从这里开始 | 完成标志 |
| --- | --- | --- |
| 注册或找回账号 | [账户使用手册](docs/账户使用手册.md) | 能独立登录并有可用的备用方式 |
| 给自己的网站接入登录 | [开发者接入指南](docs/GinkgoID-开发者接入指南.md) | 回调校验通过，本站按 `iss + sub` 识别用户 |
| 允许用户用 GitHub 或 Gitee 登录 | [第三方登录](docs/第三方登录.md) | 真实授权可回到原申请，解绑后失去登录能力 |
| 首次搭建、升级或恢复 | [部署与运维](docs/部署与运维.md) | 探针、邮件、真实授权往返均已核对 |
| 管理用户与处理个人数据 | [用户管理与数据治理](docs/1.3.0-用户管理与数据治理.md) | 操作有记录，凭据失效范围符合预期 |
| 修改代码或排查问题 | [工程设计](docs/工程设计.md) · [验收手册](docs/验收手册.md) | 完整测试通过，现场证据单独归档 |
| 核对公开说明 | [账号服务协议](docs/GinkgoID-账号服务协议.md) · [个人信息处理规则](docs/GinkgoID-个人信息处理规则.md) | 页面版本、主体、联系方式与当前部署相符 |

## 用一次登录读懂源码

假设用户从笔记网站进入。笔记网站是接入方（RP），GinkgoID 是身份提供方（OP）。如果用户选择 GitHub，GinkgoID 同时也是 GitHub 的 OAuth 客户端。

```mermaid
sequenceDiagram
    participant R as 笔记网站
    participant B as 浏览器
    participant G as GinkgoID
    participant U as GitHub 或 Gitee
    R->>B: 保存本站登录事务，跳转到授权地址
    B->>G: 请求登录笔记网站
    opt 选择第三方登录
        G->>B: 跳转至所选平台
        B->>U: 确认平台授权
        U->>B: 返回上游授权码
        B->>G: 访问平台专用回调
        G->>U: 换码并取得稳定身份
    end
    G->>B: 按需完成注册、邮箱验证和站点授权
    B->>R: 访问笔记网站回调，携带本站授权码
    R->>G: 后端换码并读取身份信息
    R->>B: 校验完成后写入笔记网站会话
```

两次回调使用各自的应用凭据和随机参数。上游账号只负责证明用户能登录 GinkgoID。下游网站只使用 GinkgoID 签发的身份，不能拿到 GitHub 或 Gitee 的访问令牌。若改用密码或通行密钥登录同一账号，下游关联不变。

从 [路由](src/internal/router/router.go) 找到入口，跟随 [登录表单](src/internal/controller/browser.go)、[第三方回调](src/internal/controller/external.go)、[建会话](src/internal/service/account.go)、[授权决策](src/internal/service/authorization.go) 和 [令牌处理](src/internal/service/token.go) 阅读。可同时运行下面的隔离用例观察结果。

```sh
go run ./test -run 'TestExternalLifecycle|TestRouter_FullOIDCCodeFlowAndRefreshReuse' -count=1 -v
```

## 账号与浏览器会话

- 站内注册需要用户名、密码和验证码。通过第三方注册时自动分配用户名，可稍后设置本地密码。两条路径都受注册开关、邮箱准入、协议和最低年龄确认约束。
- 普通账号可以独立使用密码、已启用的动态验证码或通行密钥。已绑定的第三方账号可从登录首页进入。管理员只使用密码或通行密钥。共享演示账号有单独的站点白名单与操作限制。
- 用户名可修改，公开的 `sub` 保持稳定。用户退出时会结束当前浏览器配置中历次 GinkgoID 会话。其他浏览器、接入网站和第三方平台各自管理登录状态。
- 首次部署和测试不要共用私有配置、数据卷、签名密钥或正式应用凭据。

## OIDC 接口与令牌

适用于能在服务端保管密钥的网站。授权码流程要求 S256 PKCE、`state` 和 `nonce`。换码通过 `client_secret_basic` 认证。ID Token 使用 RS256 签名。默认仅请求 `openid`，需要用户名再加 `profile`。邮箱仅用于准入，不作为用户声明发给接入网站。

| 请求 | 谁调用 | 用途 |
| --- | --- | --- |
| `GET /.well-known/openid-configuration` | RP 后端 | 从预先信任的 issuer 发现端点 |
| `GET /jwks.json` | RP 后端 | 按 `kid` 找到签名公钥 |
| `GET /authorize` 或 `POST /authorize` | 浏览器 | 启动站点授权 |
| `POST /token` | RP 后端 | 兑换一次性授权码，或轮换获批的刷新令牌 |
| `GET /userinfo` 或空正文 `POST /userinfo` | RP 后端 | 用访问令牌获取获准的资料 |
| `POST /revoke` | RP 后端 | 主动撤销令牌 |

[完整参数、示例与错误处理](docs/GinkgoID-开发者接入指南.md)也通过部署后的 `/developers` 提供。纯前端应用不能保管客户端密钥，请使用后端完成换码。

## 接入申请和管理端

普通用户在 `/account/developer` 提交开发者资料。管理员审核通过后，用户在 `/account/apps` 创建申请、验证域名并领取凭据。管理员从 `/admin/users` 管理账号，从 `/admin/clients` 管理站点。完整路径和权限见[管理手册](docs/1.3.0-用户管理与数据治理.md)。

## 数据模型与一致性

单实例 Go 服务使用 SQLite WAL。账号、绑定和令牌保存在业务库，处置日志和主体发号状态保存在独立卷。服务启动先检查数据库与待处理记录。授权码和刷新令牌有一次性消费规则，后台清理只回收已经失效或过期的数据。详见[工程设计](docs/工程设计.md)。

## 配置与部署

先安装 Go 1.26，或在部署主机上使用 Docker Compose。以下命令适用于全新工作目录，保留已有配置。

```sh
umask 077
test -e .env || cp .env.example .env
docker compose config --quiet
```

配置模板不能直接用于生产。先准备 HTTPS 服务地址、签名和隐私密钥、SMTP、受信代理、持久卷及对外说明，再按[部署手册](docs/部署与运维.md)创建首位管理员。自助注册与离线授权默认关闭。只启用站内登录时，两组第三方配置留空。

## 上游第三方登录设计

GitHub 和 Gitee 可分别启用。前者可使用经验证的主邮箱，后者需通过本站验证码。邮箱相同不会自动合并账号。已注册用户先用原方式登录，到「我的账户 → 第三方登录」主动绑定。具体回调地址、权限、失败处理和停用前检查见[第三方登录手册](docs/第三方登录.md)。

## 备份、恢复与密钥轮换

升级前同时保存业务数据库及 WAL、独立状态卷、私有配置和旧镜像标识。恢复时必须核对最新处置日志和发号高水位。恢复会清除快照里的第三方绑定与其他备用凭据。未设本地密码的用户需先核实身份并重置密码。请按[恢复演练](docs/部署与运维.md#隔离恢复演练)验证后再开放入口。

## 测试和封闭验收

```sh
make check
```

该命令检查格式、公开文档、静态分析和完整竞态测试。`go test ./...` 不会加载全部业务用例。修改模板样式时还要运行 `npm ci` 和 `npm run build:css`。修改公开文章后执行 `go generate ./docs`。真实平台、邮件、浏览器与备份恢复分别按[验收手册](docs/验收手册.md)记录。

[全部文档](docs/README.md) · [版本变更](docs/CHANGELOG.md)
