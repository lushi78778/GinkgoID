# GinkgoID OP

GinkgoID 让多个服务端网站共用账号和登录状态。用户在 OP 选择登录方式、确认授权并管理已授权站点。接入站点用 OIDC 确认身份，按 `iss + sub` 关联本地用户，自行管理本站会话与业务权限。

**1.3.0-alpha.5 预览版** · [本轮功能与验收](docs/1.3.0-迭代验收.md) · [工程分层、升级核对与依赖评估](docs/1.2.0-工程设计.md) · [变更记录](docs/CHANGELOG.md)

OP 按单实例部署。Go 进程提供网页、协议端点和本地运维命令，SQLite WAL 保存业务状态，独立处置日志参与备份恢复。新接入网站先读开发者指南，维护 OP 的开发者可以从下面的一次授权开始。

| 我想了解 | 从这里开始 |
| --- | --- |
| 了解账号保护、Demo 限制与数据导出规划 | [1.3.0 用户管理与数据治理设计草案](docs/1.3.0-用户管理与数据治理.md) |
| 第一次阅读 Go Web 项目 | [用一次登录读懂源码](#用一次登录读懂源码) |
| 理解当前账号、邮箱和登录方式 | [账号与浏览器会话](#账号与浏览器会话) |
| 核对协议行为与客户端权限 | [OIDC 接口与令牌](#oidc-接口与令牌)、[接入申请和管理端](#接入申请和管理端) |
| 跟踪 SQL、事务和恢复 | [数据模型与一致性](#数据模型与一致性)、[备份、恢复与密钥轮换](#备份恢复与密钥轮换) |
| 部署、跑测试或准备封闭验收 | [配置与部署](#配置与部署)、[测试和封闭验收](#测试和封闭验收) |
| 了解将来如何接入上游身份 | [上游第三方登录设计](#上游第三方登录设计) |

接入方可直接使用[开发者接入指南](docs/GinkgoID-开发者接入指南.md)。对用户开放的文档见[账号服务协议](docs/GinkgoID-账号服务协议.md)和[个人信息处理规则](docs/GinkgoID-个人信息处理规则.md)，发布记录见[变更日志](docs/CHANGELOG.md)。页面底部展示 OP 版本和 GitHub 链接。发布前同步更新 [releaseVersion](src/internal/controller/handler.go)，标签推送时由 CI 核对。[Demo RP](https://github.com/lushi78778/GinkgoID-Demo-OIDC-RP) 是独立接入站项目。

## 用一次登录读懂源码

浏览器保存各站点自己的 Cookie，并跟随 HTTP 跳转。**OP** 验证用户身份、处理用户同意、签发授权码及令牌。**RP** 是接入方，通过后端兑换授权码并验签，再独立管理本站会话。账号关联使用 OP 签发的 `iss + sub`。用户名可以修改，正常使用期间保持原 `sub`。

| 代码层 | 建议阅读顺序 |
| --- | --- |
| 协议契约 | [api/oidc](src/api/oidc/response.go) 声明 Discovery、令牌和 UserInfo 的公开字段。 |
| 程序装配 | [main](src/cmd/ginkgoid/main.go) 选择子命令、加载配置和密钥、打开并初始化数据库、装配 Service 和 HTTP 服务。 |
| HTTP 路由 | [router](src/internal/router/router.go) 将 HTTP 方法和路径关联到 Handler，统一加安全头、限制请求目标长度并拒绝 HEAD。 |
| HTTP 适配 | [controller](src/internal/controller) 解析 [Cookie](src/internal/controller/cookies.go)、[表单与 JSON](src/internal/controller/request.go)，校验[同源及 CSRF](src/internal/controller/csrf.go)，将 Service 结果转换为 HTML、JSON 或跳转。按场景看[登录](src/internal/controller/browser.go)、[注册](src/internal/controller/registration.go)、[同意](src/internal/controller/consent.go)、[账户](src/internal/controller/account.go)、[退出](src/internal/controller/browser_session.go)和[协议入口](src/internal/controller/oidc.go)。 |
| 业务决策 | [service](src/internal/service/doc.go) 判断是否允许某个业务动作，安排跨表写入顺序，使用具体 Store 执行事务。看[账号](src/internal/service/account.go)、[授权](src/internal/service/authorization.go)和[令牌](src/internal/service/token.go)。 |
| 持久化 | [dao](src/internal/dao/store.go) 封装 SQLite、初始化与事务，[model](src/internal/model/doc.go) 提供领域数据、有效期常量及格式校验。 |
| 页面 | [模板](src/web/templates)、[静态资源](src/web/static)和[内嵌入口](src/web/embed.go)组成服务端页面。浏览器用 JavaScript 完成初始化和通行密钥交互。 |
| 测试 | [入口](test/main.go)用 Go overlay 将 [test/testdata](test/testdata) 的测试映射回目标 Go 包。依次看路由集成、Service 和 Store 用例。 |

图中用户需要登录并同意。若有效会话和同意均满足，仅在线授权可以直接签码。

```mermaid
sequenceDiagram
    participant B as 浏览器
    participant R as RP 后端
    participant H as OP Handler
    participant S as OP Service
    participant D as SQLite
    B->>R: 在接入站点发起登录
    R-->>B: 跳转到 OP，携带 state 和 PKCE challenge
    B->>H: GET /authorize
    H->>S: StartAuthorization
    S->>D: 校验客户端，保存短期授权流程
    H-->>B: 跳到 OP 登录页
    B->>H: 提交登录与同意
    H->>S: 校验身份、邮箱和授权范围
    S->>D: 完成流程并写入授权码
    H-->>B: 带 code 和 state 跳到 RP 回调
    B->>R: 请求 RP 回调
    R->>H: POST /token，携带 code、verifier 和客户端凭据
    H->>S: ExchangeCode
    S->>D: 消费授权码并写入派生令牌
    S-->>H: 提交成功后返回令牌
    H-->>R: Token 响应
    R-->>B: 验证 ID Token 后建立 RP 会话
```

1. 在 RP 发起登录时，RP 保存 `state`、`nonce`、PKCE verifier 等上下文，浏览器携带公开的 challenge 跳到 OP。OP 先确认 RP 和精确登记的 HTTPS 回调，再判断请求格式、会话、邮箱准入和同意状态。
2. 从 `Handler.Authorize` 跟到 `StartAuthorization`。需要继续交互时，OP 建立有时限的授权流程。后续请求用 `tx` 和对应的流程 Cookie 识别这次授权。跨站表单 POST 先创建流程，再经 303 跳转到 `/authorize/resume` 评估会话，适应浏览器在跨站 POST 上省略 Lax Cookie 的情况。
3. 完成交互后，`AdvanceAuthorization` 或 `DecideConsent` 在写事务里复核最新状态。完成流程与写入授权码一起提交。回调给 RP 时在 query 携带 `code`、`state`、`iss`。RP 核对请求上下文后用后端换码。
4. `ExchangeCode` 同时绑定客户端、回调 URI、授权码和 verifier。消费授权码、写入派生令牌并生成 ID Token 后，事务提交成功才返回结果。RP 用 JWKS 验签并核对声明。读取 UserInfo 时还要确认返回的 `sub` 与 ID Token 一致。

| 值 | 由哪一方校验及用途 |
| --- | --- |
| `state` | OP 要求非空并回传，RP 对照自己保存的值确认回调属于哪次登录。 |
| `nonce` | 当前程序入口启用必填。OP 将其带入 ID Token，RP 对照发起请求时的值。 |
| PKCE `code_challenge` 和 `code_verifier` | 授权请求提交 S256 challenge，后端换码提交 verifier。OP 重新计算后比较。 |
| Cookie 与 CSRF | OP 验证 Cookie 对应的服务端状态，并对敏感浏览器表单检查来源和操作绑定的 CSRF 值。 |
| `iss`、`sub`、`aud` 和 `kid` | RP 根据 `kid` 选择公钥，确认签名、发行者、受众、有效期和认证所需声明，并以 `iss + sub` 持久化账号关联。 |

阅读时区分两个错误层次。格式或业务状态问题通常能得到可解释的页面或协议错误。SQLite、签名和事务提交失败属于基础设施错误。以令牌重用为例，Service 先提交撤销，再向外层返回协议错误。若直接在事务回调返回业务错误，撤销会一起回滚。

## 账号与浏览器会话

### 注册、邮箱与登录方式

- 自助注册默认关闭。启用后用户需确认协议并通过 GinkgoID 自己发出的邮箱验证码，再创建账号。由 CLI 建立的普通账号和首位管理员也要先验证邮箱。未验证时签发 `setup_only` 会话，只用于导向邮箱设置，正式操作需要完成验证并重新登录。
- 新账号从 `066001` 开始按十进制发放主体编号。账号内部主键、公开 `sub` 与受保护操作使用的隐私主体用途不同。用户名仅支持 3–32 个 ASCII 字符，首字符为字母或数字，其余允许字母、数字、点、下划线和连字符。统一转换为小写后检查可用性，改名不改变 `sub`。注销后的用户名有 90 天保留期。显式的 `maintenance migrate-test-subject` 是旧测试账号迁移工具，会改变命中测试账号的旧主体并撤销关联凭据。
- 每账户只有一个已绑定邮箱，邮箱地址通过数据库索引按大小写不敏感规则约束唯一。邮箱域限制可分全局准入和 RP 准入，两者与申请人的 DNS 控制权各自独立。邮箱验证只确认收信能力。换绑核对当前密码、当前绑定与新邮箱挑战，成功换绑按账号范围处理旧凭据。
- 密码仍为账号记录的必需字段，使用 bcrypt 摘要。密码须为无 NUL 的合法 UTF-8，至少 12 个 Unicode 码点且最多 72 字节。普通账号可使用密码、已启用的动态验证码（TOTP）或通行密钥独立登录。管理员可使用密码或通行密钥，现有代码禁止管理员使用 TOTP 直登。
- 在账户的「登录方式」中确认当前密码后，可以设置设备、生成恢复码等。通行密钥通过浏览器 WebAuthn 创建，服务端校验挑战并保存公钥凭据。检测到疑似克隆的通行密钥可在账户页查看冻结状态并删除。恢复码用于重设密码，成功后撤销账号旧会话与派生凭据，并清除原动态验证码、通行密钥及恢复码。
- 账户页提供账号标识、用户名、角色、邮箱状态、最近两次成功登录信息、登录尝试明细与当前授权站点。用户可以改名、改密、换绑及撤回指定 RP 授权。登录、换绑及恢复的判断可沿 [account.go](src/internal/service/account.go)、[email.go](src/internal/service/email.go)和[login_methods.go](src/internal/service/login_methods.go)阅读。

注销申请与撤销共用注册、换绑的来源及邮箱发信额度，另有每账号每 10 分钟 3 次的注销发信限制。单进程同一账号不并发发送注销验证码，重发失败保留原有效码。申请和撤销分别记录，来源沿用每日轮换标识。

验证码挑战绑定用途、浏览器和目标邮箱，部分场景还绑定会话、授权流程或原绑定。应用先通过隐式 TLS SMTP 发送八位验证码，成功后才写入短期挑战。若发送成功但写入失败，该邮件的验证码无法使用。每个挑战最多 10 分钟，最多 5 次错误尝试。发信按来源每 10 分钟 10 次、按邮箱每小时 3 次计数。密钥认证值绑定环节、地址和挑战，库中保存 HMAC。对已有归属的地址，发送安全提醒并返回同形的占位句柄。生产环境的投递成功、耗时和反滥用效果应当实测。

### 密码表单与 HTTPS

密码方式通过同源 `POST /login` 提交原始密码，OP 用 bcrypt 校验，账户表保存密码摘要。浏览器开发者工具可以展示加密前的请求载荷，输入框掩码只影响屏幕显示。需要避免提交账号密码时，可选择已登记的通行密钥。

登录页和表单提交都必须使用 HTTPS。部署时核对请求 URL、证书、TLS 终止位置及代理到 OP 的链路。默认 Compose 将 HTTP 服务发布到主机回环地址，跨主机转发应另行保护。代理、应用日志及监控采集不得保存请求正文、Cookie、Authorization 头或含授权码的完整查询串。排障截图和 HAR 文件须脱敏。参考 [OWASP 认证指南](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#transmit-passwords-only-over-tls-or-other-strong-transport)。

### 浏览器端点

| 方法与路径 | 处理内容 |
| --- | --- |
| `GET /`、`GET /terms`、`GET /privacy`、`GET /developers` | 首页、随二进制内嵌的协议和接入指南。正式部署字段来自项目配置。 |
| `POST /browser/init` | 同源脚本携带初始化请求头建立或复用浏览器标识，成功返回 204，页面刷新后读取 Cookie。 |
| `GET /login`、`POST /login` | 展示登录步骤，处理密码、动态验证码、通行密钥和恢复。与 OIDC 关联时按携带的流程继续。 |
| `GET /register`、`POST /register/email`、`POST /register` | 准备注册表单、发送邮件挑战、校验验证码并创建新账号。 |
| `GET /consent`、`POST /consent` | 展示指定 RP 与请求范围、收集用户决定，提交时再次核验上下文。 |
| `GET /account`、`GET/POST /account/email` | 账号和授权概况，以及邮箱验证或换绑入口。 |
| `GET/POST /account/username`、`/account/password`、`/account/login-methods` | 用正式会话进入账户设置，POST 完成具体维护动作。 |
| `POST /account/consents/{client_id}/revoke`、`POST /logout` | 分别撤回指定接入站授权、退出当前 OP 浏览器。 |

### 有效期与撤销范围

| 记录或凭据 | 期限或规则 |
| --- | --- |
| 浏览器关联 Cookie | 默认 120 天。它标识 OP 中的浏览器配置，登入态另有自己的会话凭据。 |
| 普通账号正式会话 | 30 天。在允许续期的浏览器入口，剩余时间严格少于 29 天时条件续期到距当前时间 30 天。续期不改变 `auth_time`。 |
| 管理员正式会话 | 固定 8 小时。 |
| 邮箱设置会话、授权流程 | 各最多 10 分钟，绑定到授权流程的步骤还要受该流程截止时间约束。 |
| 授权码 | 60 秒且只能兑换一次。 |
| ID Token | 5 分钟，RS256 签名。 |
| Access Token | 10 分钟。离线授权刷新得到的 Access Token 还受该次授权的总截止时间限制。 |
| Refresh Token | 默认不签发。允许离线授权时每次轮换，闲置上限 30 天，单次授权总上限 90 天。 |

- **浏览器退出。** `POST /logout` 在同一事务推进当前浏览器代数，撤销该浏览器历次 OP 会话，以及相关未消费码、派生令牌和待办流程。代数用于让退出前的旧表单失效。另一浏览器中的凭据仍按各自状态使用。
- **改密、恢复、停用。** 凭据失效按账号范围，覆盖多个浏览器。普通改密与使用恢复码重设密码对旧登录方式的处理不同。
- **重新认证。** `prompt=login` 或认证时间过旧时需要新鲜认证。正常重新认证与退出各有不同语义，之前其他 RP 的凭据不会仅因这次同账号重新认证被撤销。
- **撤回指定 RP。** 按账号与客户端撤回同意，使未消费的授权码和派生令牌失效。撤回前的旧同意表单不能继续签码。尚未结束的授权请求可在有效期内刷新，由用户重新确认授权。RP 自己的 Cookie 和本地会话由 RP 管理。已签发的 JWT 可以在 RP 本地验签直至过期，OP 的数据库撤销会立即影响受 OP 控制的接口凭据。

实际常量和条件见 [model](src/internal/model/entities.go)、[session](src/internal/service/session.go)及[撤回逻辑](src/internal/service/authorization.go)。

## OIDC 接口与令牌

当前面向能在服务端保管密钥的 RP，支持 Authorization Code Flow、PKCE S256、`client_secret_basic` 和 RS256。接入从已知 issuer 的 Discovery 开始。当前路由未提供动态客户端注册、WebFinger、Introspection、RP-Initiated Logout、Implicit 或 Hybrid 流程。

| 方法与路径 | 行为 |
| --- | --- |
| `GET /.well-known/openid-configuration` | 返回发现文档，地址始终基于配置的 issuer。默认声明 `authorization_code`、`openid profile`、`code`、`query`、`S256`、`RS256` 和 Basic 客户端认证。启用离线能力后才额外声明相应 scope 和 grant。 |
| `GET /jwks.json` | 发布当前签名公钥与配置的额外公钥。Discovery 和 JWKS 响应的缓存时间为 300 秒。 |
| `GET /authorize`、`POST /authorize` | 验证客户端、精确登记的 `redirect_uri`、`response_type=code` 和 scope、`state`、`nonce`、S256 challenge。GET 用查询参数，POST 用 URL 编码表单。有效回调上的 303 带 `iss` 及成功或失败参数。 |
| `GET /authorize/resume` | 根据句柄和流程 Cookie 恢复授权，确定登录、补邮箱、同意或继续签码。 |
| `POST /token` | URL 编码表单 + Basic。授权码兑换用 `grant_type=authorization_code`、`code`、`redirect_uri`、`code_verifier`。启用的刷新请求用 `grant_type=refresh_token` 和 `refresh_token`，可选收窄 scope。正文拒绝 `client_secret`，如提供 `client_id` 必须与 Basic 一致。 |
| `GET /userinfo`、`POST /userinfo` | 单个 `Authorization: Bearer …`，禁止查询串和非空 POST 正文。返回 `sub`，`profile` 允许返回当前 `preferred_username`。会话续期发生在浏览器入口，UserInfo 只验证 Access Token 和当前准入。 |
| `POST /revoke` | URL 编码表单传 `token`，用 Basic 认证。撤销访问令牌只影响该令牌，撤销归属于客户端的刷新令牌按 `code_id` 撤销同次授权的两类令牌。未知 token 或其他客户端的 token 对认证成功的请求同样返回空成功响应。 |

`openid` 必须请求。`profile` 控制 UserInfo 中的用户名，ID Token 的实现签发 `iss`、`sub`、`aud`、`exp`、`iat`、`auth_time`、`nonce`。邮箱不在当前协议输出中。授权中的 `prompt=none` 不允许交互，可能得到 `login_required`、`interaction_required` 或 `consent_required`。允许的 prompt 值为 `none`、`login`、`consent`，`none` 须单独使用。`max_age` 为 0–315360000 秒的十进制整数，0 要求新鲜认证。例如 `prompt=none&max_age=0` 返回 `login_required`。不可信回调和不支持的 `response_mode` 在 OP 本地报错。

[协议边界和回归命令](docs/1.2.0-工程设计.md#oidc-协议与认证边界)列出签发、刷新、撤销及主动退出时的检查。Discovery 表示全局能力，站点还受当前获批范围限制。

离线授权同时要求服务功能开启、请求包含 `offline_access` 和显式 `prompt=consent`，并在同意页取得独立离线同意。复用旧在线同意不能签发新的离线许可。首次换码可返回 ID Token、Access Token 和条件签发的 Refresh Token。刷新成功只返回新的访问和刷新令牌及相关响应字段。提交成功而刷新响应在途中丢失时，旧刷新凭据已经消费，RP 应串行刷新并通过重新授权恢复。

| 失败场景 | 入口行为 |
| --- | --- |
| Token 或撤销的 Basic 认证失败 | `401 invalid_client`，带 Basic challenge。 |
| 表单、查询或所用 grant 不符合端点要求 | 返回 `400`，例如 `invalid_request`、`unsupported_grant_type`。 |
| 授权码失效、归属或 PKCE 不匹配，或检测到已轮换令牌重用 | Token 返回 `400 invalid_grant`。 |
| 错误或扩大的刷新 scope | 返回 `400 invalid_scope`。 |
| UserInfo 缺凭据或已失效 | 返回 `401`，包含 Bearer challenge。scope 不够时为 `403 insufficient_scope`。 |

实现入口见 [OIDC Handler](src/internal/controller/oidc.go)、[授权 Service](src/internal/service/authorization.go)、[令牌 Service](src/internal/service/token.go)与[签名和 PKCE 原语](src/internal/oidc/oidc.go)。协议对接可查 [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)、[Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)、[RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)、[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)、[RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)和[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)。

## 接入申请和管理端

1. 普通用户验证邮箱后，在账户页提交个人或组织开发者认证。管理员通过后，用户可继续登记精确域名、站点公开说明、HTTPS 回调和请求范围。
2. 申请页给出 TXT 记录名 `_ginkgoid-verify.<申请域名>`，值为 `ginkgoid-verification=<申请编号>`。子域名单独申请。查验成功自动批准，但客户端凭据需要申请人主动领取。超过 30 分钟时，领取入口会在写事务外重新查询 TXT，再重新核对申请快照并更新核验时间。未领取凭据的待处理或已批准申请可以删除。
3. 客户端密钥明文通过一次性页面交付，服务端持久化摘要。申请者可以调整登记回调的路径，协议、主机、端口与查询保留登记值。申请者可暂停、恢复自己暂停的应用或删除。管理员另外可以管理完整客户端策略。暂停或删除联动撤销授权，恢复后需要重新授权。
4. 管理网页和 `/admin/api/clients` 系列接口使用 OP 管理会话；写入还经过对应的请求保护。开发者审核在 `/admin/developers`，申请查看在 `/admin/applications`。完整方法与路径以[路由表](src/internal/router/router.go)为准。申请和策略实现见[开发者服务](src/internal/service/developers.go)、[应用服务](src/internal/service/applications.go)与[客户端服务](src/internal/service/client.go)。

| 管理入口 | 方法 |
| --- | --- |
| `/account/developer`、`/account/apps` | GET 查看开发者状态或应用，使用 `?edit=草稿ID` 回填本人待核验申请。POST 保存后换发 TXT。 |
| `/account/apps/{application_id}`、`/account/apps/credentials/{client_id}` | 前者 POST 提交应用动作，后者 GET 通过一次性凭据句柄展示密钥。 |
| `/admin/clients`、`/admin/clients/{client_id}` | 列表页只读，新增站点走「我的接入申请」。详情页 POST 修改、轮换或变更生命周期。密钥页面为 `GET /admin/clients/{client_id}/secret`。 |
| `GET /admin/developers`、`POST /admin/developers/{user_id}`、`GET /admin/applications` | 审核开发者、查看应用申请。 |
| `/admin/api/clients`、`/admin/api/clients/{client_id}` | 集合 GET/POST，单个 GET/PATCH/DELETE，另有 `POST /admin/api/clients/{client_id}/rotate-secret`。JSON 写操作要求同源和 `X-CSRF-Token`，Service 在事务中重新确认管理员角色。 |

在线同意按账号和客户端保存，结合有效授权范围和告知版本判断是否复用。提交时复核服务端所见的会话、授权流程和版本。离线同意有独立证据，关联到实际签出的码。客户端或 OP 规则变化时，代码根据受影响的范围撤销相应在线同意和凭据，重启时也会处理规则版本变化及关闭的离线能力。

## 数据模型与一致性

[schema.sql](src/internal/dao/schema.sql) 保存 1.2 基线。[策略迁移](src/internal/dao/account_policy.go) 在同一事务内把新库和已识别的存量库升级到 user_version 133。服务和本地运维打开库时均可能触发迁移，预览版请使用隔离副本。SQLite 采用 WAL，连接启用外键、5 秒 busy timeout 和 FULL synchronous。绝对时间以 Unix 秒保存。

| 数据 | 关系和约束 |
| --- | --- |
| `auth_events` | 登录、恢复、邮箱、改密、注销核验及授权结果分开记录。成功记录 90 天，失败按分钟、主体、来源、方式、应用、设备类别和结果合并，保留 30 天。个人包 login_events.json 最多 5000 条，可按末次发生日分段下载（北京时间，含首尾），其他文件不受日期影响。授权、申请、同意历史各最多 1000 条，ZIP 最多 8 MiB，生成时限 15 秒。超限拒绝生成，不截断。失败记录独立写入，管理员通过 `/admin/auth-events` 再认证后按单日查阅最近 50 条，显示进程内失败记录丢弃数。 |
| `users`、`reserved_usernames`、`user_login_activity` | 账号、规范化用户名、公开主体、协议接受、角色和密码摘要。注销名保留记录用带密钥版本的指纹，登录活动保留最近两次成功登录。 |
| `account_subject_sequence` | 主体发号高水位。独立文件与数据库配合，旧业务快照恢复后继续使用最新序列。 |
| `browsers`、`sessions` | 以随机 Cookie 摘要定位记录，浏览器有代数，服务端会话绑定账号和浏览器。 |
| `user_emails`、`email_challenges`、`client_email_policies` | 当前邮箱绑定、短期验证挑战和 RP 准入域。每次绑定有独立 `binding_id`，恢复时用它精确定位原绑定。 |
| `login_totp`、`login_passkeys`、`login_recovery_codes`、`login_challenges` | 动态验证码配置、WebAuthn 公钥凭据、恢复码摘要和短期挑战。 |
| `clients`、`client_applications`、`developer_profiles` | 实际可认证的客户端、申请流程和开发者资格。 |
| `authorization_requests` | 多次 HTTP 请求间的授权流程，保存客户端、回调、scope、浏览器绑定和短期有效期。 |
| `consents`、`consent_events`、`privacy_policy_state` | 当前在线同意、具备保留期限的证据事件和 OP 规则版本。 |
| `authorization_codes`、`access_tokens`、`refresh_tokens` | 授权码关联账号、客户端、会话和 PKCE 等快照。两类令牌以 `code_id` 归到同次授权。部分唯一索引限制每次授权的当前刷新记录。 |
| `rate_limits`、`restore_review` | 应用内固定窗口计数和恢复待验收记录。 |

详见[业务事务与错误处理](docs/1.2.0-工程设计.md#业务事务与错误处理)。会话解析和 UserInfo 各自使用一次读快照。需要滑动续期时，先释放读事务，再按取得写锁后的时间更新。查询故障与会话失效分别处理。

`Store.WithTx` 在即时写事务内运行回调。回调用事务版 Store 查询和更新，能看到本事务尚未提交的数据。先完成耗时的密码比较或 DNS 查询，再在写事务内复核快照和权限。

- 消费授权码时，条件更新仅改变仍未消费、未失效且未到期的记录。更新一行才继续。若写入新令牌失败，消费也回滚。数据库存的是授权码和不透明令牌的摘要。
- 只有客户端、回调和 PKCE 一致的已消费码才能进入重用分支。刷新重用先校验客户端、归属及授权有效状态。撤销按 `code_id` 提交后，应用才返回 `invalid_grant`。同一 RP 的其他授权独立判断。
- 读取时按到期与撤销状态拒绝凭据。后台清理回收达到保留期限的数据。旧刷新记录帮助在授权期限内区分正常轮换和重用。
- 浏览器使用 `Secure`、`HttpOnly`、`SameSite=Lax` 的 `__Host-` Cookie。敏感表单校验来源和操作绑定的 HMAC CSRF。路由统一设置 HSTS 和兜底 CSP，页面按需要使用具体策略。代理信任按直连 peer 的 CIDR 识别。

按 [model 常量](src/internal/model/entities.go)，刷新记录按整次授权的截止时间再加 24 小时清理，授权码和限流窗口也有 24 小时宽限。仍有令牌引用的授权码保留到引用清除。证据事件按类型保留，模型定义了 1 年和 3 年窗口；实际运维应核对业务库、独立日志、备份和请求受理各自的留存。[清理任务](src/internal/dao/cleanup.go)先读取候选，按每批最多 256 条直接记录提交，删除时重新核对到期和引用条件。参见[执行计划与清理成本](docs/1.2.0-工程设计.md#执行计划与清理成本)。

## 配置与部署

### 配置文件和密钥

工具链使用 [go.mod](go.mod) 所列 Go 1.26。应用、签名与邮件配置集中在 OP 的 `.env`。以 [`.env.example`](.env.example) 为模板，真实值留在 Git 忽略的项目配置中。二进制默认读取工作目录的 `.env`，进程环境中的 `GINKGOID_CONFIG_FILE` 可指定整份文件的位置。Compose 只读挂载。容器以 UID/GID 10001 运行，配置可由属主以 `0600` 独占，或以 `0640` 授予对应运行组只读权限。

| 配置 | 当前取值和用途 |
| --- | --- |
| `GINKGOID_ISSUER` | 服务启动必填。规范化 HTTPS origin，仅含主机和可选端口，如 `https://id.example.org`。与 RP 配置一致。 |
| `GINKGOID_LISTEN_ADDR`、`GINKGOID_HOST_PORT` | 应用默认 `:8080`，Compose 发布默认 `127.0.0.1:8080`。HTTPS 由宿主机入口提供。改监听端口时同步核对映射目标。 |
| `GINKGOID_TRUSTED_PROXY_CIDRS` | 受控代理直连应用的 CIDR，只有信任的代理提供的 `X-Real-IP` 用于获取请求来源。 |
| `GINKGOID_DB_PATH`、`GINKGOID_PRIVACY_JOURNAL_PATH` | 默认分别为 `/data/ginkgoid.db`、`/privacy-state/actions.log`，使用绝对路径与独立持久卷。SQLite、WAL、SHM 同卷。 |
| `GINKGOID_SIGNING_KEY_B64`、`GINKGOID_JWKS_EXTRA_PEMS_B64` | 签名私钥为至少 2048 位 RSA PKCS#8 PEM 的标准 Base64。额外公钥为标准 Base64 编码的 SPKI PEM，逗号分隔。 |
| `GINKGOID_PRIVACY_KEYS_JSON` | 必填，含 `active` 和 `keys` 的单行 JSON。每个版本填至少 32 随机字节的十六进制。 |
| `GINKGOID_EMAIL_MODE`、`GINKGOID_ALLOWED_EMAIL_DOMAINS` | 默认 `verified`。切换到 `allowed_domains` 时全局邮箱域列表必填。RP 域策略可以进一步收紧。 |
| `GINKGOID_RP_REDIRECT_HOSTS` | 可选回调主机允许清单，和精确登记的回调 URI 一起核对。 |
| `GINKGOID_ALLOW_REGISTRATION`、`GINKGOID_ENABLE_OFFLINE_ACCESS` | 默认均为 `false`，分别控制自助注册和离线授权。 |
| `GINKGOID_BCRYPT_COST`、`GINKGOID_BCRYPT_MAX_CONCURRENCY` | 默认 `12`、`2`，取值范围分别为 10–14、1–64。 |
| `GINKGOID_REGISTER_LIMIT`、`GINKGOID_REGISTER_WINDOW_SECONDS` | 默认每来源 3600 秒 5 次。 |
| `GINKGOID_LOGIN_LIMIT`、`GINKGOID_LOGIN_WINDOW_SECONDS` | 默认每来源 900 秒 20 次，密码登录另按规范化用户名使用相同额度。成功和失败均计数。其他环节另有独立限流。 |
| `GINKGOID_LOG_LEVEL` | 默认 `info`，支持 `debug`、`info`、`warn`、`error`。 |
| `GINKGOID_DEMO_URL` | 可选独立体验站 HTTPS 地址，配置后在 OP 首页显示入口。 |
| `GINKGOID_ICP_RECORD_NUMBER`、`GINKGOID_PSB_RECORD_NUMBER` | 页面页脚的实际备案展示字段。公安备案标准编号含 14 位数字时生成查询链接。 |
| `GINKGOID_LEGAL_EFFECTIVE_DATE` | 生效日期留空或按 `YYYY-MM-DD` 填。协议和处理规则版本分别取各自 Markdown 第三行修订日期，旧环境变量不再覆盖。修改正文时同步更新日期并执行 `go generate ./docs`。处理规则版本变化会撤销原有授权及令牌。 |
| `GINKGOID_PRIVACY_CONTROLLER_NAME`、`GINKGOID_PRIVACY_CONTACT_EMAIL` | 对外展示的信息处理主体与联系邮箱。 |
| `GINKGOID_PRIVACY_STORAGE`、`GINKGOID_PRIVACY_MAIL_DELIVERY`、`GINKGOID_PRIVACY_DISTRIBUTION` | 按已核实的运行、邮件和分发范围及地域填写。 |

### 邮件配置

| 字段 | 当前取值和用途 |
| --- | --- |
| `GINKGOID_SMTP_PROVIDER` | `custom`、`resend` 或 `aliyun`，使用隐式 TLS SMTP。 |
| `GINKGOID_SMTP_ADDR`、`GINKGOID_SMTP_USER` | custom 填实际 `host:port` 与用户名。resend 预设 `smtp.resend.com:465` 和用户名 `resend`。aliyun 预设 `smtpdm.aliyun.com:465`，用户名与发件地址相同。 |
| `GINKGOID_SMTP_FROM`、`GINKGOID_SMTP_PASSWORD_B64` | 实际允许发信的地址和 SMTP 原始密码的标准 Base64。 |
| `GINKGOID_SMTP_RESEND_FROM`、`GINKGOID_SMTP_RESEND_PASSWORD_B64` | 使用阿里云作为兜底时，同时填写 Resend 已验证的发件地址和 API Key 的标准 Base64。应用优先连接 Resend。 |
| `GINKGOID_SMTP_RESEND_ADDR` | 默认 `smtp.resend.com:465`，支持同一服务的隐式 TLS 替代端口 `2465`，或强制 STARTTLS 的 `587`。 |
| `GINKGOID_SMTP_DAILY_LIMIT`、`GINKGOID_SMTP_ALIYUN_DAILY_LIMIT`、`GINKGOID_SMTP_ALIYUN_TOTAL_LIMIT` | OP 全局每日、阿里云每日、阿里云累计尝试上限，默认 150、100、1900。日预算按 UTC+8 结算。累计预算不会自动复位。 |
| `GINKGOID_EMAIL_HMAC_KEY_B64` | 邮箱验证码认证使用的独立密钥，至少 32 随机字节的标准 Base64。 |

两个 Resend 字段均留空时按已选 SMTP 提供方单独发信。双通道下，连接或认证失败等明确的发信失败可以走阿里云；收件人或正文被永久拒绝、邮件已提交但未得到最终响应、本地拥塞和请求取消均结束本次发送。邮件只用于验证码和安全提醒。

发信前同时使用已有的来源和收件地址限流，绑邮另按已认证账号限制 10 分钟 5 次，全站每 10 分钟最多 30 次。日预算与阿里云累计预算保存在 SQLite，重启和普通限流清理均保留。SMTP 尝试即占额度，避免频繁失败耗尽资源。OP 预算独立于供应商控制台余额，使用旧快照恢复前须核对恢复后可用额度。

Base64 字段和原始凭据同级保密。SMTP 认证和投递需单独实测。见[配置实现](src/internal/config/config.go)和[邮件实现](src/internal/mailer/mailer.go)。

### 启动与探针

先准备实际 `.env` 和持久卷。镜像构建会内嵌网页和数据库结构，运行无需 Node.js。下方 Bash 示例从标准输入提供首位管理员密码。

```bash
docker compose config --quiet
docker compose build

read -r -s -p '初始管理员密码：' ginkgo_admin_password
printf '\n'
printf '%s\n' "$ginkgo_admin_password" |
  docker compose run --rm -T ginkgoid admin bootstrap --username owner --password-stdin
unset ginkgo_admin_password

docker compose up -d
docker compose exec -T ginkgoid /usr/local/bin/ginkgoid healthcheck
```

- `GET /healthz` 返回进程探活状态。 `GET /readyz` Ping SQLite，失败返回 503。Compose 调用 `ginkgoid healthcheck` 请求本机 `/readyz`，空主机与 IPv4 通配地址使用 `127.0.0.1`，IPv6 通配地址使用 `::1`。就绪探针只检查数据库连通，部署入口、邮件和 RP 的实际往返分别验收。
- HTTPS 代理转发到回环端口。核对信任 CIDR、真实来源、限流及来源头。可用 [Nginx 错误页配置](deploy/nginx)，在 `http` 块加载 map，在 HTTPS `server` 配置限流错误页，并用 `proxy_intercept_errors off` 保留应用自己的错误响应和重试时间。
- 核心部署文件为 [Dockerfile](Dockerfile)、[compose.yaml](compose.yaml)。`compose.email.yaml` 保留供既有组合调用，邮件配置已集中。

### 本地账户运维

| 子命令 | 效果 |
| --- | --- |
| `admin bootstrap --username owner --password-stdin` | 初始化首位管理员，再通过浏览器完成邮箱验证。 |
| `admin transfer --from-subject <sub> --to-subject <sub> --action-id <编号>` | 向已验证邮箱并启用的普通账号转交权限，同一事务撤销双方旧凭据。 |
| `user create --username alice --password-stdin` | 为封闭试用创建待验证邮箱的普通账号。 |
| `user reset-password --username alice --password-stdin` | 更新密码、撤销账号旧凭据并清理原登录方式。 |
| `user revoke-sessions --username alice` | 按账号撤销各浏览器会话与派生凭据。 |
| `user set-demo --subject 066002 --clients example-client` | 仅用于已核验的专用演示账号，整体替换白名单并结束原会话。省略 clients 会清空名单。 |
| `user disable --username alice` | 停用账号并撤销凭据，保护最后一个启用管理员。 |
| `user revoke-rp --subject <sub> --client-id <id> --request-id <编号>` | 按用户与客户端撤回授权，可用同一编号核对和重试。 |
| `user delete --subject <sub> --request-id <编号>` | 删除账号及关联数据，独立日志记录待办与完成供恢复重放。 |
| `maintenance reset-rate-limits` | 清空应用限流表。入口代理的计数由入口维护。 |
| `maintenance invalidate-credentials` | 全库失效会话、待办、授权码、令牌以及在线同意。 |
| `maintenance migrate-test-subject --username <测试用户名>` | 旧测试账号主体迁移，影响 RP 的账号关联。 |

参数以 [CLI 实现](src/cmd/ginkgoid/main.go)为准。

## 备份、恢复与密钥轮换

1. **准备一致快照。** 使用 [SQLite Backup API](https://www.sqlite.org/backup.html)或等价方式取得在线一致快照，或停服离线备份并保持数据库和 WAL 一致。记录 schema、issuer、活动 `kid`、密钥版本及独立处置记录覆盖范围。独立发号文件为处置日志文件名加 `.subject-sequence`。恢复业务数据库时继续使用经核对的最新处置日志及发号状态。
2. **还原到隔离环境。** 核对账号停用、改密、改名、邮箱绑定、管理员、RP 状态、回调规则、客户端密钥和签名密钥。程序按现有处置动作重放账号注销及原邮箱绑定等记录。其余运维变更需要查阅独立记录并补做。可能回退的 RP secret 重新轮换并验证。
3. **恢复处置。** 对副本运行 `maintenance restore-backup`。程序检查数据库完整性、外键和发号高水位，重放处置、清理备份内旧登录方式、会话、同意和派生凭据，落库待复核状态。普通 `serve` 会拒绝待复核的库。
4. **实测后登记。** 用 `serve --restore-validation` 启动隔离验收实例，验证新登录、换码、UserInfo，并验证旧 Cookie、码、令牌和已轮换 RP secret 的失效。停止该实例后运行 `maintenance confirm-restore --review-id <验收记录编号>`，再按常规 `serve` 启动。隔离由部署端维持，确认命令记录人工验收编号。
5. **保存可重放的范围。** 处置按主体或旧 `binding_id` 幂等处理，并保留后来的新绑定。独立日志和密钥材料需覆盖仍可还原的快照。已签发 JWT 与 RP 本地会话由 RP 按影响范围处理。

普通账号从 `/account/closure` 申请注销，使用当前密码或近期通行密钥登录加邮箱验证码。申请和撤销都撤销会话、授权及令牌。15 天内重新登录只获得短期受限会话，允许查看进度、下载本人资料、撤销和退出。截止后立即拒绝访问。服务启动及每 10 分钟按截止时间、账号行号轮转处理最多 32 条，每个账号独立事务。失败不阻塞后续批次，轮转到末尾后从头重试。进程重启会重置游标。注销与普通清理各有 15 秒预算。升级前同时备份数据库、处置日志和发号文件，旧版本不能打开新版库。隔离恢复时重放已确认申请和撤销，未确定的冲突需人工核对，禁止开放入口。

普通账号的自主注销状态与权限如下。管理员、演示及受保护账号不开放自主注销。尚有未结申请或未删除的接入应用时，先处理相关业务。

| 阶段 | 登录与授权 | 本人可办理事项 | 后续状态 |
|---|---|---|---|
| 正常且已完成设置 | 按账号策略登录、授权 | 申请注销、下载资料 | 申请成功进入冷静期 |
| 冷静期 | 仅限短期受限登录，不能授权 | 查看进度、下载资料、撤销申请、退出 | 撤销后重新登录，逾期等待清理 |
| 到期等待清理 | 拒绝访问 | 无 | 失败继续等待，成功完成注销 |
| 已注销 | 原账号不可用 | 无 | 按保留策略处理必要记录 |

管理员在账号管理的运行概览中查看注销积压和最长逾期时间。主库大小按 SQLite 页数和页大小计算，不含 WAL。待重放数量为启动检查时的快照。清理结果与邮件调用计数随进程重启重置，邮件调用成功不保证收件人收到。清理失败时检查服务日志中的批次尝试数、失败数及周期清理错误。

邮箱换绑和账号注销先追加 `pending` 并同步刷盘，再提交 SQLite。若写入待办失败，数据库事务回滚；若数据库已提交而完成记账失败，仍有待办可供重放。正常启动和隔离恢复使用不同处理逻辑。隔离恢复对快照中仍匹配原绑定的待办做保守处置，目的是避免快照重新启用已经处置的邮箱。无法核对日志、发号或密钥版本时，先保持入口隔离。

常规签名轮换先发布新公钥，确认 RP 缓存刷新后切换私钥，保留旧公钥至旧 JWT 及允许的时钟偏差窗口结束。怀疑私钥泄漏时应隔离入口、移除相应公钥，用新密钥签名，并与 RP 核对缓存和本地会话。实现见[独立日志](src/internal/journal)、[恢复服务](src/internal/service/maintenance.go)和[签名实现](src/internal/oidc/oidc.go)。

## 测试和封闭验收

### 公开文档与构建

公开页面使用 [docs/generated](docs/generated) 中的 HTML。修改账号服务协议、个人信息处理规则、开发者接入指南或[生成器](docs/internal/docgen)后，在仓库根目录运行以下命令，并把源文和生成结果一起提交。

```sh
go generate ./docs
git diff -- docs/generated
```

普通 Go 构建会直接嵌入现有产物。Docker 构建从三份公开源文重建，CI 按字节核对产物。若本地缺少生成文件，先执行 `(cd docs && go run ./internal/docgen)`。新增公开文章时同步核对源文清单、Dockerfile、嵌入清单和控制器入口。私有部署核对表不参与生成。

### 本地测试与阅读练习

```sh
gofmt -l src docs test
(cd docs && go run ./internal/docgen -check)
go vet ./...
make check  # 格式、文档、go vet 和完整竞态测试
# 分项执行可使用 make test、make test-race、make vet。没有 make 时直接运行以下命令。
go run ./test -race -count=1
CGO_ENABLED=0 go build -trimpath -o /tmp/ginkgoid ./src/cmd/ginkgoid
```

`go run ./test` 创建 Go overlay，将 `test/testdata` 按路径映射回包。`op` 是可选兼容参数。[GitHub Actions](.github/workflows/op-tests.yml)运行竞态测试并检查实际通过用例。修改模板类名或 Tailwind 样式后使用 `npm ci` 和 `npm run build:css` 更新内嵌 CSS。

| 教学练习 | 测试入口 |
| --- | --- |
| 标出浏览器和 RP 后端的请求，追踪授权码从响应进入换码 | [TestRouter_FullOIDCCodeFlowAndRefreshReuse](test/testdata/src/internal/router/integration_test.go)，例如 `go run ./test -run TestRouter_FullOIDCCodeFlowAndRefreshReuse -v`。 |
| 比较同一浏览器和其他浏览器的会话撤销效果 | [TestSessionService_BrowserLogoutCascade](test/testdata/src/internal/service/service_test.go)。 |
| 解释受影响行数怎样保证同一记录只消费一次 | [TestStore_CodeAndRefreshCAS](test/testdata/src/internal/dao/store_test.go)。 |
| 画出备份、账号变更与恢复的时间顺序 | [TestRestoreBackupReplaysPrivacyActions](test/testdata/src/internal/service/maintenance_test.go)。 |
| 核对验证码、跨来源限流、恢复并发及注销回滚 | [账户安全回归测试](test/testdata/src/internal/service/account_security_test.go)和[账户身份与凭据生命周期](docs/1.2.0-工程设计.md#账户身份与凭据生命周期)。 |
| 跟踪设备挑战、动态验证码和恢复码 | [TestPasskeyRegistrationAndLogin、TestPasswordlessTOTPAndRecovery](test/testdata/src/internal/service/login_methods_test.go)。 |

### 维护源码的注释约定

包注释放在包入口并说明职责。导出声明以 Go 标识符开头，用中文解释调用前提、返回与失败副作用。关键分支解释背后的业务理由，比如为什么重查会话、为什么异步依赖移出事务、为什么这个回滚要保留旧状态。协议字段、状态机、SQL 和测试发生变化时，同时更新本 README 对应章节。运行检查时注意 `go test ./...` 不会加载完整 overlay 用例。

### 实际环境验收

| 验收点 | 在候选部署收集的证据 |
| --- | --- |
| 入口与运行 | 核对 DNS、证书、反向代理、探针、IPv4/IPv6、SQLite 运行版本与容器资源上限，验证对外 issuer 及 JWKS。 |
| 两家实际 RP 与浏览器 | 使用实际 RP 库和目标浏览器跑 GET、跨站表单 POST、多标签页、浏览器 Cookie、PKCE、state、nonce、错误回调及未知 kid。 |
| 邮件与账号 | 验证真实 SMTP 认证和投递、过期与重发、换绑及全局与 RP 邮箱域规则。分别核对登记开放和关闭状态。 |
| 设备与会话 | 在目标设备实际完成通行密钥、动态验证码与恢复码验证，核对管理员时效和浏览器退出的影响范围。 |
| 离线能力 | 启用时验证独立同意、串行刷新、响应丢失再授权、同次授权凭据撤销及其他授权隔离。验证关闭后的状态。 |
| 开发者运营 | 真实域名 TXT 核验、超期后重验领取、秘密一次性展示、暂停和删除后授权失效。 |
| 恢复和轮换 | 隔离恢复一份旧备份，验证独立日志、回退状态及人工放行，使用实际 RP 核对密钥轮换和旧凭据失效。 |
| 公开页面与运维受理 | 核对实际主体、联系方式、备案展示、协议、处理地域和请求受理过程。 |

## 上游第三方登录设计

**仍是设计提案。** 当前站内账号必须保存密码摘要，支持按角色使用动态验证码、通行密钥和恢复码。当前数据库结构没有 `password_credentials`、`identity_providers` 或 `external_identities` 表，路由也没有上游登录回调。

| 拟议对象 | 设计目标 |
| --- | --- |
| 站内账号 | 独立登录凭据与账号本体，迁移保留既有 `sub`、账号、已验证邮箱和下游 RP 关联。管理员保留站内恢复方式。 |
| 上游提供方 | 运营者配置固定提供方与信任边界，配置集中于 OP 的项目配置文件。OIDC 外部身份用校验过的 `iss + sub`；其他协议由适配器获得不可变 ID，命名空间包含相应应用或租户边界。 |
| 三方凭据 | 使用不可复用的绑定标识与 `(namespace, external_subject)` 唯一约束，保存账号归属、绑定时间和最近成功使用信息。 |
| 首次登录或绑定 | 提供创建新账户和登录已有账号后主动绑定。新账户独立完成 GinkgoID 邮箱验证并同意协议。上游邮箱、昵称或 `email_verified` 不触发自动合并、绑定或恢复。 |
| 回调 | 按登录、注册、绑定分辨用途，关联短期一次性流程、浏览器与提供方。绑定还复核会话、账号和近期认证，上游 OIDC 方案拟使用授权码、S256 和 nonce，验证签名、固定 issuer、受众与时效。上游令牌用于本次服务端验证，持久化只保留绑定所需数据。 |
| 解绑与停用 | 检查还剩至少一个可用登录方式，撤销由该绑定建立的会话和派生凭据，保存能在旧快照上重放的解绑记录。 |
| 下游 RP | 继续识别 GinkgoID 自己签发的 `iss + sub`。上游登录、OP 会话和下游同意分别处理，按要求校验认证时间。 |

拟按迁移保持既有账号关联、固定提供方和现有账号绑定、首次注册及恢复的顺序推进。届时验证并发跨账户绑定、上游邮箱变化、退出后回调、移除最后一种登录方式、提供方停用、旧快照重放，以及双 RP 授权和撤回的隔离。
