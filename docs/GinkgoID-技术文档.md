# GinkgoID 技术文档

本文说明 GinkgoID 第一阶段的实现、部署操作与验收条件。第 16 节记录按需演进的能力。

## 需要澄清的问题

| 问题 | 本文采用的假设 |
|---|---|
| 【待确认】首批 RP 的形态与回调地址 | 只接入能在服务端保管 secret 的 Web RP，采用 `client_secret_basic` 和 PKCE S256。回调只接受预登记的 HTTPS URI。 |
| 【待确认】注册入口与外网入口 | 应用和 Compose 默认关闭自助注册，封闭试用由本地 CLI 创建账户。生产采用已有 HTTPS 反向代理，Compose 只运行 GinkgoID。 |
| 【待确认】首批 RP 的离线授权需求 | 离线能力默认关闭；启用后仅在明确授权 `offline_access` 时签发 Refresh Token，闲置上限 30 天、单次授权总上限 90 天。重用处置以单次授权为范围。显式登出撤销当前浏览器历次会话派生的两类令牌。暂停的 RP 可恢复，原授权需由用户重新同意。 |
| 【待确认】实际 RP 库所需的可选 OIDC 能力 | 封闭试用支持配置型 Discovery、顶层 GET 或表单 POST Code Flow 和 UserInfo。用首批 RP 的实际库验收 `prompt`、`max_age`、客户端认证和签名轮换，再按实际需求启用离线能力。 |
| 中国大陆公开服务 | 主要在中国大陆提供非经营性服务，运营者确认已有 ICP 备案。正式域名、网站备案号、主办主体、隐私联系方式、RP 功能及实际托管和发信位置待核对，见 §18.6。 |
| 未满 14 周岁用户 | 首期主要面向成年人，暂不开放未满 14 周岁用户注册和使用。开放真实用户前落实注册、人工建号及发现误收后的处置。将来若面向该年龄段，按 §18.6 单独验收。 |

## 1. 项目概述

GinkgoID 是供个人多个网站共用的 OpenID Provider。用户在 OP 注册、登录并授权，网站以 RP 身份接入。系统面向单实例、几百用户，通过 SQLite 持久化用户、会话、授权和 RP 配置。

第一阶段先交付 Authorization Code Flow、PKCE S256、RS256 ID Token、opaque Access Token、SSO、普通账户滑动会话、管理员登记 RP 和本地运维。离线刷新和自助注册作为独立能力，按需求完成各自的验收后开启。标准动态客户端自助注册、WebFinger、Implicit/Hybrid、密码授权、TOTP、跨 RP 登出、Introspection 与高可用留待后续评估。

正式使用账号前必须验证邮箱，含 CLI 开通的普通账号和管理员账号。用户名是全局唯一、可修改的登录名，`sub` 始终不变。显式登出覆盖同一浏览器配置中历次会话，包括重新认证前的会话。

HTTP 适配、业务事务策略、SQL 和密码学原语各有归属。使用 `net/http`、`html/template`、`database/sql` 与 Go 标准密码库，运行时代码直接依赖 `modernc.org/sqlite`、`golang.org/x/crypto/bcrypt` 和用于渲染协议的 Goldmark。首期核心链路（不含测试、模板、SQL 及 §18.4 的邮件验证模块）Go 代码参考 3000–4500 行，不为压缩行数省略 §3.2 注释或分层边界。更换数据库时先重构 `store`，确认多实例需求后再评估 Redis。

先实现模型、迁移、WAL 和 PKCE/RS256 原语，再完成本地账户运维、邮箱验证、会话及管理员登记 RP。随后连通 Discovery、授权码、换码、UserInfo 和登出，用合成账号测试两家 RP 并完成恢复演练。真实用户封闭试用按 §18.6 验收后开放。邮箱验证纳入首期基础验收，离线轮换及公开注册分别按启用范围验收。每条链路合入时运行 §15 对应测试。

## 2. 术语与标准清单

| 术语 | 本项目含义 |
|---|---|
| OP / RP | 身份提供者 GinkgoID / 接入身份服务的网站。 |
| Issuer | RP 预先信任的 OP 标识，和 Discovery、ID Token 中的 `issuer`/`iss` 逐字符一致。 |
| Subject | 用户不可变公开标识 `sub`，同一 issuer 下跨 RP 一致。 |
| ID Token | 签给指定 RP 的 JWT，描述一次用户认证。 |
| Access Token | 访问 UserInfo 的不透明 Bearer 凭据。 |
| Refresh Token | 在原授权范围内获取新凭据的不透明字串，每用一次即轮换。 |
| `state` / `nonce` | RP 生成的请求关联值 / ID Token 与认证请求的关联值。 |
| PKCE / JWKS | 授权码和 verifier 的绑定机制 / OP 的公开签名密钥集合。 |
| Authorization Code | OP 经浏览器交给 RP 的短期一次性凭据。RP 用它和 verifier 从后端交换令牌。 |
| Confidential Client | 能在服务端保管 client secret 的 RP。比如有独立后端的网站，纯浏览器脚本无法承担此角色。 |
| Scope / Claim / Consent | scope 是 RP 请求的访问范围，例如 `profile`；claim 是实际返回的字段，例如 `preferred_username`；consent 是用户允许这一请求的决定。 |
| `offline_access` | 允许 RP 在用户不操作浏览器时继续刷新访问凭据。网站已登录与获得离线授权是两项独立状态。 |
| Opaque Token / 摘要 | opaque token 对调用方是不承载可解析 claims 的随机串。数据库保存其 SHA-256 摘要，收到原串后重新计算摘要查找。 |
| 滑动过期 | 用户有活动时延长会话的有效期。例如周一登录后，第 8 天回访，可将过期时间推进至那次回访之后的 30 天。 |
| 轮换 / 重用 / 墓碑 | 刷新成功替换旧凭据；在授权仍有效时再次收到已轮换的旧凭据，触发同一次授权的处置。数据库保留状态以区分轮换、主动撤销和过期。 |
| `kid` / JWKS | `kid` 告诉 RP 从 JWKS 中选哪把公钥验签。轮换期间同一 JWKS 可以同时发布新旧公钥。 |
| WAL / CAS / CSRF | WAL 是 SQLite 预写日志；CAS 是通过比较旧状态的条件更新抢占一次性操作；CSRF 是诱导已登录浏览器发起非预期的跨站请求。 |

例如，笔记网站是 RP，GinkgoID 是 OP。RP 在重定向用户前生成 `state`、`nonce` 和 `verifier`，把它们保存在自己的短期登录记录。它发给 OP 的是 `state`、`nonce` 和从 verifier 算出的 `challenge`，verifier 只在后端换码时交给 OP。RP 用 `state` 确认回调属于自己发起的请求，用 `nonce` 确认收到的 ID Token 属于这次认证。OP 登录 Cookie 留在 OP 的 origin，RP 完成校验后自行建立网站 session。

| 标准 | 实现章节 |
|---|---|
| [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) | §2 ID Token，§3.1 Code Flow，§5.1/§5.3/§5.4 claims 和 UserInfo，§8 subject，§9 客户端认证，§10.1.1 密钥轮换，§11/§12 离线与刷新，§13 序列化。 |
| [OIDC Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) | §3–§5 元数据、配置请求和字符串比较。 |
| [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) | §2.3.1 客户端密码，§3.1/§3.2 端点与参数，§3.3 scope，§4.1 授权码，§5 响应，§6 刷新。 |
| [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636) · [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) | 前者 §4/§7 PKCE，后者 §2.1、§4.1/§4.5/§4.14.2 授权码、重定向、降级防护和刷新轮换。 |
| [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750) | §2.1、§3、§3.1 Bearer Header 与错误。 |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) · [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) · [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) · [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) · [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) | JWS §3.1/§5.1，JWK §4/§5，JWA §3.3/§6.3.1，JWT §4.1，JWK Thumbprint §3。 |

## 3. 开发规范

### 3.1 命名、错误与 context

- 包名用短小写单词。Go 标识符用 MixedCaps，首字母缩写保持一致，如 `ClientID`、`RedirectURI`、`HTTPServer`。SQL、JSON、表单字段用 snake_case，环境变量用 `GINKGOID_` 前缀。
- 函数接受能表达职责的最小类型。命名区分明文与持久化摘要，例如 `rawRefreshToken`、`tokenHash`。禁止把 secret、Cookie、密码、令牌值或带凭据的原始请求传进日志。
- Store 把 `sql.ErrNoRows` 及明确的唯一键冲突转换为可识别的持久化错误，其他错误用 `fmt.Errorf("轮换刷新令牌: %w", err)` 增加操作上下文。Service 用 `errors.Is` 映射领域错误。Handler 以端点语义映射状态码，客户端只看到稳定、安全的描述。
- 所有 Store 与 Service 方法首参为 `context.Context`。Handler 从 `r.Context()` 传入，自定义超时用 `context.WithTimeout` 并及时取消。SQL 使用 Context 版 API。bcrypt 和 RSA 运算由调用方限制并发和输入规模，完成后检查 context。后台清理由进程生命周期 context 派生。
- 单个 handler ≤80 行、service 方法 ≤50 行、store 方法 ≤30 行，按函数体行数做评审。围绕协议校验、状态决策和写入步骤拆分，避免只为减少行数引入包装。

### 3.2 中文注释规范

| # | 规则与正例 | 反例或易错点 |
|---|---|---|
| 1 | 每个包恰有一个包注释，紧贴 `package` 声明。以 `// Package store 封装 GinkgoID 的全部 SQLite 持久化操作，不包含业务规则。` 为例，包名原样书写，说明职责和依赖边界。 | `// 存储层` 缺包名与职责，或多个文件各写一份包注释。 |
| 2 | 导出的 func、type、const、var 全部以标识符开头、中文句号收尾。正例 `// UserByUsername 按用户名读取用户。记录不存在时返回 ErrNotFound。` | `// 查询用户`。 |
| 3 | 函数注释说明用途、含义不明显的参数和返回值、写库/网络/修改对象等副作用。超过 30 行，在注释中列关键步骤。正例见 §9 的 `RotateRefreshToken` 契约。 | 只写“处理 token”，遗漏事务提交后才返回重用错误的条件。 |
| 4 | 解释原因、约束和坑点。正例 `// 授权码仅保留短窗口，降低码泄露后的可利用时间，见 RFC 6749 §4.1.2。` | `// 设置过期时间为 60 秒`。 |
| 5 | 协议行为标明规范和章节。正例 `// 校验 PKCE S256，见 RFC 7636 §4.6。` | 只写“按标准校验”。 |
| 6 | 导出的 sentinel error 注明返回条件。正例 `// ErrTokenReused 表示所属客户端再次使用已撤销的刷新令牌，且撤销事务已提交。` | `// ErrTokenReused 表示错误。` |
| 7 | 复杂 SQL、并发、安全校验用内联原因注释。SQL 用 `--`，Go 用 `//`。正例见 §11 的条件续期和 CAS。 | 条件更新和提交顺序缺少解释。 |
| 8 | 清除无信息、与实现不一致或用于保留废弃实现的注释。删除的实现通过 Git 历史查阅。 | `// 返回`、`// 循环`、注释掉旧的 SQL。 |
| 9 | 模板用 `{{/* 说明 */}}` 解释非直观布局或条件渲染。正例 `{{/* 仅在本次授权有效且服务端提供流程句柄时渲染 tx。 */}}`。 | 用输出到页面的 HTML 注释记录内部流程。 |
| 10 | 每个测试函数注释标明意图与条款，非协议测试标明本文章节。表驱动 case 通过 `name` 表达场景。正例见 §15。 | case 只写序号，测试函数无注释。 |
| 11 | 注释统一用中文，保留专业术语 token、scope、claim 等原词。 | 整段英文注释或自造术语替代标准名称。 |
| 12 | 提交前通过 gofmt、go vet、revive，开启 `exported`，配置见 §17.5。 | 关闭导出注释检查以绕过失败。 |

Go 列表中的无函数体声明用于描述签名，不能直接作为实现在 Go 文件中编译。一个包内的示例统一落地时，包注释放在 `doc.go`，其余文件只保留各自的标识符注释。

### 3.3 提交流程

使用 `<type>(<scope>): <中文动作描述>`。常用 type 为 `feat`、`fix`、`refactor`、`test`、`docs`、`chore`，scope 取实际模块。示例 `fix(store): 使授权码消费与令牌落库原子化`。迁移和协议行为变更在提交体写明兼容性与回滚办法。提交前运行 §15.3 命令。

## 4. 总体架构

```text
GinkgoID/
├── src/
│   ├── cmd/ginkgoid/
│   ├── internal/
│   │   ├── config/
│   │   ├── model/
│   │   ├── store/migrations/
│   │   ├── journal/
│   │   ├── service/
│   │   ├── oidc/
│   │   ├── mailer/
│   │   ├── handler/
│   │   └── router/
│   └── web/
│       ├── templates/
│       ├── static/
│       └── embed.go
├── test/
│   ├── main.go
│   └── testdata/
│       ├── src/
│       └── demo-oidc-rp/
├── demo-oidc-rp/
├── deploy/nginx/
├── docs/
├── go.mod
├── Dockerfile
└── compose.yaml
```

| 包 | 职责与边界 |
|---|---|
| `src/cmd/ginkgoid` | 加载配置与密钥，初始化日志、数据库、迁移、处置日志、模板和服务，注册路由，管理启动、维护任务及退出。 |
| `src/internal/config` | 环境变量转成受校验的 `Config`，不接触 HTTP 请求和数据库。 |
| `src/internal/model` | 领域值、实体、持久化入参结构，仅用 Go 标准类型。JSON/HTML 表现模型由边界层决定。 |
| `src/internal/store` | SQLite、SQL、DDL、迁移、事务与清理。只有具体 `*Store`，提供带谓词的数据操作。业务授权与错误映射由调用方决定。 |
| `src/internal/journal` | 独立处置日志 `/privacy-state/actions.log` 的跨进程 `flock` 互斥、追加式 JSONL 写入、`fsync` 及待重放记录读取，不接触 HTTP 或 SQL。 |
| `src/internal/service` | 注册登录、会话、客户端管理、授权、令牌及同意策略。调事务与处置日志端口，能看到领域类型与协议原语，不使用 SQL、HTTP Writer 或 HTTP 状态码。 |
| `src/internal/oidc` | PKCE、JWS 签名、JWK 数据转换和标准编码。输入包含密钥与命名声明，无全局可变状态、数据库与 I/O。 |
| `src/internal/mailer` | 为 §18.4 的必需邮箱验证提供标准库隐式 TLS SMTP 传输，由 `main.go` 注入发送函数。 |
| `src/internal/handler` | 解析和限长、Cookie、CSRF 检查、短期内存一次性凭据缓存、必要的 Admin 中间件、模板/静态资源和响应映射。调用 Service，使用 `oidc.JWK` 表示公钥响应，不持有签名私钥。 |
| `src/internal/router` | `http.ServeMux` 方法与 URL 映射的唯一注册点，挂载中间件并把同一套路由反向地址注入 Handler。 |
| `src/web` | 通过 `embed.FS` 提供模板、同源静态样式及浏览器关联初始化脚本，Handler 用 `html/template` 解析模板。 |

```mermaid
flowchart LR
    cmd["src/cmd/ginkgoid"]
    cfg["config"]
    router["router"]
    handler["handler"]
    service["service"]
    store["store"]
    journal["journal"]
    mailer["mailer"]
    model["model"]
    oidc["oidc"]
    web["src/web/templates+static"]
    cmd --> router --> handler --> service --> store --> model
    service --> journal --> model
    cmd --> cfg
    cmd --> mailer
    cmd -. 组装并注入 .-> handler
    cmd -. 组装并注入 .-> service
    cmd -. 组装并注入 .-> store
    cmd -. 组装并注入 .-> journal
    cmd --> web
    handler --> oidc
    service --> oidc
    service --> model
    handler --> model
```

实线表示允许的调用/导入关系，组装线表示入口直接构建下游依赖。路由层用方法路由与 `Request.PathValue`；Handler 接收命名地址拼接重定向。Service 返回业务下一步和已验证的 RP 重定向目标。

`POST /token` 的路径为 `router → handler.Token → service.TokenService.ExchangeCode/RotateRefreshToken → store`。Handler 先校验表单和 Basic 封装，Service 校验客户端、grant 和 PKCE，在一次写事务中消费凭据并建立新凭据。ID Token 由 Service 调用 `oidc` 签名，事务提交后 Handler 才序列化响应。

### 消费者定义接口

Service 以消费端定义未导出的小接口，各接口最多 5 个方法。一个用例可以组合多个小接口或只持有需要的函数，而测试可以用小 fake 注入错误和控制事务提交结果。Store 只定义具体类型与实现。入口调用 `service.NewServices(ctx, st, opts)` 注入 `*store.Store`，生产构造器绑定根 Store 与事务内 Store。详情见 §9。

## 5. 核心流程时序

图中标注的校验点与 §6、§11 的事务契约共同使用。所有浏览器流程由 OP 保管原始授权请求，以随机 `tx` 句柄继续。

### 5.1 授权码 + PKCE 登录

```mermaid
sequenceDiagram
    participant R as RP
    participant B as 浏览器
    participant O as OP Handler / Service
    participant D as SQLite
    R->>B: 生成 verifier、S256、state、nonce，跳转 /authorize
    B->>O: GET /authorize
    O->>D: 检查 RP 状态和完整回调地址，记录绑定浏览器的 pending 请求
    alt 无有效会话或要求主动认证
        O-->>B: 303 /login?tx=…
        B->>O: GET 登录表单，POST 凭据与 CSRF
        O->>D: 限流、bcrypt，事务创建新会话并绑定本次认证
    end
    alt 同意缺失或 prompt 要求 consent
        O-->>B: 303 /consent?tx=…
        B->>O: POST 同意或拒绝
    end
    O->>D: 重检 RP、会话和流程，事务结束请求并签发一次性 code
    O-->>B: 303 已注册回调，携带 code 和原 state
    B->>R: GET 回调
    R->>R: 校验 state 并从本地事务取 verifier 和 nonce
```

初次 `GET /authorize` 先验证唯一的 `client_id` 与 `redirect_uri`，之后才允许向该 URI 返回 OAuth 错误。随后当场评估当前 `__Host-ginkgo_session`、`prompt`、`max_age` 与同版本在线 consent：`prompt=none` 遇到认证、同意或邮箱准入需求时无需创建流程，直接 303 向回调返回相应错误；已满足全部认证和在线同意且无需离线确认时，直接以单事务签发一次性 code 并 303 回跳 RP。仅在需要登录、同意或邮箱绑定交互时，才持久化 pending 请求并下发有效期 10 分钟的专属 `__Host-ginkgo_flow_<tx>` Cookie，直接 303 到对应交互页；登录或绑定完成后经 `/authorize/resume?tx=…` 续接。强制重新认证必须以本次流程新建并记录的 session 为凭据，刷新页面不能满足该条件。任何终态出口（成功签码、用户拒绝、协议错误回跳、`409` 或带原 Cookie 的 `400`）均清除对应的 flow Cookie。〔OIDC Core §3.1.2；RFC 6749 §4.1；RFC 7636 §4〕

### 5.2 自助注册

浏览器领取邮箱验证码后，提交用户名、密码、验证码、年龄及协议确认项、CSRF 与可选 `tx`。服务端校验是否开放、来源、限流和表单，计算 bcrypt，在同一事务消费有效邮箱挑战、创建普通用户并写入已验证邮箱及协议接受记录。注册成功后 303 登录，保留有效的 `tx`。账号登记与邮箱验证详见 §18.4。

### 5.3 授权码交换

RP POST `/token` → Handler 校验表单与 Basic 编码 → Service 校验客户端 → 写事务复核客户端和回调、码的归属、失效状态、邮箱准入及 verifier → 原子消费 code、生成并存储令牌摘要、签名 → COMMIT → 返回。RP 按 Core §3.1.3.7 验证 RS256 签名、`iss`、`aud`、时间与原始 `nonce`。〔Core §3.1.3；RFC 6749 §4.1.3–§4.1.4；RFC 7636 §4.6〕

### 5.4 Refresh Token 刷新与重用检测

离线能力开启时，RP POST `/token` → 校验客户端 → `BEGIN IMMEDIATE` → 校验 token 归属，尝试标记为已轮换 → 影响一行时插入新 Access/Refresh 摘要并提交。发现已轮换凭据重用时，按 §11.2 撤销同次授权的令牌，先提交，再报 `invalid_grant`。RP 按授权串行刷新并原子替换已保存的 token，结果不明确时重新授权。〔RFC 6749 §6；Core §12；RFC 9700 §4.14.2〕

### 5.5 UserInfo 与滑动续期

RP 发 Bearer Header → 查询 Access Token 摘要联表 → 校验未撤销、未过期、RP 启用及 `openid` scope → 返回 `sub` 和按 scope 提供的 claims。RP 必须比对 UserInfo 的 `sub` 与 ID Token。该接口不读取 OP Cookie。〔Core §5.3；RFC 6750 §2.1、§3〕

浏览器访问同源会话页面 → 查询会话 → 普通账户的有效会话在剩余寿命不足 29 天时尝试条件更新 → 只有成功更新才重发 Cookie。管理员会话采用 §12 的固定有效期。授权回跳等跨站导航只在进入 OP 自有页面后尝试续期。

### 5.6 OP 登出、授权撤回与 RP 注册

- 同源 POST 登出时验证浏览器关联 Cookie 和 CSRF，在同一事务关闭该浏览器的待办流程、撤销历次会话，使未消费码失效并撤销派生 Access/Refresh Token。提交后清除会话和相关交互 Cookie，再 303 到登录页。浏览器识别与并发边界见 §11.3。已登录用户也可在账户页单独撤回指定 RP 的授权。
- 管理员登录 → 后台或 API 提交 RP 名称、允许的回调列表及告知与角色元数据 → 校验角色、CSRF 与 URI → 生成 client ID 和 secret → 事务写入摘要 → 当次响应展示明文 secret。RP 接入时从 Discovery 获取协议端点。

## 6. 端点设计

示例域名和凭据均为占位值。所有路径由 Router 显式登记，静态资源只接受 GET，授权与 UserInfo 接受 GET/POST。未知路径返回 404，已知路径方法不符返回 405 和 `Allow`。显式拦截 HEAD，防止 ServeMux 将 HEAD 分派到会创建授权流程的 GET。GET 模式解析 URL query，POST 表单模式只解析 `application/x-www-form-urlencoded` body；`POST /userinfo` 允许空 body 且不强求 `Content-Type`。凭据和协议参数不得混用输入位置，已定义单值字段重复返回 `invalid_request`。表单/JSON 上限 16 KiB，请求目标上限 8 KiB，Header 上限 16 KiB。协议错误码见 §17.1。

### 6.1 公开元数据

| 端点 | 参数 | 成功响应 | 错误 |
|---|---|---|---|
| GET `/.well-known/openid-configuration` | 无 | 200 JSON，完整元数据如下 | 405。启动时配置校验失败则不监听。 |
| GET `/jwks.json` | 无 | 200 JSON，`keys` 为签名公钥集合 | 405。无有效公钥时启动失败。 |

```http
GET /.well-known/openid-configuration HTTP/1.1
Host: id.example.org

HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: public, max-age=300

{
  "issuer": "https://id.example.org",
  "authorization_endpoint": "https://id.example.org/authorize",
  "token_endpoint": "https://id.example.org/token",
  "userinfo_endpoint": "https://id.example.org/userinfo",
  "jwks_uri": "https://id.example.org/jwks.json",
  "scopes_supported": ["openid", "profile"],
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic"],
  "code_challenge_methods_supported": ["S256"],
  "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username"],
  "claims_parameter_supported": false,
  "request_parameter_supported": false,
  "request_uri_parameter_supported": false
}
```

```http
GET /jwks.json HTTP/1.1
Host: id.example.org

HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: public, max-age=300

{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"<指纹>","n":"<模数>","e":"AQAB"}]}
```

配置从受信任的入口配置与路由生成，忽略请求 Host 对 issuer 的影响。示例使用默认配置；启用离线能力后分别增加 `offline_access` 和 `refresh_token`。管理 API 没有标准注册语义，因此元数据省略 `registration_endpoint`。〔Discovery §3、§4；RFC 7517 §5；RFC 9700 §2.1.1〕

### 6.2 GET/POST /authorize

| 参数 | 要求与校验 |
|---|---|
| `response_type`、`response_mode` | 前者必填且为 `code`，后者可省略或为 `query`。 |
| `client_id`、`redirect_uri` | 必填。确认 RP 启用、回调逐字符匹配登记值。 |
| `scope` | 必填，空格分隔且包含 `openid`。缺失或参数重复返回 `invalid_request`；含非 RFC 6749 §3.3 `NQCHAR` 字符或不含 `openid` 返回 `invalid_scope`；识别 `profile`、`offline_access`，忽略其余合法 `NQCHAR` scope，返回实际授予值。 |
| `code_challenge`、`code_challenge_method` | 必填。43 个 base64url 字符、无填充且解码为 32 字节的规范编码，方法固定 `S256`。 |
| `state`、`nonce` | OIDC 建议发送 `state`，Code Flow 的 `nonce` 可选。封闭试用要求两者非空且各 ≤512 字节；若按首批 RP 实际库验收放宽 `nonce` 为可选，仅在请求提供非空 `nonce` 时写入 ID Token。RP 生成、保存并校验；OP 在授权响应中回送 `state`。 |
| `prompt` | 可选。支持 `none`、`login`、`consent`，可同时请求 `login consent`。`none` 与任何其他值同时出现，或包含 `select_account` 等未支持取值时返回 `invalid_request`。 |
| `max_age` | 可选非负十进制整数秒。`0` 强制新认证，过大或格式错误拒绝。 |
| 其他 OIDC 参数 | `display` 缺省或取 `page`。`login_hint`、`ui_locales`、`acr_values` 等建议性提示可忽略。`claims` 不做单独解释，按已有 scope 返回 claims。首期收到 `id_token_hint` 时返回 `invalid_request`，`request`、`request_uri`、`registration` 返回各自的未支持错误。 |
| `offline_access` 条件 | 离线能力关闭或无 `prompt=consent` 时忽略该 scope。两个条件都满足时还须本次明确同意，换码时方可签发 Refresh Token。 |

| 情况 | 响应 |
|---|---|
| 校验通过 | 已满足认证与在线同意且无需离线确认时直接 303 到 RP 回调，query 加 `code` 和同一个 `state`；需要交互时创建 `tx` 并直接 303 到登录页、同意页或邮箱绑定页。 |
| client/回调不可信，或无法唯一解析 | 400 本地错误页，无外部 `Location`。 |
| 不支持请求的 `response_mode` | 400 本地错误页，无外部 `Location`，见 Core §3.1.2.6。 |
| 可信回调上的协议错误 | 303 到回调，query 含 `error`，已唯一解析的 `state` 原样回送；错误为 `invalid_request`、`invalid_scope`、`unsupported_response_type`、`request_not_supported`、`request_uri_not_supported` 或 `registration_not_supported`。 |
| 非交互授权需要登录、同意或邮箱绑定 | 无需创建流程，直接 303 回调，`login_required`、`consent_required` 或 `interaction_required`。 |
| 拒绝、临时不可用、内部失败 | 已确认安全回调时 303 并发送 `access_denied`、`temporarily_unavailable` 或 `server_error`；否则本地响应。 |

构造 Location 时保留注册 URI 已有的 query，追加百分号编码的响应参数，禁止注册 URI 预置 OAuth 响应字段。RP 可发起顶层 GET，或使用 `application/x-www-form-urlencoded` 表单 POST。POST 参数须完全位于表单体，校验通过后以独立短期 Cookie 和 303 跳转到 `GET /authorize/resume?tx=…`，续接页才评估会话，随后按相同授权规则决策。POST 的 `prompt=none` 只使用这个续接步骤，完成后直接回调并清理流程 Cookie。首批 RP 还须验证 `nonce`、`state` 要求和 `prompt=none` 时对 `id_token_hint` 的依赖；必需的兼容能力在接入前补齐。〔Core §3.1.2、§5.5、§11、§13；RFC 6749 §3.1.2、§4.1.2；RFC 7636 §4.3–§4.4〕

```http
GET /authorize?response_type=code&client_id=rp1&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&scope=openid%20profile%20offline_access&prompt=consent&state=rp-state&nonce=rp-nonce&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1
Host: id.example.org

HTTP/1.1 303 See Other
Location: /login?tx=example-flow
Cache-Control: no-store
Set-Cookie: __Host-ginkgo_flow_example-flow=example-flow-cookie; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax
```

### 6.3 POST /token

| 参数 | 要求 |
|---|---|
| Basic `Authorization` | 必填。调用方对 client ID 与 secret 分别 form 编码后再拼冒号、Base64。服务端解码 Basic 后分别 form 解码。 |
| `grant_type` | 必填。`authorization_code` 始终可用；`refresh_token` 仅在离线能力开启时可用。关闭时返回 `unsupported_grant_type`。 |
| `code`、`redirect_uri`、`code_verifier` | 授权码时必填。URI 与签发快照和当前登记值一致，verifier 符合 RFC 7636。 |
| `refresh_token`、`scope` | 刷新时前者必填，后者可选，只能取原授权的非空子集。省略 `scope` 字段时取原 scope；显式传入空串或纯空白 `scope=` 返回 `invalid_scope`。 |

| 响应 | 内容 |
|---|---|
| 200 | JSON 含 `access_token`、`token_type: Bearer`、`expires_in`、`scope`。授权码交换含 `id_token`，获得 offline 授权时含 `refresh_token`。刷新始终返回新 `refresh_token`。 |
| 400 | `invalid_request`、`invalid_grant`、`unsupported_grant_type`、`invalid_scope`。 |
| 401 | `invalid_client`，附 `WWW-Authenticate: Basic realm="ginkgoid-token"`。 |
| 503 / 500 | 内部运营错误 `temporarily_unavailable` / `server_error`，通过请求 ID 关联日志。 |

所有响应含 `Cache-Control: no-store`、`Pragma: no-cache`。Bearer、表单 secret、重复 Authorization、查询串凭据等均不作为客户端认证途径。编码规则与响应字段依据 RFC 6749 §2.3.1、§4.1.3、§5、§6、附录 B，刷新可省略 ID Token 依据 Core §12.2。

以下换码与刷新示例均已开启离线能力，并已取得用户本次明确同意。

```http
POST /token HTTP/1.1
Host: id.example.org
Authorization: Basic cnAxOnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=example-code&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk

HTTP/1.1 200 OK
Cache-Control: no-store
Pragma: no-cache
Content-Type: application/json

{"token_type":"Bearer","access_token":"<access-1>","expires_in":600,"scope":"openid profile offline_access","id_token":"<JWS>","refresh_token":"<refresh-1>"}
```

```http
POST /token HTTP/1.1
Host: id.example.org
Authorization: Basic cnAxOnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=example-refresh-1&scope=openid%20profile

HTTP/1.1 200 OK
Cache-Control: no-store
Pragma: no-cache
Content-Type: application/json

{"token_type":"Bearer","access_token":"<access-2>","expires_in":600,"scope":"openid profile","refresh_token":"<refresh-2>"}
```

### 6.4 GET/POST /userinfo

| 参数 | 要求 |
|---|---|
| `Authorization: Bearer <token>` | 必填，拒绝重复头、空凭据、URI 或表单携带的 Access Token；POST 请求允许空 body（无论是否携带 `Content-Type`），任何非空 body 返回 400 `invalid_request`。 |

| 响应 | 内容 |
|---|---|
| 200 | JSON，必有 `sub`，仅在 `profile` scope 时附 `preferred_username`。 |
| 400 | Bearer `invalid_request`，多个凭据或位置错误。 |
| 401 | 缺少认证时只发送 Bearer challenge，无 `error`；无效、过期或撤销时 Bearer challenge 带 `error="invalid_token"`。 |
| 403 | Bearer challenge 带 `error="insufficient_scope", scope="openid"`。 |
| 503 / 500 | 持久层暂不可用/内部错误。 |

返回私有数据时加 `Cache-Control: no-store`。〔Core §5.3；RFC 6750 §2.1、§3〕

```http
GET /userinfo HTTP/1.1
Host: id.example.org
Authorization: Bearer example-access

HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{"sub":"9DL2i0TeSI7ZvpvlcvHh8A","preferred_username":"alice"}
```

### 6.5 浏览器交互端点

页面为 UTF-8 HTML，浏览器表单用 URL-encoded POST，除 `/static/` 外所有页面禁止缓存。需要会话的页面同时校验会话和浏览器关联 Cookie。表中 `tx` 为授权句柄。先校验 `tx` 是 32 随机字节的规范 base64url 编码，再用它选择唯一的 `__Host-ginkgo_flow_<tx>` Cookie；值为独立随机凭据，服务端同时比对两项摘要。缺失、重复或不匹配时流程失败。每个首次授权使用独立 Cookie 名，同一浏览器两个首次请求的响应可以乱序抵达。流程到达任何终态（签码、拒绝、协议错误回跳、`409` 或带同名 Cookie 的 `400`）均清除本次 Cookie；无 `tx` 时，登录绑定浏览器和代数，注册绑定表单专属 Cookie，邮箱管理绑定当前会话。有 `tx` 的请求始终使用对应流程 Cookie。新授权请求若已携带至少 32 个不同的流程 Cookie 名，则按 §6.2 返回 `temporarily_unavailable`，已有流程仍可完成。

无强制重新认证要求时，若提交登录时同一账户已有有效会话且满足本次 `max_age`，校验本次密码后可沿用该会话，避免另一个页签刚登录便吊销它。同一账户因 `prompt=login`、`max_age` 或独立登录重新认证时，在同一浏览器关联下新建会话并撤销请求携带的旧会话。旧会话的 Access/Refresh Token 和在途未消费码继续有效，显式登出时一并撤销。切换至不同账户时按 §13.1 立即撤销被切换的旧会话派生凭据和未消费码。两个尚无会话 Cookie 的并行登录可在同一浏览器关联下分别创建会话；当前会话以最后设置的会话 Cookie 为准，两个已签发的码各自可以换码。

| 端点 | 参数 | 成功响应 | 错误 |
|---|---|---|---|
| GET `/` | 无 | 200 公开入口，提供登录、账号服务协议及个人信息处理规则链接，主页底部展示网站 ICP 备案号及适用的公安联网备案信息 | 通用运营错误。 |
| GET `/terms` | 无 | 200 可直接查阅的最新账号服务协议、版本和生效日期 | 通用运营错误。 |
| GET `/privacy` | 无 | 200 可直接查阅的最新个人信息处理规则、版本和联系渠道 | 通用运营错误。 |
| GET `/static/{asset}` | path `asset` | 200 嵌入的同源静态样式与浏览器初始化脚本，带 `Cache-Control: public, max-age=3600` 与 `X-Content-Type-Options: nosniff` | 404 未找到，405 方法不符。 |
| POST `/browser/init` | 同源脚本请求，空 body、`X-Ginkgo-Browser-Init: 1` | 204，按 §11.3 建立或复用浏览器关联 Cookie | 403 来源或请求头不符，503 初始化失败。 |
| GET `/authorize/resume` | query `tx`，flow Cookie | 303 登录、同意、邮箱绑定或 RP 回调（POST、登录或绑定完成后续接） | 400 流程无效，可信回调上的认证/同意错误同 §6.2。 |
| GET `/login` | 可选 query `tx` | 200 登录页；已识别浏览器时提供登录及登出表单，否则加载初始化脚本，成功后刷新此页 | 400 流程无效。 |
| POST `/login` | `username,password,csrf`，浏览器关联 Cookie，可选 `tx` | 303 `/authorize/resume?tx=…` 或 `/account`；未验证邮箱的账号仅获得验证用会话并转到 `/account/email` | 400 请求/流程，401 `invalid_credentials`，403 CSRF，409 浏览器登录状态已变化，429 限流。 |
| GET `/register` | 可选 query `tx` | 200 注册页（含服务协议、隐私告知与年满 14 周岁确认项）及 CSRF | 400 流程无效，403 注册关闭。 |
| POST `/register` | `username,password,email_challenge,email_code,accept_terms=on,age_confirm=on,csrf`，可选 `tx` | 303 `/login`，保留有效 `tx` | 400 输入/邮箱挑战/确认项/流程，403 CSRF 或注册关闭，409 `username_unavailable`，429 限流。 |
| GET `/consent` | query `tx`，flow 与 session Cookie | 200，显示实际 RP、用途、方式、字段、当次在线范围、独立处理者单独同意提示及可独立选择的离线用途 | 400 流程无效，303 登录或返回可信 RP 的流程错误。 |
| POST `/consent` | `tx,decision=allow\|deny,csrf`，可选 `offline_decision=allow`，flow 与 session Cookie | 303 RP 回调，允许返回 code，拒绝返回 `access_denied`。省略离线选择时只按在线授权签码 | 400 输入或流程，403 CSRF，409 告知或授权状态已变化。失效会话按流程恢复认证或返回 `login_required`。 |
| GET `/account` | session Cookie | 200 当前账户、改名表单、已授权 RP 列表与一键撤回表单、邮箱管理和注销办理方式、登出表单及管理员入口 | 303 登录或邮箱验证。 |
| POST `/account/username` | `username,current_password,csrf` 与正式会话 Cookie | 303 `/account`，按 §8.1 修改用户名 | 400 格式错误，401 会话无效或密码错误，403 CSRF，409 `username_unavailable` 或旧表单，429 限流。 |
| POST `/account/consents/{client_id}/revoke` | path `client_id`，`csrf` 与 session Cookie | 303 `/account`，同一写事务撤回该 RP 在线及离线授权并撤销双方派生凭据 | 401 会话无效，403 CSRF，404 `client_not_found`。 |
| POST `/logout` | `csrf` 与已识别浏览器的关联 Cookie | 303 登录，清除会话及本次可识别的交互 Cookie | 401 缺失或未知的浏览器关联，403 CSRF，409 表单已经过期；事务失败保留凭据供重试。 |

全部适用 503/500 运营错误和 405。429 附 `Retry-After`。表单取值和来源校验见 §12。`/` 使用精确路由。`/`、`/terms`、`/privacy` 与 `/static/{asset}` 无需登录，无需生成会话或表单 Cookie。首次收集信息前的页面告知和授权要求见 §18.6。

同意页的表单绑定同时覆盖在线及可选离线范围、RP 告知版本、OP 规则版本和当前用户对该 RP 的授权修订号。合法旧表单提交在写事务内复核这些值后返回 409 本地页，提供重新发起授权的指引。重复提交已完成的流程仍按流程无效处理。详见 §9.4 与 §12.2。

```http
GET /login?tx=example-flow HTTP/1.1
Cookie: __Host-ginkgo_flow_example-flow=example-flow-cookie

POST /browser/init HTTP/1.1
Origin: https://id.example.org
X-Ginkgo-Browser-Init: 1

GET /login?tx=example-flow HTTP/1.1
Cookie: __Host-ginkgo_browser=example-browser; __Host-ginkgo_flow_example-flow=example-flow-cookie

POST /login HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_browser=example-browser; __Host-ginkgo_flow_example-flow=example-flow-cookie
Content-Type: application/x-www-form-urlencoded

username=alice&password=example-password&csrf=example-csrf&tx=example-flow

GET /authorize/resume?tx=example-flow HTTP/1.1
Cookie: __Host-ginkgo_flow_example-flow=example-flow-cookie; __Host-ginkgo_session=example-session; __Host-ginkgo_browser=example-browser

GET /register?tx=example-flow HTTP/1.1
Cookie: __Host-ginkgo_flow_example-flow=example-flow-cookie

POST /register/email HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_flow_example-flow=example-flow-cookie
Content-Type: application/x-www-form-urlencoded

email=alice%40example.org&csrf=example-email-csrf&tx=example-flow

POST /register HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_flow_example-flow=example-flow-cookie
Content-Type: application/x-www-form-urlencoded

username=alice&password=example-password&email_challenge=example-challenge&email_code=12345678&accept_terms=on&age_confirm=on&csrf=example-csrf&tx=example-flow

GET /consent?tx=example-flow HTTP/1.1
Cookie: __Host-ginkgo_flow_example-flow=example-flow-cookie; __Host-ginkgo_session=example-session; __Host-ginkgo_browser=example-browser

POST /consent HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_flow_example-flow=example-flow-cookie; __Host-ginkgo_session=example-session; __Host-ginkgo_browser=example-browser
Content-Type: application/x-www-form-urlencoded

tx=example-flow&decision=allow&csrf=example-csrf

GET /account HTTP/1.1
Cookie: __Host-ginkgo_session=example-session; __Host-ginkgo_browser=example-browser

POST /account/consents/rp1/revoke HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_session=example-session; __Host-ginkgo_browser=example-browser
Content-Type: application/x-www-form-urlencoded

csrf=example-revoke-csrf

POST /logout HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_browser=example-browser
Content-Type: application/x-www-form-urlencoded

csrf=example-logout-csrf
```

独立注册页用独立 Cookie 和表单句柄绑定发码及注册确认，多个并行页签各自签名。登录使用已解析的浏览器关联凭据与登录代数，邮箱管理使用当前会话。关联 RP 流程时，这三处仍使用各自的流程 Cookie。来源校验优先校验唯一且精确匹配的 Origin，Origin 缺失时校验唯一的同源 Referer。过期表单提供返回相关入口的链接。

### 开发者认证与接入申请

普通账户从「我的接入申请」进入「开发者认证」，提交个人或组织、名称、联系人、选填主页和接入用途，联系邮箱沿用账号的已验证邮箱。管理员在开发者审核队列核对资料，可以通过或给出拒绝理由。被拒后可补交。普通账户创建和管理 RP 时，服务端在写事务内复核邮箱和开发者权限。

通过认证后，站点的精确域名通过 DNS TXT 核验即自动批准。申请页面随后可启用客户端、领取一次性凭据。开发者可以替换每条回调的路径，保持已核验的域名、协议、端口及查询参数。暂停和删除立即中止待办流程并撤销凭据，恢复后需重新授权。开发者只能管理自己的客户端，管理员暂停的客户端由管理员恢复。

### 6.6 管理页面和 API

均要求管理员 session。页面变更含 `csrf` 字段，JSON 变更用 `X-CSRF-Token`。无会话时页面 GET 303 登录，写页面/API 401 `unauthenticated`，有会话但无管理员权限时 403 `forbidden`。RP 变更在写事务中复核当前管理员或开发者权限。所有响应禁止缓存。

| 端点 | 参数 | 响应 | 端点错误 |
|---|---|---|---|
| GET `/admin/clients` | 无 | 200 列表及新增表单 | 通用鉴权错误。 |
| POST `/admin/clients` | `name,redirect_uris,csrf`，可选 `purpose,contact,privacy_policy_url,separate_handler`。URI 文本域每行一条。 | 303 到一次性凭据页 `/admin/clients/{client_id}/secret?once=…` 展示 secret | 400 输入，403 CSRF。 |
| GET `/admin/clients/{client_id}` | path `client_id` | 200 详情、编辑和操作表单 | 404 `client_not_found`。 |
| GET `/admin/clients/{client_id}/secret` | path `client_id`，query `once` | 200 HTML 当次展示明文 secret，读取即消费 | 404/410 凭据页已过期或已展示。 |
| POST `/admin/clients/{client_id}` | `action=update\|rotate_secret\|pause\|resume\|delete`，`csrf`；update 带 `name,redirect_uris` 及可选 `purpose,contact,privacy_policy_url,separate_handler,refresh_notice` | 轮换 303 到一次性凭据页展示 secret；暂停和恢复 303 详情，删除 303 RP 列表 | 400 输入，403 CSRF，404 未找到，409 `client_disabled`。 |
| GET `/admin/api/clients` | 无 | 200 JSON `{"clients":[…]}` | 通用鉴权错误。 |
| POST `/admin/api/clients` | JSON `name,redirect_uris`，可选 `purpose,contact,privacy_policy_url,separate_handler` | 201 JSON 详情与 `client_secret`，Location 指向详情 API | 400 输入，403 CSRF，415 类型。 |
| GET `/admin/api/clients/{client_id}` | path `client_id` | 200 JSON 详情 | 404 未找到。 |
| PATCH `/admin/api/clients/{client_id}` | JSON 为 `name,redirect_uris,purpose,contact,privacy_policy_url,separate_handler` 至少一个字段、单独或组合 `refresh_notice:true`，或仅 `disabled:true` 暂停、`disabled:false` 恢复 | 200 JSON 详情 | 400 输入，403 CSRF，404 未找到，409 已停用，415 类型。 |
| DELETE `/admin/api/clients/{client_id}` | 无 body，含同源 CSRF | 204，永久关闭接入并撤销凭据 | 403 CSRF，404 未找到。 |
| POST `/admin/api/clients/{client_id}/rotate-secret` | 无 body | 200 JSON `client_id,client_secret` | 403 CSRF，404 未找到，409 已停用。 |

列表和详情含 `client_id,name,redirect_uris,purpose,contact,privacy_policy_url,separate_handler,notice_version,created_at,updated_at,disabled_at`、`allowed_email_domains`，时间为 Unix 秒，未停用时 `disabled_at` 为 null。`purpose`、`contact`、`privacy_policy_url`、`separate_handler` 供授权同意页按 §18.6 展示 RP 用途、联系方式、隐私规则链接、独立处理者单独同意提示及确定同意证据留存策略，文本未填写时返回空字符串，`separate_handler` 默认为 `false`。表中 API 亦适用通用 500/503。行间空行用于分隔独立请求。

管理写入在启用真实用户前须校验 RP 实际处理者名称、用途、联系渠道、隐私规则和接收的字段均与接入登记一致。`name` 用于向用户显示实际接收主体，可附站点名称。实际接收主体变更须停用旧 RP 并重新登记；同一接收主体修改告知内容按 §9.4 生效。登记字段值不变但实际告知发生变化时，管理员可用 `refresh_notice=true` 明确触发同样的版本处置。合成数据环境允许空的告知元数据。

```http
GET /admin/clients HTTP/1.1
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser

POST /admin/clients HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser
Content-Type: application/x-www-form-urlencoded

name=Notes&redirect_uris=https%3A%2F%2Fnotes.example.org%2Fcallback&csrf=example-csrf

GET /admin/clients/rp1 HTTP/1.1
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser

POST /admin/clients/rp1 HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser
Content-Type: application/x-www-form-urlencoded

action=rotate_secret&csrf=example-csrf

GET /admin/api/clients HTTP/1.1
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser

POST /admin/api/clients HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser
X-CSRF-Token: example-api-csrf
Content-Type: application/json

{"name":"Notes","redirect_uris":["https://notes.example.org/callback"]}

GET /admin/api/clients/rp1 HTTP/1.1
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser

PATCH /admin/api/clients/rp1 HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser
X-CSRF-Token: example-api-csrf
Content-Type: application/json

{"disabled":true}

POST /admin/api/clients/rp1/rotate-secret HTTP/1.1
Origin: https://id.example.org
Cookie: __Host-ginkgo_session=example-admin; __Host-ginkgo_browser=example-browser
X-CSRF-Token: example-api-csrf
```

## 7. 数据模型

DDL 位于 `src/internal/store/migrations/001_init.sql`。表使用 SQLite STRICT，时间统一 INTEGER Unix 秒，空值表示未发生。生成随机凭据后计算 SHA-256，将 32 字节摘要绑定为 BLOB。URI 列保存完整字符串数组，Service 在写入前逐项验证，Store 解码失败视为数据错误。scope 保存按固定顺序输出的集合，时间比较统一采用 `expires_at > now`。

```sql
-- 记录已提交的迁移版本，迁移执行器在应用编号脚本前创建该表。
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
) STRICT;

-- 上一次启用的 OP 规则版本，用于启动前完成版本变更处置。
CREATE TABLE privacy_policy_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_version TEXT NOT NULL
) STRICT;

-- 保存本地账户及其停用状态、服务协议确认版本与不可变公开 subject。
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    subject TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE COLLATE BINARY,
    password_hash BLOB NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    terms_version TEXT NOT NULL,
    terms_accepted_at INTEGER NOT NULL,
    totp_secret BLOB,
    totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
    disabled_at INTEGER,
    created_at INTEGER NOT NULL
) STRICT;

-- 在有限冷却期内保留注销用户名的带密钥指纹，避免被重新注册冒充。
CREATE TABLE reserved_usernames (
    key_version TEXT NOT NULL,
    username_mac BLOB NOT NULL CHECK (length(username_mac) = 32),
    reserved_until INTEGER NOT NULL,
    PRIMARY KEY (key_version, username_mac)
) STRICT;
CREATE INDEX reserved_usernames_exp_idx ON reserved_usernames(reserved_until);

-- 保存管理员登记的 RP、当前客户端 secret 摘要、处理者角色及授权页展示所需的告知元数据。
CREATE TABLE clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    secret_hash BLOB NOT NULL CHECK (length(secret_hash) = 32),
    redirect_uris_json TEXT NOT NULL CHECK (
        CASE WHEN json_valid(redirect_uris_json)
            THEN json_type(redirect_uris_json) = 'array' AND json_array_length(redirect_uris_json) > 0
            ELSE 0 END
    ),
    purpose TEXT NOT NULL DEFAULT '',
    contact TEXT NOT NULL DEFAULT '',
    privacy_policy_url TEXT NOT NULL DEFAULT '',
    separate_handler INTEGER NOT NULL DEFAULT 0 CHECK (separate_handler IN (0, 1)),
    notice_version INTEGER NOT NULL DEFAULT 1 CHECK (notice_version >= 1),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    disabled_at INTEGER
) STRICT;

-- 标识同一浏览器配置中的历次登录，并用代数区分登出前后的表单。
CREATE TABLE browsers (
    id INTEGER PRIMARY KEY,
    cookie_hash BLOB NOT NULL UNIQUE CHECK (length(cookie_hash) = 32),
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX browsers_exp_idx ON browsers(expires_at);

-- 保存浏览器会话与认证时间，保留历史密码确认字段兼容旧库。
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    session_hash BLOB NOT NULL UNIQUE CHECK (length(session_hash) = 32),
    user_id INTEGER NOT NULL REFERENCES users(id),
    browser_id INTEGER NOT NULL REFERENCES browsers(id),
    setup_only INTEGER NOT NULL DEFAULT 0 CHECK (setup_only IN (0, 1)),
    auth_time INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > auth_time),
    admin_verified_at INTEGER CHECK (admin_verified_at >= auth_time),
    revoked_at INTEGER
) STRICT;
CREATE INDEX sessions_exp_idx ON sessions(expires_at);
CREATE INDEX sessions_browser_idx ON sessions(browser_id);

-- 保存短期授权交互，请求以独立的流程 Cookie 和一次性句柄共同绑定。
CREATE TABLE authorization_requests (
    id INTEGER PRIMARY KEY,
    tx_hash BLOB NOT NULL UNIQUE CHECK (length(tx_hash) = 32),
    browser_hash BLOB NOT NULL CHECK (length(browser_hash) = 32),
    browser_id INTEGER REFERENCES browsers(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT NOT NULL,
    nonce TEXT NOT NULL,
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) = 43),
    notice_version INTEGER NOT NULL,
    policy_version TEXT NOT NULL,
    prompt TEXT NOT NULL,
    max_age INTEGER CHECK (max_age >= 0),
    reauth_session_id INTEGER REFERENCES sessions(id),
    expires_at INTEGER NOT NULL,
    finished_at INTEGER
) STRICT;
CREATE INDEX auth_requests_exp_idx ON authorization_requests(expires_at);
CREATE INDEX auth_requests_session_idx ON authorization_requests(reauth_session_id);
CREATE INDEX auth_requests_browser_idx ON authorization_requests(browser_id);

-- 保存可复用的在线同意，以及撤回后作废旧表单所需的修订号。
CREATE TABLE consents (
    user_id INTEGER NOT NULL REFERENCES users(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    scope TEXT NOT NULL,
    notice_version INTEGER NOT NULL,
    policy_version TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    granted_at INTEGER,
    CHECK ((scope = '' AND granted_at IS NULL) OR (scope <> '' AND granted_at IS NOT NULL)),
    PRIMARY KEY (user_id, client_id)
) STRICT;

-- 最少同意证据。与业务停用、注销和在线同意缓存的期限分开管理。
CREATE TABLE consent_events (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    key_version TEXT NOT NULL,
    subject_mac BLOB NOT NULL CHECK (length(subject_mac) = 32),
    event_type TEXT NOT NULL CHECK (event_type IN ('rp_online', 'rp_offline', 'rp_withdraw', 'email_bind', 'email_withdraw')),
    client_id TEXT,
    notice_version INTEGER,
    policy_version TEXT NOT NULL,
    notice_snapshot_json TEXT NOT NULL CHECK (json_valid(notice_snapshot_json)),
    request_id TEXT UNIQUE,
    retain_on_account_delete INTEGER NOT NULL DEFAULT 0 CHECK (retain_on_account_delete IN (0, 1)),
    occurred_at INTEGER NOT NULL,
    retain_until INTEGER NOT NULL CHECK (retain_until > occurred_at)
) STRICT;
CREATE INDEX consent_events_exp_idx ON consent_events(retain_until);
CREATE INDEX consent_events_subject_idx ON consent_events(key_version, subject_mac);

-- 保存一次性授权码的绑定快照，耗用后作为派生令牌的授权记录。
CREATE TABLE authorization_codes (
    id INTEGER PRIMARY KEY,
    code_hash BLOB NOT NULL UNIQUE CHECK (length(code_hash) = 32),
    client_id TEXT NOT NULL REFERENCES clients(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    session_id INTEGER NOT NULL REFERENCES sessions(id),
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    nonce TEXT NOT NULL,
    code_challenge TEXT NOT NULL CHECK (length(code_challenge) = 43),
    offline_consent_event_id BLOB CHECK (length(offline_consent_event_id) = 16),
    auth_time INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    used_at INTEGER,
    invalidated_at INTEGER,
    CHECK (used_at IS NULL OR invalidated_at IS NULL)
) STRICT;
CREATE INDEX codes_client_idx ON authorization_codes(client_id);
CREATE INDEX codes_user_idx ON authorization_codes(user_id);
CREATE INDEX codes_session_idx ON authorization_codes(session_id);
CREATE INDEX codes_exp_idx ON authorization_codes(expires_at);

-- 保存 UserInfo 凭据的摘要、实际 scope 和撤销状态。
CREATE TABLE access_tokens (
    token_hash BLOB NOT NULL PRIMARY KEY CHECK (length(token_hash) = 32),
    code_id INTEGER NOT NULL REFERENCES authorization_codes(id),
    scope TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    revoked_at INTEGER
) STRICT;
CREATE INDEX access_code_idx ON access_tokens(code_id);
CREATE INDEX access_exp_idx ON access_tokens(expires_at);

-- 同一 code_id 标识一次授权；分别记录轮换与主动撤销。
CREATE TABLE refresh_tokens (
    token_hash BLOB NOT NULL PRIMARY KEY CHECK (length(token_hash) = 32),
    code_id INTEGER NOT NULL REFERENCES authorization_codes(id),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    grant_expires_at INTEGER NOT NULL CHECK (grant_expires_at >= expires_at),
    rotated_at INTEGER,
    revoked_at INTEGER
) STRICT;
CREATE INDEX refresh_code_idx ON refresh_tokens(code_id);
CREATE INDEX refresh_grant_exp_idx ON refresh_tokens(grant_expires_at);
CREATE UNIQUE INDEX refresh_current_per_grant_idx ON refresh_tokens(code_id)
WHERE rotated_at IS NULL AND revoked_at IS NULL;

-- 保存 SQLite 固定窗口限流计数，key 包含操作类别和规范化来源，按窗口结束时间计算保留期。
CREATE TABLE rate_limits (
    key TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    window_end INTEGER NOT NULL CHECK (window_end > window_start),
    count INTEGER NOT NULL CHECK (count > 0),
    PRIMARY KEY (key, window_start)
) STRICT;
CREATE INDEX rate_window_idx ON rate_limits(window_end);
```

外键约束保持关联数据自然存续。清理以子表优先，RP 停用保留记录，账号删除按 §18.6 的用户权利流程执行。同意证据的主体采用 §14.1 的带版本 MAC，与业务外键分离。连接层配置 WAL、`foreign_keys=ON`、`busy_timeout=5000` 毫秒、`synchronous=FULL`。WAL 在启动时检查实际模式，`foreign_keys`、`busy_timeout`、`synchronous` 通过 driver DSN 在每条连接生效。SQLite 每次只有一个 writer，WAL 允许 reader 并行。数据库与 WAL 放在同一持久卷。依赖锁定和 SQLite 内核版本验收见 §14.2。 [SQLite WAL](https://www.sqlite.org/wal.html) · [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite)

```text
file:/data/ginkgoid.db?_txlock=immediate&_pragma=foreign_keys(ON)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)
```

示例使用固定路径。实现以文件 URI 规则编码配置路径，避免文件名里的 query 或 fragment 字符影响驱动参数。上述基础 DDL 为首个版本的契约。若已部署更早的内部原型，以追加迁移更新结构。历史会话没有可信浏览器关联时，在迁移中撤销旧会话、未消费码和派生凭据，用户重新登录后建立关联。上线前清理原型的未版本化同意，重新取得需要的同意。

## 8. Store 层设计

使用 `database/sql` 和带参数的 SQL。下列 SQL 的 `:name` 用 `sql.Named("name", value)` 绑定，列名仅从静态语句选择。读取单行未命中返回 `ErrNotFound`，唯一用户名冲突返回 `ErrConflict`。插入应产生一行，通过 `RETURNING` 或检查受影响行数确认；单行条件写统一返回受影响行数并拒绝大于 1；批量撤销允许 0 行。任何 `RowsAffected()` 自身报错都按写入失败处理。

```go
// Package store 封装 GinkgoID 的全部 SQLite 持久化操作，不包含业务规则。
package store

// Open 建立连接池、验证 WAL 模式并返回根 Store；失败时关闭已打开的连接。
func Open(ctx context.Context, path string) (*Store, error)

// Close 关闭连接池，应在 HTTP 和清理任务停止后调用。
func (s *Store) Close(ctx context.Context) error

// Migrate 在写事务内应用内置迁移，成功后记录版本。
func (s *Store) Migrate(ctx context.Context, now int64) error

// WithTx 在立即写入事务内执行 fn，回调成功时提交，其他情况回滚。
func (s *Store) WithTx(ctx context.Context, fn func(*Store) error) error

// PolicyVersion 读取上一次生效的 OP 隐私规则版本，首次启动尚未初始化时返回 ErrNotFound。
func (s *Store) PolicyVersion(ctx context.Context) (string, error)

// SetPolicyVersion 写入或更新当前生效的 OP 隐私规则版本。
func (s *Store) SetPolicyVersion(ctx context.Context, version string) error

// Cleanup 清理达到指定截止点的记录，在一个事务内按外键依赖顺序删除。
func (s *Store) Cleanup(ctx context.Context, limits model.CleanupLimits) error
```

```sql
-- Open 在任何业务事务之前切换并核对 WAL，其他连接参数由 DSN 应用。
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys;
PRAGMA busy_timeout;
PRAGMA synchronous;

-- Migrate 在同一事务读取与登记版本，中间执行 §7 的待应用 DDL。
SELECT version FROM schema_migrations ORDER BY version;
INSERT INTO schema_migrations(version, applied_at) VALUES (:version, :now);

-- PolicyVersion / SetPolicyVersion 用于启动时比对与推进 OP 隐私规则版本。
SELECT policy_version FROM privacy_policy_state WHERE id = 1;
INSERT INTO privacy_policy_state(id, policy_version) VALUES (1, :policy_version)
ON CONFLICT(id) DO UPDATE SET policy_version = excluded.policy_version;

-- WithTx 使用 _txlock=immediate 的 db.BeginTx 处理以下事务边界。
BEGIN IMMEDIATE;
-- 回调成功才提交；回调错误、异常或取消应确保回滚。
COMMIT;

-- Cleanup 优先回收无后续读写用途的子记录，再删除授权与会话。
DELETE FROM authorization_requests WHERE expires_at <= :now;
DELETE FROM email_challenges WHERE expires_at <= :now;
DELETE FROM access_tokens WHERE expires_at <= :now;
DELETE FROM refresh_tokens WHERE grant_expires_at <= :refresh_before;
DELETE FROM authorization_codes
WHERE expires_at <= :code_before
  AND NOT EXISTS (SELECT 1 FROM access_tokens a WHERE a.code_id = authorization_codes.id)
  AND NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.code_id = authorization_codes.id);
DELETE FROM sessions
WHERE (expires_at <= :now OR revoked_at IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM authorization_codes c WHERE c.session_id = sessions.id)
  AND NOT EXISTS (
    SELECT 1 FROM authorization_requests r WHERE r.reauth_session_id = sessions.id
  );
DELETE FROM browsers
WHERE expires_at <= :now
  AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.browser_id = browsers.id)
  AND NOT EXISTS (SELECT 1 FROM authorization_requests r WHERE r.browser_id = browsers.id);
DELETE FROM rate_limits WHERE window_end <= :rate_before;
DELETE FROM reserved_usernames WHERE reserved_until <= :now;
DELETE FROM consent_events WHERE retain_until <= :now;
```

`Close` 释放 `*sql.DB`，没有对应 SQL。迁移执行器先创建 `schema_migrations`，检查没有未知版本或缺号后执行嵌入的编号 SQL。`002_email.sql` 是首期必需迁移，`Cleanup` 在同一事务清理邮箱挑战。Driver 连接池最多 4 条连接，回调只操作借出的同一个 `*Store` 事务视图，禁止嵌套 `WithTx` 或回调内使用根 Store。任何 panic 保留原语义，由延迟 Rollback 回收事务。跨请求不可复用事务视图。每 10 分钟执行一次清理，`refresh_before=now-86400`、`code_before=now-86400`、`rate_before=now-86400`。长事务通过监控写入时延发现，清理语句必要时按主键有界分批。

### 8.1 用户、会话和限流

```go
// CreateUser 插入含密码摘要的账户并返回内部 ID，用户名已存在时返回 ErrConflict。
func (s *Store) CreateUser(ctx context.Context, user model.User) (int64, error)

// UsernameReserved 检查一个版本的用户名指纹是否仍在保留期内。
func (s *Store) UsernameReserved(ctx context.Context, keyVersion string, usernameMAC [32]byte, now int64) (bool, error)

// ReserveUsername 记录一个已注销用户名的指纹及原始到期时间。
func (s *Store) ReserveUsername(ctx context.Context, keyVersion string, usernameMAC [32]byte, until int64) error

// UserByUsername 按规范化用户名读取认证字段，未找到返回 ErrNotFound。
func (s *Store) UserByUsername(ctx context.Context, username string) (model.User, error)

// UserByID 按内部 ID 读取账户与当前角色，未找到返回 ErrNotFound。
func (s *Store) UserByID(ctx context.Context, id int64) (model.User, error)

// ListUserIdentities 列出全部账户的内部 ID、公开 subject 和用户名，供备份恢复重放匹配 subject_mac。
func (s *Store) ListUserIdentities(ctx context.Context) ([]model.UserIdentity, error)

// UpdateUserPassword 更新指定用户的密码摘要，返回影响行数。
func (s *Store) UpdateUserPassword(ctx context.Context, id int64, passwordHash []byte) (int64, error)

// UpdateUsername 在当前用户名匹配时写入新名称，唯一约束冲突返回 ErrConflict。
func (s *Store) UpdateUsername(ctx context.Context, id int64, currentUsername, newUsername string) (int64, error)

// DisableUser 标记尚未停用的用户为停用状态，返回影响行数。
func (s *Store) DisableUser(ctx context.Context, id, now int64) (int64, error)

// DeleteUser 按外键顺序删除指定用户及其关联会话、同意和授权记录。
func (s *Store) DeleteUser(ctx context.Context, id int64) error

// AdminExists 查询当前是否存在管理员账户，用于初始化事务。
func (s *Store) AdminExists(ctx context.Context) (bool, error)

// InsertSession 写入新会话并返回内部会话 ID。
func (s *Store) InsertSession(ctx context.Context, session model.Session) (int64, error)

// SessionByHash 读取会话状态，包含已撤销或已过期记录。
func (s *Store) SessionByHash(ctx context.Context, hash [32]byte) (model.Session, error)

// RenewSession 推进仍有效且早于续期阈值的会话过期时间，返回影响行数。
func (s *Store) RenewSession(ctx context.Context, id, now, expiresAt, renewBefore int64) (int64, error)

// RevokeSession 标记尚未撤销的会话，返回影响行数。
func (s *Store) RevokeSession(ctx context.Context, id, now int64) (int64, error)

// RevokeUserSessions 撤销指定用户尚未撤销的全部会话，返回影响行数。
func (s *Store) RevokeUserSessions(ctx context.Context, userID, now int64) (int64, error)


// IncrementRateLimit 原子累加指定窗口的计数，返回写入后的计数。
func (s *Store) IncrementRateLimit(ctx context.Context, key string, start, end int64) (int64, error)
```

```sql
-- 创建和改名路径先在同一写事务检查各有效密钥版本的用户名保留记录。
SELECT EXISTS (
    SELECT 1 FROM reserved_usernames
    WHERE key_version = :key_version AND username_mac = :username_mac AND reserved_until > :now
);

-- CreateUser 依赖数据库唯一约束裁决并发注册，并持久化服务协议版本与接受时间。
INSERT INTO users(subject, username, password_hash, is_admin, terms_version, terms_accepted_at, created_at)
VALUES (:subject, :username, :password_hash, :is_admin, :terms_version, :terms_accepted_at, :now) RETURNING id;

-- 目标账号由会话中的内部 ID 确定，当前名称用于检测并发改名。
UPDATE users SET username = :new_username WHERE id = :id AND username = :current_username;

-- UserByUsername 读取认证所需字段，密码摘要仅留在业务边界内。
SELECT id, subject, username, password_hash, is_admin, disabled_at
FROM users WHERE username = :username;

-- UserByID 用当次读取的角色授权，避免使用 Cookie 中的角色快照。
SELECT id, subject, username, is_admin, disabled_at FROM users WHERE id = :id;

-- ListUserIdentities 供恢复重放扫描匹配单向 HMAC 标识。
SELECT id, subject, username FROM users ORDER BY id;

-- UpdateUserPassword 与 DisableUser 在同一写事务配合凭据撤销执行。
UPDATE users SET password_hash = :password_hash WHERE id = :id;
UPDATE users SET disabled_at = :now WHERE id = :id AND disabled_at IS NULL;

-- AdminExists 与 CreateUser 放在同一立即事务，避免重复 bootstrap。
SELECT EXISTS(SELECT 1 FROM users WHERE is_admin = 1);

-- InsertSession 认证和续期分别记录，auth_time 此后保持不变。
INSERT INTO sessions(session_hash, user_id, browser_id, setup_only, auth_time, expires_at)
VALUES (:hash, :user_id, :browser_id, :setup_only, :now, :expires_at) RETURNING id;

-- SessionByHash 显式返回状态，让 Service 决定过期和权限。
SELECT id, user_id, browser_id, setup_only, auth_time, expires_at, revoked_at
FROM sessions WHERE session_hash = :hash;

-- 管理员会话不滑动；账户停用后不能续期。
UPDATE sessions SET expires_at = :expires_at
WHERE id = :id AND expires_at < :renew_before
  AND expires_at > :now AND revoked_at IS NULL AND setup_only = 0
  AND EXISTS (
      SELECT 1 FROM users WHERE id = sessions.user_id AND is_admin = 0 AND disabled_at IS NULL
  );

-- RevokeSession / RevokeUserSessions 可安全重试，撤销时不覆盖原始时间。
UPDATE sessions SET revoked_at = :now WHERE id = :id AND revoked_at IS NULL;
UPDATE sessions SET revoked_at = :now WHERE user_id = :user_id AND revoked_at IS NULL;

-- 管理员确认密码后更换 Cookie 凭据，保留原会话 ID 和截止时间。


-- IncrementRateLimit 依靠唯一键和 UPSERT 串行递增，RETURNING 给出本次额度。
INSERT INTO rate_limits(key, window_start, window_end, count) VALUES (:key, :start, :end, 1)
ON CONFLICT(key, window_start) DO UPDATE SET count = rate_limits.count + 1
RETURNING count;
```

本地账户运维按 §14.3 在一次写事务内按用户更新密码摘要或停用时间，撤销所有会话和派生凭据，并通过 `invalidated_at` 使未消费的授权码失效。撤销时清理已关联这些会话的授权流程和邮箱挑战。登录和管理员重新认证在 bcrypt 完成后，写事务内重读账户状态和密码摘要，确认校验的是当前摘要，再写入会话。登录同时比对用于认证的规范化用户名，改名前查到的旧用户名不能通过改名后的事务复核。

**修改用户名。** 复用 §13.2 的规范化和当前密码限流。表单签名绑定渲染时的现用户名。写事务重读正式会话、当前密码摘要和用户名，检查注销名称保留记录，再用 `users.username` 的唯一约束裁决冲突。规范化后与现名相同可直接成功；并发改名的旧表单返回 409。改名提交后旧用户名不再登录此账号，可以被其他用户使用；有独立注销保留记录的名称仍按原有效期限制。改名保留账户的内部 ID、`sub`、会话和授权，UserInfo 在 `profile` 授权下返回查询时的用户名。RP 必须用 `iss + sub` 关联账号。

### 8.2 RP、浏览器流程与同意记录

```go
// ClientByID 读取一个 RP 的配置及认证摘要，未找到返回 ErrNotFound。
func (s *Store) ClientByID(ctx context.Context, id string) (model.Client, error)

// ListClients 以创建时间和 ID 排序列出 RP 的可显示字段。
func (s *Store) ListClients(ctx context.Context) ([]model.Client, error)

// InsertClient 保存由 Service 验证的 RP 配置及 secret 摘要。
func (s *Store) InsertClient(ctx context.Context, client model.Client) error

// UpdateClient 写入同一事务中读取并修改的 RP 配置，返回影响行数。
func (s *Store) UpdateClient(ctx context.Context, client model.Client) (int64, error)

// InsertFlow 保存已验证的授权请求快照及浏览器绑定。
func (s *Store) InsertFlow(ctx context.Context, flow model.AuthorizationRequest) error

// FlowByHash 读取指定浏览器的流程快照，绑定不符时返回 ErrNotFound。
func (s *Store) FlowByHash(ctx context.Context, txHash, browserHash [32]byte) (model.AuthorizationRequest, error)

// BindFlowSession 在流程有效时记录本次新建的 session ID，返回影响行数。
func (s *Store) BindFlowSession(ctx context.Context, id, sessionID, now int64) (int64, error)

// FinishFlow 标记流程已完成，返回影响行数。
func (s *Store) FinishFlow(ctx context.Context, id, now int64) (int64, error)

// AbortClientFlows 关闭指定 RP 尚未结束的待办授权流程，返回影响行数。
func (s *Store) AbortClientFlows(ctx context.Context, clientID string, now int64) (int64, error)

// AbortOfflineFlows 关闭包含 offline_access 范围的待办授权流程，返回影响行数。
func (s *Store) AbortOfflineFlows(ctx context.Context, now int64) (int64, error)

// ConsentByPair 按用户与 RP 查询在线授权范围，未找到返回 ErrNotFound。
func (s *Store) ConsentByPair(ctx context.Context, userID int64, clientID string) (model.Consent, error)

// ListActiveUserConsents 列出指定用户当前有效的 RP 在线或离线授权摘要，用于账户页展示与撤回。
func (s *Store) ListActiveUserConsents(ctx context.Context, userID, now int64) ([]model.UserConsentSummary, error)

// UpsertConsent 写入新修订，调用方传入同一写事务内读到的旧修订号。
func (s *Store) UpsertConsent(ctx context.Context, consent model.Consent, expectedRevision int64) (int64, error)

// ClearClientConsents 清空指定 RP 的在线同意并递增修订号，返回影响行数。
func (s *Store) ClearClientConsents(ctx context.Context, clientID string) (int64, error)

// ClearAllConsents 清空全部 RP 的在线同意并递增修订号，用于 OP 隐私规则版本升级。
func (s *Store) ClearAllConsents(ctx context.Context) (int64, error)

// InsertConsentEvent 写入不可变的最少同意或撤回证据。
func (s *Store) InsertConsentEvent(ctx context.Context, event model.ConsentEvent) error

// ConsentEventExistsByRequestID 查询指定办理编号是否已完成证据登记，保证人工命令幂等重试。
func (s *Store) ConsentEventExistsByRequestID(ctx context.Context, requestID string) (bool, error)

// HasValidOfflineConsentEvent 核验授权码关联的离线同意事件归属与有效期。
func (s *Store) HasValidOfflineConsentEvent(ctx context.Context, id [16]byte, clientID, keyVersion string, subjectMAC [32]byte, now int64) (bool, error)
```

```sql
-- ClientByID 含当前 secret 摘要及告知与角色元数据，用于在发 token 与展示同意页前复核。
SELECT id, name, secret_hash, redirect_uris_json, purpose, contact, privacy_policy_url,
       separate_handler, notice_version, created_at, updated_at, disabled_at
FROM clients WHERE id = :id;

-- ListClients 只读取显示字段，摘要不进入列表结果。
SELECT id, name, redirect_uris_json, purpose, contact, privacy_policy_url,
       separate_handler, notice_version, created_at, updated_at, disabled_at
FROM clients ORDER BY created_at DESC, id;

-- InsertClient 首次写入只持久化摘要及告知与角色元数据。
INSERT INTO clients(
    id, name, secret_hash, redirect_uris_json, purpose, contact, privacy_policy_url,
    separate_handler, created_at, updated_at
) VALUES (
    :id, :name, :secret_hash, :redirect_uris_json, :purpose, :contact, :privacy_policy_url,
    :separate_handler, :now, :now
);

-- UpdateClient 与读取共用立即事务，避免同时编辑和轮换 secret 丢失更新。
UPDATE clients
SET name = :name, secret_hash = :secret_hash, redirect_uris_json = :redirect_uris_json,
    purpose = :purpose, contact = :contact, privacy_policy_url = :privacy_policy_url,
    separate_handler = :separate_handler, notice_version = :notice_version,
    updated_at = :now, disabled_at = :disabled_at
WHERE id = :id;

-- InsertFlow 存快照，继续请求不信任浏览器重新传来的回调参数。
INSERT INTO authorization_requests(
    tx_hash, browser_hash, browser_id, client_id, redirect_uri, scope, state, nonce,
    code_challenge, notice_version, policy_version, prompt, max_age, expires_at
) VALUES (
    :tx_hash, :browser_hash, :browser_id, :client_id, :uri, :scope, :state, :nonce,
    :challenge, :notice_version, :policy_version, :prompt, :max_age, :expires_at
);

-- FlowByHash 同时匹配浏览器和句柄，阻止另一个浏览器继续流程。
SELECT id, browser_id, client_id, redirect_uri, scope, state, nonce, code_challenge,
       notice_version, policy_version, prompt, max_age, reauth_session_id, expires_at, finished_at
FROM authorization_requests WHERE tx_hash = :tx_hash AND browser_hash = :browser_hash;

-- BindFlowSession 仅记录本次新登录且流程仍有效时的 session ID。
UPDATE authorization_requests SET reauth_session_id = :session_id
WHERE id = :id AND finished_at IS NULL AND expires_at > :now;

-- FinishFlow / AbortClientFlows / AbortOfflineFlows 确保待办流程不可再继续。
UPDATE authorization_requests SET finished_at = :now
WHERE id = :id AND finished_at IS NULL AND expires_at > :now;
UPDATE authorization_requests SET finished_at = :now
WHERE client_id = :client_id AND finished_at IS NULL;
UPDATE authorization_requests SET finished_at = :now
WHERE (' ' || scope || ' ') LIKE '% offline_access %' AND finished_at IS NULL;

-- ConsentByPair 读取在线授权及表单所需的版本，未找到视为修订号 0。
SELECT scope, notice_version, policy_version, revision, granted_at
FROM consents WHERE user_id = :user_id AND client_id = :client_id;

-- ListActiveUserConsents 汇总仍有在线同意或有效离线凭据的启用 RP。
SELECT p.id, p.name, COALESCE(c.scope, '') AS online_scope, c.granted_at,
       EXISTS (
           SELECT 1 FROM authorization_codes ac
           JOIN refresh_tokens rt ON rt.code_id = ac.id
           WHERE ac.user_id = :user_id AND ac.client_id = p.id
             AND rt.rotated_at IS NULL AND rt.revoked_at IS NULL
             AND rt.expires_at > :now AND rt.grant_expires_at > :now
       ) AS has_active_offline
FROM clients p
LEFT JOIN consents c ON c.client_id = p.id AND c.user_id = :user_id
WHERE p.disabled_at IS NULL
  AND ((c.scope IS NOT NULL AND c.scope <> '') OR EXISTS (
      SELECT 1 FROM authorization_codes ac
      JOIN refresh_tokens rt ON rt.code_id = ac.id
      WHERE ac.user_id = :user_id AND ac.client_id = p.id
        AND rt.rotated_at IS NULL AND rt.revoked_at IS NULL
        AND rt.expires_at > :now AND rt.grant_expires_at > :now
  ))
ORDER BY p.name, p.id;

-- UpsertConsent 复核同一写事务中读到的修订号。同版本授权可合并，撤回写空范围。
INSERT INTO consents(user_id, client_id, scope, notice_version, policy_version, revision, granted_at)
VALUES (:user_id, :client_id, :scope, :notice_version, :policy_version, :expected_revision + 1, :granted_at)
ON CONFLICT(user_id, client_id) DO UPDATE
SET scope = excluded.scope, notice_version = excluded.notice_version,
    policy_version = excluded.policy_version, revision = excluded.revision, granted_at = excluded.granted_at
WHERE consents.revision = :expected_revision;

-- ClearClientConsents / ClearAllConsents 保留单调递增的修订号，防止旧签名表单重放。
UPDATE consents SET scope = '', granted_at = NULL, revision = revision + 1
WHERE client_id = :client_id AND scope <> '';
UPDATE consents SET scope = '', granted_at = NULL, revision = revision + 1
WHERE scope <> '';

-- 写入并校验最少同意证据，换码时核验关联的离线同意事件。
INSERT INTO consent_events(
    id, key_version, subject_mac, event_type, client_id, notice_version,
    policy_version, notice_snapshot_json, request_id, retain_on_account_delete,
    occurred_at, retain_until
) VALUES (
    :id, :key_version, :subject_mac, :event_type, :client_id, :notice_version,
    :policy_version, :notice_snapshot_json, :request_id, :retain_on_account_delete,
    :occurred_at, :retain_until
);
SELECT EXISTS(SELECT 1 FROM consent_events WHERE request_id = :request_id);
SELECT EXISTS(
    SELECT 1 FROM consent_events
    WHERE id = :id AND event_type = 'rp_offline' AND client_id = :client_id
      AND key_version = :key_version AND subject_mac = :subject_mac AND retain_until > :now
);
```

### 8.3 授权码、Access Token 与 Refresh Token

```go
// InsertCode 写入一次性授权码及已确认的授权快照。
func (s *Store) InsertCode(ctx context.Context, code model.AuthorizationCode) error

// CodeByHash 读取码、公开 subject 和来源会话状态，保留已消费状态供调用方查验。
func (s *Store) CodeByHash(ctx context.Context, hash [32]byte) (model.CodeGrant, error)

// ConsumeCode 原子标记未使用且未过期的码，返回影响行数。
func (s *Store) ConsumeCode(ctx context.Context, hash [32]byte, now int64) (int64, error)

// InvalidateUserCodes 使指定用户所有未消费的授权码失效，返回影响行数。
func (s *Store) InvalidateUserCodes(ctx context.Context, userID, now int64) (int64, error)

// InvalidateClientCodes 使指定 RP 所有未消费的授权码失效，返回影响行数。
func (s *Store) InvalidateClientCodes(ctx context.Context, clientID string, now int64) (int64, error)

// InvalidateUserClientCodes 仅使该用户和该 RP 的未消费授权码失效。
func (s *Store) InvalidateUserClientCodes(ctx context.Context, userID int64, clientID string, now int64) (int64, error)

// InvalidateSessionCodes 使指定会话签发的未消费授权码失效，用于浏览器登出或切换账户。
func (s *Store) InvalidateSessionCodes(ctx context.Context, sessionID, now int64) (int64, error)

// InvalidateOfflineCodes 使包含 offline_access 范围的未消费授权码失效，用于关闭离线能力时的启动校正。
func (s *Store) InvalidateOfflineCodes(ctx context.Context, now int64) (int64, error)

// InsertAccessToken 保存访问凭据摘要与本次获得的 scope。
func (s *Store) InsertAccessToken(ctx context.Context, token model.AccessToken) error

// AccessIdentityByHash 读取 Access Token 状态、RP 状态与 UserInfo 所需的用户字段。
func (s *Store) AccessIdentityByHash(ctx context.Context, hash [32]byte) (model.AccessIdentity, error)

// InsertRefreshToken 保存刷新凭据摘要和两种有效期。
func (s *Store) InsertRefreshToken(ctx context.Context, token model.RefreshToken) error

// RefreshByHash 读取刷新凭据、授权归属和 scope，包含轮换及撤销状态。
func (s *Store) RefreshByHash(ctx context.Context, hash [32]byte) (model.RefreshGrant, error)

// ConsumeRefreshToken 把仍有效的刷新凭据标记为已轮换，返回影响行数。
func (s *Store) ConsumeRefreshToken(ctx context.Context, hash [32]byte, now int64) (int64, error)

// RevokeAccessTokens 按授权、会话、RP、用户或用户和 RP 的组合撤销访问凭据。
func (s *Store) RevokeAccessTokens(ctx context.Context, target model.TokenSelector, now int64) (int64, error)

// RevokeRefreshTokens 按同样的作用范围撤销刷新凭据，保留墓碑。
func (s *Store) RevokeRefreshTokens(ctx context.Context, target model.TokenSelector, now int64) (int64, error)

// RevokeOfflineGrantTokens 撤销原授权含 offline_access 的全部 Access/Refresh Token。
func (s *Store) RevokeOfflineGrantTokens(ctx context.Context, now int64) error
```

```sql
-- InsertCode 保留签发时的 RP、认证与 PKCE 绑定。
INSERT INTO authorization_codes(
    code_hash, client_id, user_id, session_id, redirect_uri, scope, nonce,
    code_challenge, offline_consent_event_id, auth_time, created_at, expires_at
) VALUES (
    :hash, :client_id, :user_id, :session_id, :uri, :scope, :nonce,
    :challenge, :offline_consent_event_id, :auth_time, :now, :expires_at
);

-- CodeByHash 保留 used_at 供已用码重放时撤销该授权所派生的凭据。
SELECT c.id, c.client_id, c.user_id, c.session_id, c.redirect_uri, c.scope, c.nonce,
       c.code_challenge, c.offline_consent_event_id, c.auth_time, c.expires_at, c.used_at, c.invalidated_at,
       u.subject, u.disabled_at AS user_disabled_at
FROM authorization_codes c JOIN users u ON u.id = c.user_id
WHERE c.code_hash = :hash;

-- ConsumeCode 和令牌插入同事务，数据库失败时一起回滚。
UPDATE authorization_codes SET used_at = :now
WHERE code_hash = :hash AND used_at IS NULL AND invalidated_at IS NULL AND expires_at > :now;

-- 按用户、RP、会话、用户与 RP 交集或离线范围使未消费的授权码失效。
UPDATE authorization_codes SET invalidated_at = :now
WHERE user_id = :user_id AND used_at IS NULL AND invalidated_at IS NULL;

UPDATE authorization_codes SET invalidated_at = :now
WHERE client_id = :client_id AND used_at IS NULL AND invalidated_at IS NULL;

UPDATE authorization_codes SET invalidated_at = :now
WHERE session_id = :session_id AND used_at IS NULL AND invalidated_at IS NULL;

UPDATE authorization_codes SET invalidated_at = :now
WHERE user_id = :pair_user_id AND client_id = :pair_client_id
  AND used_at IS NULL AND invalidated_at IS NULL;

UPDATE authorization_codes SET invalidated_at = :now
WHERE (' ' || scope || ' ') LIKE '% offline_access %'
  AND used_at IS NULL AND invalidated_at IS NULL;

-- InsertAccessToken 单独记录实际 scope，刷新可把 Access Token scope 收窄。
INSERT INTO access_tokens(token_hash, code_id, scope, issued_at, expires_at)
VALUES (:hash, :code_id, :scope, :now, :expires_at);

-- AccessIdentityByHash 一条语句读取同一快照中的撤销状态和用户身份。
SELECT a.scope, a.expires_at, a.revoked_at, p.disabled_at AS client_disabled_at,
       u.subject, u.username, u.disabled_at AS user_disabled_at
FROM access_tokens a JOIN authorization_codes c ON c.id = a.code_id
JOIN clients p ON p.id = c.client_id JOIN users u ON u.id = c.user_id
WHERE a.token_hash = :hash;

-- InsertRefreshToken 所有轮换后代沿用同一个授权总截止时间。
INSERT INTO refresh_tokens(token_hash, code_id, issued_at, expires_at, grant_expires_at)
VALUES (:hash, :code_id, :now, :expires_at, :grant_expires_at);

-- RefreshByHash 从原授权读取范围和归属，并区分轮换、主动撤销和过期。
SELECT r.code_id, c.client_id, c.user_id, c.session_id, c.scope,
       r.rotated_at, r.revoked_at, r.expires_at, r.grant_expires_at,
       u.disabled_at AS user_disabled_at
FROM refresh_tokens r JOIN authorization_codes c ON c.id = r.code_id
JOIN users u ON u.id = c.user_id
WHERE r.token_hash = :hash;

-- ConsumeRefreshToken 只允许一条写事务完成轮换。
UPDATE refresh_tokens SET rotated_at = :now
WHERE token_hash = :hash AND rotated_at IS NULL AND revoked_at IS NULL
  AND expires_at > :now AND grant_expires_at > :now;

-- RevokeAccessTokens 每次只绑定一种目标，成对选择时同时匹配两个值。
UPDATE access_tokens SET revoked_at = :now
WHERE revoked_at IS NULL AND code_id IN (
    SELECT id FROM authorization_codes
    WHERE id = :code_id OR session_id = :session_id OR client_id = :client_id OR user_id = :user_id
       OR (user_id = :pair_user_id AND client_id = :pair_client_id)
);

-- 重用检测只使用 code_id。主动处置也标记已轮换行，旧凭据不会再次触发处置。
UPDATE refresh_tokens SET revoked_at = :now
WHERE revoked_at IS NULL AND code_id IN (
    SELECT id FROM authorization_codes
    WHERE id = :code_id OR session_id = :session_id OR client_id = :client_id OR user_id = :user_id
       OR (user_id = :pair_user_id AND client_id = :pair_client_id)
);

-- 关闭离线授权能力时，按成员匹配撤销既有离线授权派生的两类令牌。
UPDATE access_tokens SET revoked_at = :now
WHERE revoked_at IS NULL AND code_id IN (
    SELECT id FROM authorization_codes WHERE (' ' || scope || ' ') LIKE '% offline_access %'
);
UPDATE refresh_tokens SET revoked_at = :now
WHERE revoked_at IS NULL AND code_id IN (
    SELECT id FROM authorization_codes WHERE (' ' || scope || ' ') LIKE '% offline_access %'
);
```

`model.TokenSelector` 每次恰选一个目标。选用户和 RP 的组合时两个参数都必填，其他参数绑定 NULL。参数不完整或混用了目标时在进入 SQL 前报错。两个批量撤销方法持久化状态转换，撤销范围和触发条件由 Service 决定。

## 9. Service 层设计

| Service | 职责 | Store 协作 |
|---|---|---|
| `AccountService` | 用户名/密码规则、必需邮箱验证的注册和登录入口、改名和本地账户运维。 | 限流先独立提交，再做 bcrypt。改名复用全局唯一约束。密码重置、停用与会话撤销同事务。 |
| `SessionService` | 会话解析、认证时间、普通账户滑动续期、显式登出。 | 读取当前账户状态和角色，条件续期，以单事务级联登出。 |
| `AuthorizationService` | 验证 RP、URI、scope、PKCE，控制登录/同意/签发，处理 `prompt` 与 `max_age`。 | Flow 作为短期服务端状态，重读客户端、会话和 consent，再原子完成流程并写码。 |
| `TokenService` | 客户端认证、换码、刷新和重用检测、UserInfo。 | 凭据查验、条件消费、写令牌与签名失败一同回滚。 |
| `ClientService` | 管理端 RP 查询、登记、修改、轮换 secret、停用。 | RP 写事务重查当前会话凭据和当前账户角色。 |

`model.User` 只在认证读取路径填充 `PasswordHash`。`model.Client` 只在认证/管理写事务填充 `SecretHash`。Handler 只取 Service 明确返回的展示字段。所有时间样本取自注入时钟，写路径在获得事务后取一次 `now`。随机数据源默认为 `crypto/rand.Reader`，生成失败时拒绝签发。

### 9.1 消费端接口与装配示例

```go
// Package service 实现 GinkgoID 的业务与授权策略，不依赖 HTTP 或 SQL。
package service

import (
	"context"

	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/store"
)

type userStore interface {
	UserByUsername(ctx context.Context, username string) (model.User, error)
	UserByID(ctx context.Context, id int64) (model.User, error)
	CreateUser(ctx context.Context, user model.User) (int64, error)
	AdminExists(ctx context.Context) (bool, error)
}

type refreshStore interface {
	RefreshByHash(ctx context.Context, hash [32]byte) (model.RefreshGrant, error)
	ConsumeRefreshToken(ctx context.Context, hash [32]byte, now int64) (int64, error)
	InsertRefreshToken(ctx context.Context, token model.RefreshToken) error
	RevokeRefreshTokens(ctx context.Context, target model.TokenSelector, now int64) (int64, error)
}

type clientReader interface {
	ClientByID(ctx context.Context, id string) (model.Client, error)
}

type accessWriter interface {
	InsertAccessToken(ctx context.Context, token model.AccessToken) error
	RevokeAccessTokens(ctx context.Context, target model.TokenSelector, now int64) (int64, error)
}

type refreshDependencies struct {
	refresh refreshStore
	clients clientReader
	access  accessWriter
}

type refreshTransaction func(context.Context, func(refreshDependencies) error) error

// bindRefreshTransaction 只把事务内 Store 借给用例，测试可替换整条事务入口。
func bindRefreshTransaction(root *store.Store) refreshTransaction {
	return func(ctx context.Context, run func(refreshDependencies) error) error {
		return root.WithTx(ctx, func(tx *store.Store) error {
			return run(refreshDependencies{refresh: tx, clients: tx, access: tx})
		})
	}
}
```

一项用例并行使用多个职责时，组合成未导出依赖结构。测试可以直接替换 `refreshTransaction`，通过假实现模拟事务提交与回滚。持久化原子性仍通过真实 SQLite 集成测试验证。

### 9.2 导出 Service 方法契约

```go
// NewServices 校验装配选项，并从根 Store 绑定各用例的查询和事务依赖。
func NewServices(ctx context.Context, st *store.Store, opts Options) (*Services, error)

// Register 校验注册开关、来源限流和凭据，成功时写入非管理员账户。
func (s *AccountService) Register(ctx context.Context, in RegisterInput) error

// Login 校验凭据，按授权流程要求建立或沿用会话，见本文 §6.5。
func (s *AccountService) Login(ctx context.Context, in LoginInput) (SessionResult, error)

// ChangeUsername 校验当前密码，在一次事务内改为可用的唯一用户名。
func (s *AccountService) ChangeUsername(ctx context.Context, in ChangeUsernameInput) error

// BootstrapAdmin 在首位管理员不存在时创建管理员，判断与写入位于同一事务。
func (s *AccountService) BootstrapAdmin(ctx context.Context, in BootstrapInput) error


// ResolveSession 按会话与浏览器 Cookie 读取有效会话和现时角色，可尝试滑动续期。
// 返回值含服务器过期时间及是否需要更新 Cookie，见本文 §11.1。
func (s *SessionService) ResolveSession(ctx context.Context, credential, browserCredential string, renew bool) (SessionResult, error)

// Logout 撤销经验证的浏览器历次会话、未消费码和派生令牌。
func (s *SessionService) Logout(ctx context.Context, in LogoutInput) error

// StartAuthorization 验证授权参数并保存绑定浏览器的短期请求，见 OIDC Core §3.1.2。
func (s *AuthorizationService) StartAuthorization(ctx context.Context, in AuthorizationInput) (AuthorizationStep, error)

// AdvanceAuthorization 重查会话、同意与 RP 配置，选择下一步或原子签发授权码。
func (s *AuthorizationService) AdvanceAuthorization(ctx context.Context, in FlowInput) (AuthorizationStep, error)

// InspectAuthorization 读取已绑定浏览器的授权上下文，用于渲染登录、注册和同意表单。
func (s *AuthorizationService) InspectAuthorization(ctx context.Context, in FlowInput) (FlowView, error)

// DecideConsent 验证当前会话和授权范围；同意时记录在线 scope 并签发码，拒绝时关闭流程。
func (s *AuthorizationService) DecideConsent(ctx context.Context, in ConsentInput) (AuthorizationStep, error)

// ListActiveConsents 列出当前会话用户已授权且仍有效的 RP 摘要，用于账户页展示。
func (s *AuthorizationService) ListActiveConsents(ctx context.Context, credential, browserCredential string) ([]UserConsentView, error)

// RevokeClientConsent 按在线会话或人工办理编号撤回用户对指定 RP 的在线与离线授权。
func (s *AuthorizationService) RevokeClientConsent(ctx context.Context, in RevokeConsentInput) error

// ExchangeCode 校验客户端、授权码和 PKCE，并在同一事务消费码、写凭据摘要及签名。
// 关键步骤为重查绑定、条件消费、保存凭据、提交；已用码按 RFC 6749 §4.1.2 处理。
func (s *TokenService) ExchangeCode(ctx context.Context, in CodeInput) (TokenResult, error)

// RotateRefreshToken 在事务中轮换刷新令牌，见 RFC 6749 §6 与 RFC 9700 §4.14.2。
// 关键步骤为检查客户端和归属、条件标记轮换、写入新凭据，或撤销同次授权的令牌。
// 已轮换令牌的重用结果只在撤销事务提交后返回 ErrTokenReused。
func (s *TokenService) RotateRefreshToken(ctx context.Context, in RefreshInput) (TokenResult, error)

// UserInfo 校验访问令牌并按 scope 产生公开 claims，见 OIDC Core §5.3。
func (s *TokenService) UserInfo(ctx context.Context, credential string) (UserInfoResult, error)

// ListClients 检查管理员会话并列出 RP 的公开配置。
func (s *ClientService) ListClients(ctx context.Context, actor AdminActor) ([]ClientView, error)

// GetClient 检查管理员会话并读取指定 RP 的公开配置。
func (s *ClientService) GetClient(ctx context.Context, actor AdminActor, id string) (ClientView, error)

// CreateClient 校验管理员和 URI 后登记 RP，明文 secret 只通过当次返回值交付。
func (s *ClientService) CreateClient(ctx context.Context, actor AdminActor, in ClientInput) (ClientCreated, error)

// UpdateClient 在事务内复核管理员及其密码确认时间，更新 RP 配置；告知字段变化时递增 notice_version 并撤销旧同意与凭据。
func (s *ClientService) UpdateClient(ctx context.Context, actor AdminActor, id string, in ClientPatch) (ClientView, error)

// RotateClientSecret 事务更新 RP 的 secret 摘要并在提交后返回新明文。
func (s *ClientService) RotateClientSecret(ctx context.Context, actor AdminActor, id string) (ClientCreated, error)

// DisableClient 在事务内停用 RP 并撤销该 RP 的 Access Token 和 Refresh Token。
func (s *ClientService) DisableClient(ctx context.Context, actor AdminActor, id string) (ClientView, error)
```

| 类型组 | 值语义 |
|---|---|
| `Options, Services` | 业务配置、签名参数、时钟与各用途的 Service 实例。配置与环境读取在入口。 |
| `RegisterInput, LoginInput, BootstrapInput` | 规范前的用户名与原密码；登录/注册带可信来源的限流键，登录可带现有会话及流程绑定。Bootstrap 的输入仅来自本地 CLI，不提供 HTTP 路由。 |
| `ChangeUsernameInput, LogoutInput` | 改名含正式会话、表单绑定的现用户名、新用户名、当前密码及可信来源；登出含浏览器关联凭据、签名表单确认的登录代数和请求中可核实的流程绑定。 |
| `AuthorizationInput, FlowInput, ConsentInput` | 初始协议参数与浏览器绑定；提交同意时另带签过名的表单快照及在线、离线选择。 |
| `AuthorizationStep, FlowView, SessionResult` | 下一步枚举、可选可信 RP 回调查询值、用于页面的展示字段、会话公开状态及 Cookie 更新决策。新会话凭据只随创建会话的结果返回。 |
| `CodeInput, RefreshInput, TokenResult` | 标准 grant 参数与解码后的客户端认证，成功结果携带明文令牌。 |
| `AdminActor, ClientInput, ClientPatch, ClientView, ClientCreated` | 操作者原会话凭据、RP 配置、可选更新字段、公开 RP 详情、一次性 secret。 |

### 9.3 领域错误

```go
// ErrInvalidInput 表示用例参数缺失、冲突或超出约定边界。
var ErrInvalidInput = errors.New("输入不合法")

// ErrInvalidCredentials 表示用户名或密码无法通过登录校验。
var ErrInvalidCredentials = errors.New("登录凭据无效")

// ErrUsernameUnavailable 表示注册的用户名已占用。
var ErrUsernameUnavailable = errors.New("用户名不可用")

// ErrRegistrationClosed 表示当前关闭自助注册。
var ErrRegistrationClosed = errors.New("注册已关闭")

// ErrRateLimited 表示操作超过当前窗口允许的次数。
var ErrRateLimited = errors.New("请求过于频繁")

// ErrUnauthenticated 表示会话凭据缺失、无效、过期或撤销。
var ErrUnauthenticated = errors.New("会话未认证")

// ErrForbidden 表示有效会话的角色不允许当前操作。
var ErrForbidden = errors.New("权限不足")

// ErrReauthRequired 表示管理员会话有效，但最近密码确认超出允许时间。
var ErrReauthRequired = errors.New("需要重新确认密码")

// ErrInvalidClient 表示客户端认证失败或 RP 无法用于当前协议请求。
var ErrInvalidClient = errors.New("客户端无效")

// ErrClientNotFound 表示管理端请求的 RP 不存在。
var ErrClientNotFound = errors.New("客户端不存在")

// ErrClientDisabled 表示管理操作要求当前 RP 仍然启用。
var ErrClientDisabled = errors.New("客户端已停用")

// ErrInvalidGrant 表示授权码或刷新凭据无效、过期或绑定不符。
var ErrInvalidGrant = errors.New("授权凭据无效")

// ErrTokenReused 表示所属客户端再次使用已轮换的刷新令牌，且同次授权的撤销已提交。
var ErrTokenReused = errors.New("刷新凭据已被重用")

// ErrInvalidScope 表示 scope 无效或超出原授权范围。
var ErrInvalidScope = errors.New("授权范围无效")

// ErrInvalidAccessToken 表示访问凭据无法用于访问 UserInfo。
var ErrInvalidAccessToken = errors.New("访问凭据无效")

// ErrInsufficientScope 表示有效访问凭据缺少 UserInfo 所需的 openid scope。
var ErrInsufficientScope = errors.New("授权范围不足")

// ErrFlowUnavailable 表示授权交互不存在、不可继续或绑定不符。
var ErrFlowUnavailable = errors.New("授权交互不可用")

// ErrConsentChanged 表示签名有效的同意表单已因告知或授权状态变化而过时。
var ErrConsentChanged = errors.New("告知或同意状态已变化")

// ErrAdminExists 表示管理员初始化中发现已有管理员。
var ErrAdminExists = errors.New("管理员已存在")
```

授权端点的下一步和协议失败用受限枚举表示，含 `login_required`、`consent_required`、`access_denied` 等值。Service 同时标记是否可安全向已验证 RP 返回，Handler 负责 wire 格式。限流错误另附窗口重试秒数。事务提交和 I/O 错误优先于已推定的领域结果。

授权状态按顺序评估。先确认 flow、启用的 RP、当前登记回调和告知版本，再校验本次 session。缺会话、要求重新认证或 `max_age` 逾限时先处理认证。强制交互认证以匹配 `reauth_session_id` 为准，`max_age>0` 同时检查 `now-auth_time`。然后检查同版本的 consent 是否覆盖本次在线 scope，`prompt=consent` 或有效 offline 请求强制本次确认。最终签发或拒绝时在事务内再跑相关检查并结束 flow。重复确认和过时表单不能签发第二个 code。

### 9.4 同意证据、变更和撤回

1. 初始授权快照固定 RP 告知版本和 OP 规则版本。渲染同意页时，复核版本后从该版本的服务端登记内容生成接收方、用途、方式和字段，列明签发凭据所需的账号标识、认证时间等信息，以及 `profile` 下提供的 `preferred_username`。在线提供和离线访问分别呈现，用户主动选择，选项默认不选。依法需要单独同意的 RP 提供场景，使用针对该接收方及该目的的专门授权动作。
2. 提交时验证带签名的表单快照，在同一写事务复核当前会话、RP、两项版本、授权修订号与实际字段。仅合并同版本的已确认在线 scope。用户在新版本下选择的字段形成新授权。明确拒绝在线提供时结束流程。在线同意且未选离线时从实际 scope 去掉 `offline_access`。签码事务同时写入本次在线和离线同意事件，离线事件 ID 随该次授权码保存。已有、仍有效的在线同意可直接复用；每次离线授权仍独立取得。
3. 在 `consent_events` 保留最少证据，包括主体 MAC、接收方、规则版本、目的、方式、字段清单、主动选择及时间。证据快照存实际告知内容，避免只从可编辑的 RP 现状倒推。普通同意与离线同意使用不同事件。邮箱验证与换绑使用独立的处理证据事件。当 RP 标记 `separate_handler=1`（向其他个人信息处理者提供信息）或涉及受托发信留证时，写入 `retain_on_account_delete=1` 且 `retain_until=occurred_at+3年`（复用已有在线同意向独立 RP 签码时同步写入当次提供记录以覆盖最近一次提供后 3 年）；同一处理者内部 RP 设 `retain_on_account_delete=0` 且 `retain_until=occurred_at+1年`。证据访问受限，期限按 §18.6，凭据、邮箱地址和密码均不写入证据。恢复业务快照时保留独立归档中的有效证据，查验归档覆盖和到期清理。
4. 同一 RP 的处理目的、方式、字段、处理者角色或告知内容变更时，管理写事务递增 `notice_version`、按 §8.2 清空该 RP 的在线同意并递增修订号、关闭其待办流程、使未消费码失效并撤销其 Access/Refresh Token。旧流程凭版本判定无效。实际接收主体变更须以新 RP 登记。OP 规则版本变更时，`serve` 在监听前比对 `privacy_policy_state`（首次启动空表只写入当前版本），版本变化时以同样顺序处置全部 RP 并更新 `privacy_policy_state`，现有 OP 会话可继续使用。事务失败则保留旧状态并阻止该次变更生效。回调清单或 secret 的单独变更按 §12.1。
5. 已登录用户可在 `/account` 页面一键撤回指定 RP 的同意（`POST /account/consents/{client_id}/revoke`），无法登录时可通过公开联系渠道经核实由 CLI 执行。两者共用同一写事务：清空该用户与 RP 的在线 scope、递增其修订号、使该双方未消费码失效、撤销全部派生 Access/Refresh Token 并保存最少撤回证据。人工 CLI 办理编号唯一，提交前核对同一办理编号是否已经完成；重试不撤掉撤回之后重新取得的同意。此前显示的表单因修订号改变而失效；有新授权需求时由用户重新发起并确认。基础 OP 登录及其他 RP 授权继续有效。已提供的信息与 RP 本地会话按 RP 实际处理角色和接入约定办理。备份恢复按 §14.3 统一清理在线同意和旧凭据，并保留仍在办理期的重复请求记录。

## 10. JWT 与密钥

ID Token 是 RS256 Compact JWS。将 header 与 claims 各自 JSON 编码后用 base64url 无填充编码，点号连接后取 SHA-256，再用 Go 标准库的 `rsa.SignPKCS1v15` 签名。JWT 只承载 §17.2 所列 claims，RP 必须锁定 `RS256` 并按 issuer、kid 选钥。Access Token 和 Refresh Token 始终是不透明串。〔RFC 7515 §3.1、§5.1；RFC 7518 §3.3；OIDC Core §2、§3.1.3.7〕

```go
// Package oidc 提供无状态的 JWT、JWK 和 PKCE 原语，仅依赖标准库。
package oidc

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
)

// IDClaims 表示 Code Flow 下的 ID Token 载荷，时间使用 Unix 秒。
type IDClaims struct {
	Issuer   string   `json:"iss"`
	Subject  string   `json:"sub"`
	Audience []string `json:"aud"`
	Expires  int64    `json:"exp"`
	Issued   int64    `json:"iat"`
	AuthTime int64    `json:"auth_time"`
	Nonce    string   `json:"nonce,omitempty"`
}

// JWK 表示可在 JWKS 中公开的 RSA 签名公钥。
type JWK struct {
	KeyType   string `json:"kty"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Modulus   string `json:"n"`
	Exponent  string `json:"e"`
}

// ParseRSAPrivateKey 从单个 PKCS#8 PEM 块解析并检查 RSA 私钥。
func ParseRSAPrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("需要单个未加密的 PKCS#8 PEM 私钥")
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := value.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return nil, errors.New("签名密钥必须为至少 2048 位的 RSA")
	}
	if err := key.Validate(); err != nil {
		return nil, err
	}
	return key, nil
}

// ParseRSAPublicKey 从单个 SPKI PEM 块解析并检查至少 2048 位的 RSA 公钥。
func ParseRSAPublicKey(data []byte) (*rsa.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("需要单个 SPKI PEM 公钥")
	}
	value, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := value.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < 2048 || key.E < 3 || key.E%2 == 0 {
		return nil, errors.New("额外公钥必须为至少 2048 位的有效 RSA")
	}
	return key, nil
}

// PublicJWK 编码 RSA 公钥，并按 RFC 7638 §3 计算 kid。
func PublicJWK(key *rsa.PublicKey) (JWK, error) {
	if key == nil || key.N == nil || key.N.Sign() <= 0 || key.N.BitLen() < 2048 ||
		key.E < 3 || key.E%2 == 0 {
		return JWK{}, errors.New("RSA 公钥无效")
	}
	encode := base64.RawURLEncoding.EncodeToString
	// JWA §6.3.1 要求 n 与 e 使用无符号最短字节编码。
	n := encode(key.N.Bytes())
	e := encode(big.NewInt(int64(key.E)).Bytes())
	// RFC 7638 只纳入必要成员，按 e、kty、n 排序且无空白。
	canonical := `{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`
	digest := sha256.Sum256([]byte(canonical))
	return JWK{"RSA", "sig", "RS256", encode(digest[:]), n, e}, nil
}

// SignIDToken 使用已验证的 RSA 私钥签发 ID Token，见 RFC 7515 §5.1。
func SignIDToken(key *rsa.PrivateKey, claims IDClaims) (string, error) {
	if key == nil {
		return "", errors.New("签名私钥缺失")
	}
	jwk, err := PublicJWK(&key.PublicKey)
	if err != nil {
		return "", err
	}
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": jwk.KeyID, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	input := encode(header) + "." + encode(body)
	digest := sha256.Sum256([]byte(input))
	// RS256 的签名算法为 RSASSA-PKCS1-v1_5，见 RFC 7518 §3.3。
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return input + "." + encode(signature), nil
}

// ValidateCodeChallenge 校验 43 字符无填充规范 32 字节 base64url 的 S256 challenge。
func ValidateCodeChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(decoded) == 32
}

// VerifyS256 校验 verifier 与已保存的 PKCE challenge，见 RFC 7636 §4.1、§4.6。
func VerifyS256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || len(challenge) != 43 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		c := verifier[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			continue
		}
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(digest[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}
```

入口从 `GINKGOID_SIGNING_KEY_FILE` 读取一个 PKCS#8 私钥，加载时验证 PEM、RSA 长度和可用性，签名失败阻止启动。公钥以 `{"keys":[…]}` 导出，按 kid 去重、排序。私钥文件只读挂载，由运行 UID 读取，日志与容器镜像均无私钥。轮换时先通过 `GINKGOID_JWKS_EXTRA_DIR` 发布下一把 SPKI PEM 公钥，等待 RP 缓存覆盖窗口再切换签名私钥；切换后保留旧公钥至少达到最大 ID Token TTL 加 RP 容许时钟偏差，并核实缓存客户端。RP 应在出现未知 kid 时重新获取 JWKS。〔Core §10.1.1；RFC 7517 §4.5、§5〕

## 11. 会话与令牌

| 凭据 | 默认寿命 | 生成、持久化与时钟 |
|---|---|---|
| 浏览器会话 | 普通账户 30 天滑动，管理员固定 8 小时 | 32 随机字节，base64url 无填充，数据库只存 SHA-256；`auth_time` 不随续期或管理密码确认移动。 |
| 浏览器关联 Cookie | 120 天，自初始化、正式登录或新签码时续期 | 独立 32 随机字节，数据库只存 SHA-256。同一浏览器配置复用，足以覆盖其签发的离线授权期限。 |
| 邮箱验证用会话 | 固定 10 分钟 | 仅供邮箱验证和退出，验证成功后撤销并重新登录。 |
| flow Cookie / 授权请求 | 均为 10 分钟 | `tx` 和对应 Cookie 值分别生成 32 随机字节；数据库行以两者摘要绑定。独立表单 Cookie 有效期为 10 分钟。 |
| 授权码 | 60 秒 | 独立 32 随机字节，摘要存库；绑定 RP、重定向 URI、会话、nonce、challenge 与实际 scope。 |
| ID Token / Access Token | 5 分钟 / 10 分钟 | 前者签名，无状态。后者随机生成，明文仅在响应中出现。 |
| Refresh Token | 30 天闲置，90 天总上限 | 每次轮换重新生成，`expires_at=min(now+30天, grant_expires_at)`，原授权总截止时刻不动。 |

### 11.1 滑动会话

先以摘要查询并验证会话及账户状态。普通账户在需要续期的入口仅当剩余时间严格小于 29 天才尝试更新。管理员会话自登录起固定 8 小时，过期后须完整登录。

```sql
-- 将仍有效的会话延长至 now+30 天，避免每个访问都写库。
UPDATE sessions SET expires_at = :expires_at
WHERE id = :id AND expires_at < :renew_before
  AND expires_at > :now AND revoked_at IS NULL AND setup_only = 0
  AND EXISTS (
      SELECT 1 FROM users WHERE id = sessions.user_id AND is_admin = 0 AND disabled_at IS NULL
  );
```

`:expires_at` 为 `now+30天`，`:renew_before` 为 `now+29天`。影响一行则重发相同会话值和新过期时间；影响零行则回读，按最新状态决定会话是否有效，零行不重发旧到期 Cookie。多并发响应可能乱序，单次阈值内只有一个续期成功。时钟使用 UTC Unix 秒，节点启用时间同步。

### 11.2 授权码、刷新与提交

1. 对当前请求重新检验客户端认证、RP 与账户启用状态。在事务内复核客户端凭据。离线能力关闭时，刷新请求返回 `unsupported_grant_type`。
2. **换码**读取授权码和绑定快照，验证 RP、回调和 PKCE。先检查 `used_at IS NOT NULL`（不受 60 秒 `expires_at` 影响）：经验证的已消费码重用时，在同一事务撤销该 `code_id` 的 Access 与 Refresh Token，提交后给 `invalid_grant`。未消费的码继续验证 `invalidated_at IS NULL`、`expires_at > now`、账户与 RP 均未停用，再尝试条件消费。只有 `RowsAffected=1` 才写入令牌和签名。仅当离线能力仍启用、实际 scope 包含 `offline_access`，且 `HasValidOfflineConsentEvent` 核验码上关联的离线同意事件有效时才插入首个 Refresh Token；有离线 scope 但证据缺失或不匹配时拒绝换码并记录运营错误。关闭离线能力时，按 §14.3 先使对应未消费码失效。〔RFC 6749 §4.1.2–§4.1.4〕
3. **刷新**按摘要查原授权并验证 RP 归属。记录不存在、归属不符、已主动撤销、授权总期限已到，或仍未轮换但已超过闲置期限时，返回 `invalid_grant`。对有效且尚未轮换的凭据先检查 scope，非法时返回 `invalid_scope` 并保留旧凭据。按 §8.3 条件更新 `rotated_at`，影响一行后插入新的 Access Token 与 Refresh Token。Access Token 可缩小 scope，其到期不超过授权总截止；新的 Refresh Token 沿用原授权范围和总截止。条件更新到零行时重新读取并按当前状态处理。〔RFC 6749 §6；OIDC Core §12.2〕
4. **轮换重用**。已验证归属的旧凭据满足 `rotated_at IS NOT NULL`、`revoked_at IS NULL` 且授权总期限未到时，在同一事务按 `code_id` 撤销此次授权的 Access 和 Refresh Token，不受本次 scope 影响。该次授权的轮换行也标记撤销，后续重复提交只返回 `invalid_grant`。其他 RP 及同一 RP 的其他授权仍有效。墓碑在授权总截止后至少保留 24 小时。〔RFC 9700 §4.14.2〕
5. **区分事务错误和业务结果**。重用分支写入成功后，把 `ErrTokenReused` 或授权码重用结果保存为局部业务结果，事务回调返回 nil。外层先处理 COMMIT 错误，只有提交成功才将业务拒绝映射为 OAuth 错误。任意 RNG、签名、写入、取消或 COMMIT 失败时不返回生成的明文。RP 按授权串行刷新并原子替换保存的 token。响应丢失或提交结果未知时清除本地旧刷新凭据并重新授权。

```text
同一旧 Refresh Token 的两个并发请求
    请求 A → 条件更新 1 行 → 插入新令牌 → 提交
    请求 B → 读到 rotated_at 且授权仍有效 → 按 code_id 撤销该授权全部令牌 → 提交
    A 可能已收到新 token；B 完成后，该新 Refresh Token 也已无效
```

`rotated_at` 标记成功轮换，`revoked_at` 标记授权或凭据被撤销。主动登出、账户处置、RP 停用、离线能力关闭及恢复处置均将其范围内的轮换历史一起标记撤销。协议对无效、过期和重用统一返回 `invalid_grant`。监控重用和数据库错误，日志中省略凭据及摘要，见 §13。

### 11.3 UserInfo 与浏览器登出

UserInfo 通过索引查询校验 Access Token 的期限和撤销状态、账户与 RP 是否有效、邮箱准入和 scope。普通会话自然过期后，已有离线授权按本身的期限继续有效。同一账号重新认证时新旧会话归入同一浏览器，旧会话及其派生授权分别按 §6.5 处理。切换账号和 RP 暂停按各自范围撤销。RP 的本地登录状态由 RP 负责复核。Demo 每次加载账号资料时查 UserInfo，活动页面每五秒复核一次。OP 返回授权失效时，Demo 删除本站会话。

1. **识别浏览器。** 首次进入需要创建会话的 OP 同源页面且缺少关联 Cookie 时，由同源脚本持有 [Web Locks](https://developer.mozilla.org/en-US/docs/Web/API/Web_Locks_API) 同源锁，再请求 `POST /browser/init`。请求执行时重新携带最新 Cookie，服务端复用已知关联或原子创建新的关联。第一个响应设置 `__Host-ginkgo_browser` 后，其他页签复用同一关联，再加载登录表单。跨站初始授权 GET 仍可独立发放流程 Cookie。拒绝在缺少有效关联 Cookie 时提交登录。支持的浏览器须可在 HTTPS 下完成跨页签初始化。Cookie 不使用浏览器指纹；清除站点数据、无痕窗口与不同浏览器配置各按实际 Cookie 存储范围处理。
2. **绑定会话和流程。** 所有会话写入 `browser_id`。浏览器请求中的会话 Cookie 与关联 Cookie 须一致。初始请求已有浏览器关联时写入流程；首次进入同源交互页后，才把未关联流程绑定到经 Cookie 验证的浏览器。创建会话和受影响的流程写入在事务内复核浏览器及表单代数。签码或登录更新关联到期时间时，先提交再发送 Cookie。
3. **按浏览器撤销。** `/account` 提供登出表单；关联 Cookie 仍有效但当前会话已过期时，`/login` 也提供同一操作。POST 通过同源和 CSRF 校验后，在同一写事务递增 `generation`，撤销该 `browser_id` 的全部会话，包括已过期、已被替换和其他账号在本浏览器的历史会话。通过它们的 `session_id` 使未消费码失效、撤销其所有 Access/Refresh Token，并关闭该浏览器待办流程、经随请求 Cookie 验证的未关联流程及关联的账户邮箱挑战。撤销查询不按当前用户名或现用会话筛选。其他浏览器的会话、凭据和 RP 同意继续有效。登出提交前生成的凭据一并撤销；提交后到达的旧登录表单不能建立新会话。提交后清除会话及相关交互 Cookie，保留用于识别此浏览器的关联 Cookie。
4. **凭据的范围。** 已签发的 JWT 可由 RP 验到其 `exp`，各 RP 管理其本地登录状态。浏览器标识已丢失时，用户可经账户安全受理执行 §14.3 的账户级全量撤销。

## 12. 管理端

管理端使用固定 8 小时的管理员会话。所有 RP 写操作在事务中复核当前会话、账户状态和角色，保留严格同源与 CSRF 校验。普通账号须先通过开发者认证，才能发起站点接入或管理自己的 RP。暂停和删除会撤销 RP 全部授权、登录流程和凭据。管理员可管理所有 RP，只有管理员能恢复被管理员暂停的 RP。删除后旧密钥和回调永久失效，保留已关联的审核与同意证据。

### 12.1 页面和管理 API

| 页面 | 功能 |
|---|---|
| RP 列表 | 展示名称、client ID、启用状态，提供新增表单。 |
| RP 详情 | 显示回调清单，编辑、轮换 secret、暂停、恢复和删除。 |
| 开发者审核 | 审核账号提交的个人或组织资料，通过后开放普通账号的 RP 权限。 |
| 站点核验记录 | 查看自动 DNS 核验和已登记站点资料。 |
| 一次性凭据页 | 新建或轮换成功后通过 PRG 303 跳转至 `handler` 持有的有界短期内存凭据缓存（绑定当前管理员 `session.ID`、上限 64 条、60 秒有效、首次 GET 即消费）显示 client ID、secret 和 issuer。刷新既不会重放 POST 重复新建或二次轮换，也不会重新得到明文。 |

管理 API 采用管理员浏览器 session 与同源 CSRF Header，既适用于管理页面的同源调用，也可由本地 HTTP 客户端按同样的 Cookie 与 CSRF 规则调用。本期不发管理 API Token。RP secret 仅用于 `/token` 的 RP 认证。普通 GET 页面进入详情只输出允许字段，提交 JSON 限为 JSON 对象，由 `handler` 先以 `json.Decoder.Token()` 扫描拒绝重复键，再配合 `DisallowUnknownFields` 拒绝未知字段、额外顶层值和错误类型。

创建使用 16 随机字节 `client_id` 与 32 随机字节（256 位）`client_secret`，统一编码为无填充 `base64.RawURLEncoding`（仅含 `[A-Za-z0-9-_]`），使严格执行 RFC 6749 §2.3.1 表单编码的客户端与直接发送 HTTP Basic 的客户端产出一致结果。单独更新回调立即结束旧待办流程并撤销尚未消费的授权码。可用的 Access/Refresh Token 继续按其授权期限处理。轮换 secret 后旧 secret 立即失效，新 secret 能续用已发给同一 RP 的 Refresh Token。告知内容变更走 §9.4 的撤销事务。暂停和删除在一个事务内更新状态并撤销现有 Access/Refresh Token，终止待办流程和可兑换的授权码。OP 启用安全审计日志，记录操作者内部 ID、client ID、动作、时间、结果和请求 ID。

### 12.2 CSRF

每次浏览器变更请求验证精确同源 `Origin`；缺少时以 `Referer` 的 scheme/host/port 作后备。两者都不可用、`Origin: null` 或来源不符时拒绝。再恒时验证明确的 CSRF 值。

- 登录、注册和邮箱挑战发送用本次 flow Cookie 或独立表单 Cookie 的随机明文作为 HMAC-SHA256 密钥，绑定 HTTP 方法、动作和可选 `tx`。同意表单用当前 session 值签名，绑定动作、`tx`、RP 告知版本、OP 规则版本、授权修订号和展示范围。POST 先按原提交的规范快照验签，再在写事务与现状比较；用户在表单中的在线、离线选择只能取渲染时提供的选项。
- 登录表单签名额外绑定浏览器关联摘要及当前登录代数。浏览器初始化端点仅接受带匹配 `Origin` 及专用请求头的同源脚本请求，禁止跨域。
- 账户撤回、改名和管理页操作用当前会话原串作 HMAC 密钥，分别绑定操作和目标 RP 或表单展示的现用户名。登出使用浏览器关联 Cookie 原串作 HMAC 密钥，绑定登出动作和当前代数，因此当前会话过期时仍可安全提交。管理 API 使用独立用途的同源值，在管理员 HTML 页面中提供，用 `X-CSRF-Token` 提交。
- HMAC 输入使用固定字段和明确的分隔或长度编码，作用域不同的值不能互用。表单 GET 失去原会话后，旧 CSRF 与新会话不会匹配。
- RP 通过顶层 GET 导航发起授权，后续 OP 表单执行 CSRF 校验。无 Cookie 鉴权的 `/token`、`/userinfo` 只接受其各自协议凭据。

```text
<form method="post" action="{{.Action}}">
  <input type="hidden" name="csrf" value="{{.CSRF}}">
  {{/* 仅在服务端确认了授权流程时保留句柄，回调参数由服务端读回。 */}}
  {{if .Tx}}<input type="hidden" name="tx" value="{{.Tx}}">{{end}}
  <label>用户名 <input name="username" autocomplete="username" required></label>
  <label>密码 <input name="password" type="password" autocomplete="current-password" required></label>
  <button type="submit">登录</button>
</form>
```

## 13. 安全设计

### 13.1 协议与浏览器边界

- PKCE challenge 绑定到授权请求再绑定到 code。兑换时用 RFC 7636 §4.6 的计算校验，S256 是唯一允许方法。RP 为每次授权生成新 verifier，按照 RFC 7636 §4.1、§7.1 使用至少 256 位随机输入。
- RP 为每次认证保存独立 `state` 和 `nonce`，回调检查 `state`，验证 ID Token 后检查 `nonce`。OP 只回送这一请求绑定的值。授权码、令牌、回调比较分别遵循 Core §3.1.2、§3.1.3 与 RFC 9700 §4.1、§4.5。
- 注册回调须是绝对 HTTPS URI，无 userinfo、fragment、通配符、空 host、控制字符、反斜杠，且 query 不能预占 `code,state,error,error_description,error_uri,iss`。每个 RP 1–10 条回调，单条最多 2048 字节，禁止重复。使用解析器验证 URI 语法，比较原始注册字符串，不做大小写、端口、路径或百分号编码归一化。RP 对回调自身的开放重定向负责。〔Core §3.1.2.1；RFC 6749 §3.1.2.3；RFC 9700 §4.1〕
- 会话、浏览器关联、授权流程和独立表单 Cookie 分别命名 `__Host-ginkgo_session`、`__Host-ginkgo_browser`、`__Host-ginkgo_flow_<tx>`、`__Host-ginkgo_register_<form_id>`，使用 `Secure; HttpOnly; SameSite=Lax; Path=/`，省略 Domain。以服务端过期时间设置 `Expires` 和 Max-Age。删除时使用同名 Cookie、相同 Path 和 Secure 属性，设置 Max-Age=0（Go 设 `MaxAge: -1`）。切换账户建立新会话时，在同一事务撤销请求携带的旧会话、未消费码及派生凭据；同一账户强制重新认证或独立登录仅撤销旧浏览器会话并建立新会话；普通授权流程允许按 §6.5 沿用有效会话。
- 服务端模板默认转义，禁止把用户字段包装成 `template.HTML` 或 `template.URL`。页面样式由嵌入的同源 `/static/app.css` 提供。纯同源 HTML 页（含 `/`、`/terms`、`/privacy`、`/admin/*`、`/account`、`/register` 及本地 HTML 错误页）配置 `Content-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; style-src 'self'; script-src 'self'`；表单提交后可能 303 重定向至外部 RP 回调的 `/login`、`/consent` 页省略 `form-action` 指令，避免 Chromium 内核与 Safari 拦截跨源回调跳转。前端交互脚本从嵌入的同源静态资源加载。需要初始化浏览器关联的页面额外使用 `connect-src 'self'`。HTML 页面使用 `Referrer-Policy: strict-origin`，让同源表单发送来源并避免 Referer 携带路径及查询参数；其他响应默认使用 `no-referrer`。所有响应配置 `X-Content-Type-Options: nosniff`，由可信入口提供 HSTS。反向代理访问日志禁记查询串、表单和 Authorization。
- 仅允许同源管理，本期无跨域 CORS。日志可包含内部请求 ID、路由模式、状态和耗时，跳过密码、secret、授权码、verifier、Cookie、处置中的原始参数与 token 摘要。重用审计通过已验证的内部用户与 RP ID 关联。

### 13.2 用户、密码和限流

用户名先确认 ASCII，再转小写，正则 `^[a-z0-9][a-z0-9._-]{2,31}$`，不去除空白。新账户的 `sub` 是从 `"066001"` 递增的十进制字符串，至少六位，保留前导零。改名、换绑和注销后新建均不会复用旧账号的 `sub`。密码要求合法 UTF-8、最少 12 个 Unicode 码点且最多 72 字节，原样交给 bcrypt，不进行 Unicode 规范化，不允许 NUL，默认 cost 12。登录不存在账户时使用同 cost 预生成的虚拟摘要，失败统一 401。注册重复用户名按产品契约返回 409。

账户页仅向已完成邮箱验证的登录账号展示其最近两次成功登录的时间和 IP。带有效凭据提交的正式登录更新记录，续期、自动复用 SSO 和验证邮箱专用会话不更新。IP 使用可信代理校验后的完整地址。OIDC 响应保持既有声明与授权范围。

限流 key 为操作类别加可信来源规范化标识。来源地址统一用 `netip.ParseAddr` 解析后先调用 `Unmap()` 消除双栈监听（`:8080`）产生的 `::ffff:` IPv4 映射前缀，再执行代理 CIDR 匹配与限流归并；IPv4 按 `/32` 单地址计数，IPv6 按 `/64` 前缀归并计数，防止利用隐私扩展轮换接口标识绕过限流。取 `window_start = now - now % windowSeconds`、`window_end = window_start + windowSeconds`，Service 在 bcrypt 之前调用 §8.1 原子 UPSERT，计数大于阈值返回 429，`Retry-After=window_end-now`。限流写入独立于账户事务，因此失败尝试仍计数。默认注册每来源每 3600 秒 5 次，登录、管理员密码确认、改名及邮箱操作的当前密码校验共享每来源每 900 秒 20 次的额度。未配置可信代理时使用 TCP peer；仅当 `Unmap()` 后的 peer 匹配显式配置的代理 CIDR 时接受代理覆盖的单值 `X-Real-IP`。其余来源头不参与判断，可信代理的来源头缺失或不合法时拒绝需要限流的请求。

生产反向代理在请求到达应用前对 `/authorize`、登录和启用的注册入口设每来源限速，并限制入口总并发。应用用进程级并发上限约束所有 HTTP bcrypt 操作，达到上限时返回 503 和短 `Retry-After`。bcrypt 在写事务外运行。达到限流阈值的请求仍可能写 SQLite，因此要同时验证入口拒绝量、应用限流和写事务开销。

### 13.3 必须拒绝

| 条件 | 结果 |
|---|---|
| 缺失、未知、停用或重复的 client ID；回调未注册、被移除、无效或重复 | 本地失败，禁向不可信地址跳转。 |
| 授权协议字段重复、编码错误、响应类型不支持、未带 `openid` 或 PKCE S256 | 可信回调返回对应 OAuth 错误；否则本地失败。 |
| PKCE verifier 格式或哈希不符，code 的客户端、回调或会话不符，或 code 已过期/消费 | `invalid_grant`；只有经验证的已用码触发该授权级联。 |
| Basic 缺失、无效或重复；RP 停用；客户端尝试混用凭据位置 | 按 §6.3 返回 `invalid_client` 或 `invalid_request`。 |
| 刷新凭据缺失、未知、过期、跨客户端或已主动撤销；请求 scope 扩权 | 按 §11.2 拒绝刷新。只有归属已确认且仍在授权期限内的已轮换凭据触发同次授权的撤销。 |
| Bearer 无效或 scope 不足，浏览器提交 CSRF 或来源不符，管理员角色缺失或需要重新认证 | 依各端点返回认证或授权错误。 |
| 会话、flow 或授权已过期或被撤销；flow 浏览器不符 | 拒绝继续旧流程，按需启动新流程。 |
| 超出请求大小、密码长度、速率限制、URI 清单限制、JSON 结构约束 | 在进入高成本计算或业务变更前拒绝。 |
| 缺签名密钥、SQLite 迁移或 WAL 校验失败、随机源失败、写事务未提交 | 启动或本次操作失败，本文定义的明文凭据只在操作完整成功后交付。 |

## 14. 配置与部署

### 14.1 环境变量

| 变量 | 默认值 | 规则 |
|---|---|---|
| `GINKGOID_ISSUER` | 必填 | 规范化的 HTTPS origin，如 `https://id.example.org`。只允许 scheme、主机和可选显式端口，不含末尾斜杠、path、query、fragment 或 userinfo。 |
| `GINKGOID_ICP_RECORD_NUMBER` | 空 | 中国大陆公开部署填入核对后的实际网站 ICP 备案号，供主页页脚展示。内网或本地开发可留空。 |
| `GINKGOID_PSB_RECORD_NUMBER` | 空 | 中国大陆公开部署按需填入公安机关互联网站联网备案号。页脚根据标准编号中的 14 位数字生成查询链接。内网或本地开发可留空。 |
| `GINKGOID_TERMS_VERSION` | `local-draft` | 当前生效并在 `/terms` 展示的账号服务协议版本。真实用户环境须替换为唯一正式版本，创建账户时写入记录。 |
| `GINKGOID_PRIVACY_POLICY_VERSION` | `local-draft` | 当前生效并对用户展示的规则版本。每份正式规则使用唯一版本，真实用户环境须替换草稿值。变更时按 §9.4 处置。 |
| `GINKGOID_PRIVACY_CONTROLLER_NAME` | 空 | `/privacy` 公示的个人信息处理者姓名或名称，通过部署环境配置。 |
| `GINKGOID_PRIVACY_CONTACT_EMAIL` | 空 | `/privacy` 公示的个人信息事务联系邮箱。填写单个邮件地址，通过部署环境配置。 |
| `GINKGOID_LEGAL_EFFECTIVE_DATE` | 空 | 两份协议当前发布版本的生效日期，格式为 `YYYY-MM-DD`。 |
| `GINKGOID_PRIVACY_STORAGE` | 空 | 核实后的实际托管方、运行数据和备份存放说明。 |
| `GINKGOID_PRIVACY_MAIL_DELIVERY` | 空 | 核实后的投递服务商、处理数据、处理地点和联系方式。在邮箱提交前和隐私页展示。 |
| `GINKGOID_PRIVACY_DISTRIBUTION` | 空 | 开启分发后填写经核实的服务商及地域说明。 |
| `GINKGOID_PRIVACY_KEYS_FILE` | 必填 | 只读版本化 JSON 密钥环，包含 `active` 和 `keys`。每项为独立生成的至少 32 随机字节，使用十六进制编码。 |
| `GINKGOID_PRIVACY_JOURNAL_PATH` | `/privacy-state/actions.log` | 与业务卷分离的追加式 JSONL 处置日志路径，由 `src/internal/journal` 以排他 `flock` 加文件和父目录 `fsync` 访问。只允许本地运维和运行 UID 读写，备份和恢复独立于业务快照。 |
| `GINKGOID_LISTEN_ADDR` | `:8080` | 容器内 HTTP 监听地址。生产 TLS 由可信入口提供。 |
| `GINKGOID_DB_PATH` | `/data/ginkgoid.db` | 本地磁盘绝对路径，目录须可写。 |
| `GINKGOID_SIGNING_KEY_FILE` | 必填 | PEM PKCS#8 RSA 私钥绝对路径，至少 2048 位。 |
| `GINKGOID_JWKS_EXTRA_DIR` | 空 | 可选目录，启动读取首层 `.pem` SPKI 公钥文件，每文件一把 RSA 公钥。 |
| `GINKGOID_TRUSTED_PROXY_CIDRS` | 空 | 逗号分隔 CIDR。只列出受控代理直接到达应用的 peer 地址。 |
| `GINKGOID_ALLOW_REGISTRATION` | `false` | 布尔值 `true` 或 `false`，开放前完成 §18.6。 |
| `GINKGOID_ENABLE_OFFLINE_ACCESS` | `false` | 布尔值 `true` 或 `false`，开启前完成 §15 离线验收。关闭时隐藏相关元数据并按 §14.3 处置旧凭据。 |
| `GINKGOID_BCRYPT_COST` | `12` | 整数 10–14，发布前用目标机测登录延迟。 |
| `GINKGOID_BCRYPT_MAX_CONCURRENCY` | `2` | 进程内 HTTP bcrypt 并发上限，按目标机实测调整。范围 1–64。 |
| `GINKGOID_REGISTER_LIMIT` / `GINKGOID_REGISTER_WINDOW_SECONDS` | `5` / `3600` | 每 IP 次数 1–10000，窗宽 1–86400 秒。 |
| `GINKGOID_LOGIN_LIMIT` / `GINKGOID_LOGIN_WINDOW_SECONDS` | `20` / `900` | 同上。 |
| `GINKGOID_LOG_LEVEL` | `info` | `debug`、`info`、`warn`、`error`。 |

§11 的 TTL 作为首期协议契约常量，变更应有配套测试和文档。配置未知取值或越界应使启动失败。Go 模块路径定为 `github.com/lushi78778/GinkgoID`，使用 Go 1.26。直接依赖在 `go.mod`、`go.sum` 锁定经过审核的版本。以下文件与命令在应用代码落地后使用。

从隐私密钥环按版本和固定用途标签派生不同 HMAC 密钥，分别用于用户名保留、同意证据与恢复处置，独立于签名及邮件密钥。新记录使用活动版本。查询按有效密钥版本比对，轮换时保留旧密钥至其记录及仍可恢复的备份全部到期。部署和恢复前校验引用的版本是否齐备。

### 14.2 容器文件

```text
# Dockerfile
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY src ./src
COPY docs/embed.go docs/GinkgoID-账号服务协议.md docs/GinkgoID-个人信息处理规则.md docs/RP-Demo-服务协议.md docs/GinkgoID-开发者接入指南.md ./docs/
# SQLite 使用纯 Go driver，构建不需要 CGO。
RUN CGO_ENABLED=0 go build -trimpath -o /out/ginkgoid ./src/cmd/ginkgoid

FROM debian:bookworm-slim
RUN install -d -o 10001 -g 10001 -m 0700 /data /privacy-state /run/ginkgoid
# 携带系统根证书，供隐式 TLS SMTP 校验证书链。
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ginkgoid /usr/local/bin/ginkgoid
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ginkgoid"]
CMD ["serve"]
```

```yaml
# compose.yaml
services:
  ginkgoid:
    build: .
    init: true
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /tmp
    stop_grace_period: 20s
    environment:
      GINKGOID_ISSUER: "${GINKGOID_ISSUER:?请设置外网 HTTPS issuer}"
      GINKGOID_ICP_RECORD_NUMBER: "${GINKGOID_ICP_RECORD_NUMBER:-}"
      GINKGOID_PSB_RECORD_NUMBER: "${GINKGOID_PSB_RECORD_NUMBER:-}"
      GINKGOID_TERMS_VERSION: "${GINKGOID_TERMS_VERSION:-local-draft}"
      GINKGOID_PRIVACY_POLICY_VERSION: "${GINKGOID_PRIVACY_POLICY_VERSION:-local-draft}"
      GINKGOID_PRIVACY_CONTROLLER_NAME: "${GINKGOID_PRIVACY_CONTROLLER_NAME:-}"
      GINKGOID_PRIVACY_CONTACT_EMAIL: "${GINKGOID_PRIVACY_CONTACT_EMAIL:-}"
      GINKGOID_PRIVACY_KEYS_FILE: /run/ginkgoid/privacy-keys.json
      GINKGOID_PRIVACY_JOURNAL_PATH: /privacy-state/actions.log
      GINKGOID_LISTEN_ADDR: ":8080"
      GINKGOID_DB_PATH: /data/ginkgoid.db
      GINKGOID_SIGNING_KEY_FILE: /run/ginkgoid/signing-key.pem
      GINKGOID_ALLOW_REGISTRATION: "${GINKGOID_ALLOW_REGISTRATION:-false}"
      GINKGOID_ENABLE_OFFLINE_ACCESS: "${GINKGOID_ENABLE_OFFLINE_ACCESS:-false}"
      GINKGOID_TRUSTED_PROXY_CIDRS: "${GINKGOID_TRUSTED_PROXY_CIDRS:-}"
    ports:
      # 由宿主机的 HTTPS 入口转发，应用 HTTP 只监听宿主机回环端口。
      - "127.0.0.1:8080:8080"
    volumes:
      # SQLite 主文件、WAL 和 SHM 必须位于同一本地卷。
      - ginkgoid-data:/data
      - ginkgoid-privacy-state:/privacy-state
      - type: bind
        source: ./secrets/signing-key.pem
        target: /run/ginkgoid/signing-key.pem
        read_only: true
        bind:
          create_host_path: false
      - type: bind
        source: ./secrets/privacy-keys.json
        target: /run/ginkgoid/privacy-keys.json
        read_only: true
        bind:
          create_host_path: false
volumes:
  ginkgoid-data:
  ginkgoid-privacy-state:
```

主站和 Demo 都从仓库根目录构建。用 `.dockerignore` 排除各级目录的运行文件、秘密和独立测试目录。`.gitignore` 也排除本地秘密和运行数据。

```text
.git
**/.env
**/.env.*
**/secrets
**/data
**/privacy-state
**/backups
**/*.db
**/*.db-*
node_modules/
test/
```

锁定 `modernc.org/sqlite` 后，以候选二进制在验收库执行 `SELECT sqlite_version()` 并记录结果。使用已修复 WAL-reset 的内核，例如 SQLite 3.51.3 或更新版本，或已核实回移修复的版本。对外分发时明确项目许可并检查实际 Go 依赖及基础镜像的许可证、声明和分发义务。发布记录包含 Go 工具链、依赖锁和基础镜像摘要。 [SQLite WAL-reset 说明](https://www.sqlite.org/wal.html#the_wal_reset_bug) · [Docker 构建上下文](https://docs.docker.com/build/concepts/context/#dockerignore-files)

### 14.3 启动、初始化与恢复

启用 Cloudflare 分发时，回源 TLS 使用 Full (strict)。有登录态的页面、授权回调和令牌接口设为绕过缓存，保留应用的 `Cache-Control: no-store`，对公开静态资源单独配置缓存。Nginx 只在来自可信 Cloudflare 代理时读取 `CF-Connecting-IP`，再覆盖发送给 OP 的 `X-Real-IP`。启用前核对访问处理的地域和适用的告知要求，启用后验证登录、回调和原有 IP 限流。 [回源 TLS](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/) · [缓存控制](https://developers.cloudflare.com/cache/concepts/cache-control/) · [客户端 IP](https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-connecting-ip)

1. 在首次构建前准备构建排除规则、RSA 私钥及隐私密钥环。以下为 Linux Docker Engine 示例。已有部署复用其密钥环和独立处置卷，密钥文件归运行 UID 10001 且只读。
2. 在宿主 HTTPS 入口将 issuer 域名转发至 `127.0.0.1:8080`。按 §13.2 配置入口限流、请求大小和超时，覆盖 `X-Real-IP` 为真实客户端地址，按应用实际看到的 peer 设置精确 CIDR。Docker 端口转发后的 peer 可能是网桥地址。用两个独立来源验证入口及应用限流，并验证客户端自带的来源头被覆盖。发行方始终从配置读取。
3. CLI `admin bootstrap --username owner --password-stdin` 从 stdin 读取有界的一行密码，只移除行结束符。CLI 执行迁移，以写事务判定管理员尚未存在并创建待验证邮箱的管理员账号。用户名冲突或重复执行时返回冲突。`serve` 可在首位管理员邮箱验证前启动，管理员验证邮箱并重新登录后才可操作管理端。
4. `serve` 顺序执行配置和密钥校验、WAL 检查与迁移、核对独立处置日志及完成待执行处置、规则版本和离线授权状态校正、模板预解析、路由装配，再启动监听和周期清理。离线能力关闭时，监听前以单事务撤销既有离线授权的 Access/Refresh Token，结束含 `offline_access` 的待办流程并使对应未消费码失效，以防以后重新开启时旧状态恢复。scope 按成员匹配。处置失败则启动失败。读头超时 5 秒、读取 10 秒、写入 20 秒、Idle 60 秒，请求 context 预算 15 秒。SIGTERM 后停止接收请求、取消维护任务，等待 HTTP 排空再关闭 Store。
5. 用 Discovery 检查真实 issuer、TLS 和端点。升级前备份。迁移失败回滚事务；迁移成功但需回退时，先检查旧程序的 schema 兼容性，并继续使用已生效的告知和约定。需要还原备份时执行下述恢复流程。

#### 本地账户运维

命令由能够操作持久卷的本地运维人员执行，目标账户按规范化用户名精确查找。密码从 stdin 读入，沿用 bootstrap 的边界和密码校验，结果只记录操作、目标内部 ID、时间和状态。普通账户和管理员使用同一套凭据撤销事务。提交后才报告成功。

| 命令 | 提交效果 |
|---|---|
| `user create --username alice --password-stdin` | 创建待验证邮箱的普通账户并记录协议确认，用于自助注册关闭时的封闭试用。用户完成邮箱验证并重新登录后才取得正式会话。真实用户建号前须完成告知与协议确认。用户名冲突时保留现有账户。 |
| `user reset-password --username alice --password-stdin` | 更新密码摘要并撤销该账户全部 OP 会话、Access/Refresh Token 及未消费码。停用账户保持停用。 |
| `user revoke-sessions --username alice` | 保留密码，撤销该账户全部 OP 会话、Access/Refresh Token 及未消费码。 |
| `user disable --username alice` | 原子标记停用并执行同样撤销。最后一位启用管理员须先通过本地密码重置和撤销处置；常规停用命令拒绝停用该管理员。 |
| `admin transfer --from-subject <sub> --to-subject <sub> --action-id <id>` | 将管理权限从启用的管理员交给已核对归属、已验证邮箱且启用的普通账户。切换角色并撤销双方旧会话及派生凭据在同一事务完成。 |
| `user revoke-rp --subject <sub> --client-id <id> --request-id <id>` | 按 §9.4 撤回该用户对指定 RP 的在线及离线授权。相同办理编号可安全重试。 |
| `user delete --subject <sub> --request-id <id>` | 核实身份后按同一 `request-id` 先写入独立处置日志 `pending` 行，再按 §18.6 事务清理业务数据并追加 `completed` 行。删除与恢复核对均使用带版本的 `subject_mac`。 |

管理员交接前，受让者用自己的普通账号完成登录，运维核对归属并记录交接意图。执行时同一立即事务重查双方状态和角色，先授予再撤销管理权限，并使双方的未消费码、会话、Access/Refresh Token 失效。交接一旦进入写事务，其他停用和注销操作使用相同的最后管理员保护及锁。交接提交后，核对受让者完整登录和管理入口，原管理员可继续以普通身份使用服务或申请注销。失败时按持久化状态判定是否需要重试，权限不作部分交接。

#### 备份、恢复与密钥事件

独立发号记录位于 `GINKGOID_PRIVACY_JOURNAL_PATH` 同目录，文件名为处置日志文件名加 `.subject-sequence`。SQLite 回滚可能产生跳号。恢复业务快照时保留最新的独立发号记录，不能随业务数据库回退。未能核对发号记录时暂停建号。

测试环境迁移已签发的旧 `sub` 时，停服备份后运行 `maintenance migrate-test-subject --username <测试用户名>`。该命令撤销该账号旧凭据和站点授权，保留内部账号与隐私证据关联。接入站点需要重新绑定新标识。迁移后立即取得新快照，旧快照仅用于隔离回滚，避免恢复旧 `sub` 后对外提供服务。

1. 备份记录快照时间、schema 版本、issuer、活动 `kid`、密钥版本和独立处置日志的核对序号。在线使用 SQLite Backup API 或等价命令，离线停服务后保存一致的数据卷。数据库备份与签名/HMAC 等秘密分开加密保存。独立保存并加密备份账号删停和密码重置、用户名变更、邮箱换绑、管理员交接、RP 停用、回调和准入策略变更及密钥轮换的最少核对记录。合规证据按 §18.6 的期限独立归档。还原业务卷时直接使用经核对的最新处置日志和归档。
2. 隔离外网入口、停止服务和定时任务，在隔离环境恢复并检查 `integrity_check`、`foreign_key_check`、schema 版本、有效的密钥集合及处置日志覆盖范围。按独立记录顺序核对快照后已完成的处置，以及快照前后仍待执行的处置。按 `sub` 核对当前用户名、邮箱绑定和管理员名单、RP 配置和当前 OP 规则。若无法核实账号状态或绑定，先停用账号或隔离邮箱绑定。若无法恢复当前密码状态，受控重置后方可恢复登录。对无法核实的 RP 保持停用。可能回退的 RP secret 必须重新轮换，验证 RP 已切换且旧 secret 无法认证。日志或密钥缺失且无法确认影响范围时保持入口隔离。
3. 保持入口隔离，在恢复副本上运行 `maintenance restore-backup`。命令读取最新独立处置日志，在一次写事务中检查 SQLite 完整性与外键，重放已办结和待办理的邮箱换绑与注销，并撤销全部 OP 会话和 Access/Refresh Token。保留已消费码、轮换历史及未到期的同意证据，标记全部未消费码失效，清理待办授权、在线同意和邮箱挑战，并递增浏览器登录代数。日志缺失、不可解析或密钥不齐时停止恢复。确认从未生成任何处置记录的部署可以准备空日志文件。命令支持重试，普通启动仍只处理待执行处置。恢复后的浏览器重新登录、RP 重新授权，已签发 JWT 与 RP 本地会话由各 RP 按事件范围处理。
4. 核对 issuer、当前签名密钥、JWKS 和回调清单。恢复验收同时验证快照中的旧 Cookie、未消费码、Access Token、Refresh Token 和已轮换的 RP secret 均不可用，并确认新登录、换码、UserInfo 正常，再恢复入口。若怀疑签名私钥泄漏，先隔离公开入口，从 JWKS 移除受影响公钥，用独立新密钥恢复签名；逐个 RP 清理旧公钥缓存及受影响的本地会话，确认拒绝旧 `kid` 后再恢复接入。常规轮换的旧公钥保留期仅适用于可信密钥。

邮箱换绑或依法移除邮箱时，核验请求及原绑定后，先由 `src/internal/journal` 获取 `/privacy-state/actions.log` 的排他 `flock`，追加一条单行 JSON `pending` 记录并执行文件与目录 `fsync`，再提交 SQLite 变更，成功后追加同 `action_id` 的 `completed` 记录并 `fsync`。记录包含操作编号、带版本的 subject MAC、失效的 `binding_id`、动作、时间和状态。验证码和当前绑定通过写事务内的复核后，才将待执行记录刷盘。提交后才反馈成功，完成状态写入失败时留下可重放记录。待执行记录在服务启动前核对，运行中发现的异常交由受控重试处理，受影响的旧绑定在处理完成前暂停用于准入。重放先调用 `ListUserIdentities` 扫描匹配 `subject_mac` 解析 `:user_id`，再按不可变的 `binding_id` 移除快照中的旧绑定及有关挑战；其他新绑定继续有效。若业务快照没有已经重新验证的新绑定，账号回到仅可验证邮箱的状态。已经失效的绑定和已注销账号可以重复重放。全量凭据失效仍会更新浏览器代数。日志记录至少保留到所有可能恢复出旧状态的快照到期。演练记录实际可恢复时间点和耗时。 [SQLite Backup API](https://www.sqlite.org/backup.html)

```sql
-- 解析 subject 后仅清理待处置的旧绑定和基于该绑定申请的挑战。
DELETE FROM email_challenges
WHERE user_id = :user_id AND expected_binding_id = :old_binding_id;
DELETE FROM user_emails
WHERE user_id = :user_id AND binding_id = :old_binding_id;
```

`maintenance restore-backup` 在重放处置后执行以下凭据更新。单独运行 `maintenance invalidate-credentials` 时也执行这些更新。CLI 会先应用数据库迁移，迁移失败时停止操作。

```sql
UPDATE sessions SET revoked_at = :now WHERE revoked_at IS NULL;
UPDATE browsers SET generation = generation + 1;
UPDATE access_tokens SET revoked_at = :now WHERE revoked_at IS NULL;
UPDATE refresh_tokens SET revoked_at = :now WHERE revoked_at IS NULL;
UPDATE authorization_codes SET invalidated_at = :now
WHERE used_at IS NULL AND invalidated_at IS NULL;
DELETE FROM authorization_requests;
DELETE FROM email_challenges;
DELETE FROM consents;
```

首次部署时可使用以下命令。

```text
# 首次生成私钥，避免覆盖已经在使用的密钥。
mkdir -p secrets
test ! -e secrets/signing-key.pem || exit 1
ginkgo_key_tmp=$(mktemp)
chmod 600 "$ginkgo_key_tmp"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$ginkgo_key_tmp" &&
  sudo install -o 10001 -g 10001 -m 0400 "$ginkgo_key_tmp" secrets/signing-key.pem
rm -f "$ginkgo_key_tmp"
test -f secrets/signing-key.pem || exit 1

# 首次生成隐私密钥环，已有部署复用原来的文件。
test ! -e secrets/privacy-keys.json || exit 1
ginkgo_privacy_tmp=$(mktemp)
ginkgo_privacy_key=$(openssl rand -hex 32) || exit 1
printf '{"active":"v1","keys":{"v1":"%s"}}\n' "$ginkgo_privacy_key" > "$ginkgo_privacy_tmp"
unset ginkgo_privacy_key
sudo install -o 10001 -g 10001 -m 0400 "$ginkgo_privacy_tmp" secrets/privacy-keys.json
rm -f "$ginkgo_privacy_tmp"
test -f secrets/privacy-keys.json || exit 1

# 先按 §18.5 准备 SMTP 配置和密钥，再验证 Compose 配置。
export COMPOSE_FILE=compose.yaml:compose.email.yaml
# 将域名替换为已配置 TLS 的真实 issuer。
export GINKGOID_ISSUER=https://id.example.org
docker compose -f compose.yaml -f compose.email.yaml config --quiet
docker compose build

# 在 Bash 中输入管理员初始密码，避免将密码放到命令参数和 shell 历史。
read -r -s -p '管理员密码：' ginkgo_admin_password
printf '\n'
printf '%s\n' "$ginkgo_admin_password" |
  docker compose run --rm -T ginkgoid admin bootstrap --username owner --password-stdin
unset ginkgo_admin_password

# 启动应用，通过外网入口检查 Discovery。
docker compose up -d
curl --fail --silent --show-error "$GINKGOID_ISSUER/.well-known/openid-configuration"
# 用浏览器以初始凭据进入邮箱验证。验证并重新登录后，再检查管理入口。

# 常规签名密钥轮换三步：1) 导出下一把 SPKI 公钥挂入 GINKGOID_JWKS_EXTRA_DIR 并重启预发布；
# 2) 等待超过 JWKS max-age（300 秒）及 RP 缓存窗口后，将旧公钥移入额外公钥目录、替换 signing-key.pem 并重启；
# 3) 等待超过 ID Token TTL（300 秒）加允许时钟偏差后移除旧公钥文件并重启。
openssl pkey -in secrets/next-signing-key.pem -pubout -out secrets/jwks-extra/next.pem
```

## 15. 测试策略

### 15.1 分层与协议一致性

| 层 | 必测场景 |
|---|---|
| `config` | 缺 issuer/key、无效 CIDR、非法 bcrypt cost、路径限制、显式代理匹配与未配置行为。 |
| `model` | 时间边界、scope 集合规则、公开 subject 不随用户名变化。 |
| `oidc` | RFC 7636 附录 B 正例及字符/长度反例；Go RSA 公钥验签；更改 header/payload 后失败；RFC 7638 e/kty/n 指纹与 JWKS 公钥一致；解析非 RSA/过短密钥失败。 |
| `store` | 临时文件数据库验证 WAL、外键和新连接 PRAGMA；验证邮箱必需迁移及旧状态升级；验证每次授权仅一个可轮换刷新记录、条件更新、回滚、墓碑清理及备份恢复。 |
| `service` | 假时钟及窄接口，覆盖 prompt/nonce/max_age、旧流程、scope、回调精确匹配、管理员固定有效期、密码确认、旧密码摘要并发、旧 secret 及撤销事务提交顺序。 |
| `handler/router` | `httptest` 校验路由和方法、限长、来源、CSRF、各流程 Cookie、管理错误、Bearer challenge、Token no-store、HTML 转义及 Host 对 issuer 无影响。 |
| 端到端 | 用独立 RP 测试程序驱动 Code Flow，从 Discovery/JWKS 验 JWT，完成 UserInfo 和登出；启用离线测试配置时另验收授权与刷新。使用首批两家真实 RP 的实际库和真实浏览器验收，记录版本、配置及测试结果。用跨站表单验证授权 POST 的会话续接，并参照 OpenID Foundation 套件记录协议通过项和未覆盖项。 |

命名 `Test方法_场景`，每个函数按 §3.2 注明目的和对应条款。表驱动 case 带 `name`，失败信息输出场景及非敏感值，数据库用 `t.TempDir()` 真实文件并由 `t.Cleanup` 关闭。

```go
package oidc

import "testing"

// TestVerifyS256_RFCVector 验证 RFC 7636 附录 B 的 challenge 和错误 verifier。
func TestVerifyS256_RFCVector(t *testing.T) {
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	cases := []struct {
		name     string
		verifier string
		want     bool
	}{
		{"标准向量", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", true},
		{"单个合法字符变化", "aBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", false},
		{"空 verifier", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := VerifyS256(tc.verifier, challenge); got != tc.want {
				t.Errorf("校验结果为 %t，期望 %t", got, tc.want)
			}
		})
	}
}
```

### 15.2 并发与故障

- 同一码两个并发合法兑换只会成功一次。第二条请求经过绑定检验后撤销第一条派生凭据；另一客户端提交同一码不应触发撤销。
- 两个合法刷新请求争用同一个旧 token，只轮换一次；重用提交后该 `code_id` 的 Access/Refresh Token 均失效，同 RP 的另一次授权、另一 RP 和其他用户仍可用。重复提交、主动撤销、过期、错误归属不能再次触发处置。
- 模拟刷新响应丢失但事务已提交，RP 清除旧令牌后重新授权。重新授权取得的凭据应正常工作，其他授权保持可用。
- 用提交、签名和插入失败注入验证旧码/旧 token 在已确定回滚时仍可使用。模拟重复使用分支提交失败时，没有成功撤销的业务结果。
- 并发续期最多更新一次；撤销后的续期不复活。增加同一来源并发计数，允许次数必须等于窗口阈值。
- 同一流程的两个确认请求只产出一条授权码。测试 RP 告知或 OP 规则版本变化后的旧表单、用户撤回与换码或刷新并发、拒绝离线但允许在线、同一办理编号重试、同 RP 其他用户及同用户其他 RP 不受影响。管理员权限、账户密码重置、并发停用与换码、轮换 secret 与换码均按提交顺序得到可解释结果。
- 管理员交接验收覆盖正常接管、双方旧会话及派生凭据失效、旧管理员注销、角色更新失败回滚，以及交接期间并发停用或注销最后一位管理员。
- 恢复验收覆盖 A 换绑到 B 后恢复 A、快照已经包含 B、操作持久化后业务提交失败、业务提交后完成记账失败、重复重放及处置日志缺失。验证原绑定不能重新用于准入，新绑定只在快照确有其有效记录时继续可用。
- 用户名保留验收覆盖注册与本地建号共享检查、有效期边界、密钥轮换、重复恢复及保留期已过后同名注册再注销。业务备份中按原处置时间重放。
- 两个账号并发改为同一规范化用户名，只有一方成功；改名与注册、CLI 建号争用同一名称时也是如此。覆盖大小写等价、注销名称保留、旧改名表单、旧用户名登录与改名并发，以及改名后 `sub` 和已有授权保持一致。
- 浏览器登出与登录、签码、换码、刷新并发时，按提交顺序验证结果。旧登录表单不得在登出之后建立会话，登出前已生成的码与令牌全部失效。验证另一浏览器中的同一账户凭据继续有效。

### 15.3 手工验收与质量门槛

```text
# 在已完成的模块根目录执行质量检查，gofmt 输出须为空。
gofmt -l src test demo
go vet ./...
go -C demo-oidc-rp vet ./...
go run ./test -race -count=1
revive -set_exit_status -config revive.toml ./...
docker compose -f compose.yaml -f compose.email.yaml config --quiet
```

- 默认启动时确认自助注册关闭。CLI 创建普通账号和初始管理员，重复初始化应拒绝，未验证邮箱时两类账号均只能进入验证页。验证并重新登录后，普通用户访问管理页得到 403，管理员可以登记 RP。另在开启自助注册的测试配置下确认缺少有效邮件挑战时无法创建账户。验证 RP 管理权限和 8 小时管理员会话有效期。
- 浏览器对第一个 RP 登录并同意，对第二个 RP 使用同一 OP session，确认在线同意按 RP 各自记录；第二个 RP 带 `prompt=login` 重新验证同一账号密码时，确认第一个 RP 已获得的 Access/Refresh Token 保持有效，而在 `/account` 一键撤回第一个 RP 授权后其凭据立即失效。分别核对授权回调和 ID Token 的 state/nonce、issuer、audience、kid 及 UserInfo subject。
- 默认配置下确认 Discovery 只声明 `authorization_code`，请求离线范围只获得已支持的在线范围。另在离线配置中分别验证缺少 consent 和显式同意，核对只有后者获得 Refresh Token；关闭再开启后复查旧流程、码和刷新凭据均无法复活。
- 两家真实 RP 分别在 Chrome/Edge、Safari 与 Firefox 中验证顶层 GET、表单 POST、Basic、`state`、`nonce`、`prompt`、`max_age`、回调错误、UserInfo、签名轮换及 `/login`、`/consent` 提交后 303 跳转至外部 RP 回调不被 CSP 拦截。在无既有 Cookie 的真实浏览器并发发起两个首次授权，覆盖响应乱序、其中一个先完成和两个流程的交互；验证交换 Cookie、跨浏览器提交句柄、错误 verifier 或 CSRF 均被拒。确认跨站 POST 缺少会话 Cookie 时，303 续接仍能复用原会话；并行 GET/POST 应各自完成授权。
- 通过测试时钟推进至剩余 29 天、少 1 秒及已过期，核验数据库与 Cookie 续期。在同一浏览器中用两个 RP 分别完成首次登录和重新认证，主动退出后确认两个 RP 从该浏览器取得的旧码、Access Token、Refresh Token 均失效。另测无现用会话 Cookie、首次并行页签、跨账号历史和另一浏览器仍有效的情形。
- 演练本地密码重置、全部会话撤销和停用，验证旧码和两类令牌失效。恢复一份早于登出、密码重置、用户停用、RP 停用和轮换 secret 的快照；按 §14.3 完成处置后，逐项验证旧状态未恢复。独立演练签名密钥泄漏处置，确认两家 RP 均拒绝旧 `kid`。
- 在目标部署机记录 CPU、入口配置、bcrypt cost、并发上限和请求组合，测登录及换码 P95、SQLite 写事务耗时、`SQLITE_BUSY` 比例和入口限流效果。记录正常负载及突发流量下的结果，由维护者结合首批 RP 的可接受登录时延确认发布值。
- 在候选容器以无真实数据的目录验证构建上下文排除规则，记录二进制运行时 SQLite 版本。按 §18.6 留存真实用户试用及公开服务的适用验收材料。


#### 本地双 RP 记录（2026-12-09）

在回环地址运行一个 OP 和两个 Demo 进程。两个 RP 使用独立 HTTPS 主机、客户端凭据、精确回调与 SQLite 文件。Chromium 对两个 RP 发起的授权导航均发送 `Sec-Fetch-Site: cross-site`。已验证首次登录甲站、乙站复用 OP 会话并单独授权、两个站点各持自己的登录 Cookie，以及撤回甲站后乙站仍可访问。甲站再次登录时须重新授权。另用独立浏览器上下文确认乙站仍要求登录。注册和管理员邮箱绑定使用本地 TLS SMTP 接收器。

此记录覆盖同一 RP 实现的双站联调。不同 RP 库、其他浏览器和目标部署机的验收仍按上面的清单执行。

## 16. 演进路线

| 触发条件 | 演进工作 |
|---|---|
| 管理员或敏感 RP 要求二次认证 | 实装 TOTP，定义 enrollment、恢复码、重放窗口、密钥加密，新增应答页面与认证强度语义。 [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) |
| RP 需要标准化发起 OP 登出 | 增加 end-session 端点、登记并精确匹配 logout URI，明确 `id_token_hint`、认证/确认与 `state` 语义，更新 Discovery。 [OIDC RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) |
| 独立资源服务需要验证 opaque Access Token | 按需求引入受认证的检查端点，返回最小 metadata 并限制调用权限。 [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) |
| 单节点可用性不再满足目标，或写等待持续超出 SLA | 先测 SQLite writer 竞争、busy 率和事务时延。需要多个进程写入且必须保留清晰事务语义时，评估迁移 MySQL。只有分布式限流或会话共享有明确收益时再评估 Redis，设计失败时的策略与一致性。 |
| 第三方开发者需要自助接入 | 设计标准客户端注册、主体授权、注册令牌与生命周期，保留管理端现有运营功能。 [OIDC Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0.html) |
| 用户需要用上游账号登录 GinkgoID | 将 OP 账户与登录凭据分离。沿用站内账号标识和邮箱验证规则，按稳定外部身份建立显式绑定。 [OP 账户与第三方登录设计](GinkgoID-OP账户与第三方登录设计.md) |

## 17. 附录

### 17.1 错误码速查

| 对外标识 | 端点 | 状态或传输 |
|---|---|---|
| `invalid_request` | authorize/token/userinfo/管理输入 | authorize 可信时 303，否则 400；其他 400。 |
| `invalid_client` | token | 401 + Basic challenge。 |
| `invalid_grant` | token | 400。映射 `ErrInvalidGrant`、`ErrTokenReused` 与经验证的已用码。 |
| `invalid_scope` | authorize/token | 303/400。 |
| `unsupported_response_type`、`request_not_supported`、`request_uri_not_supported`、`registration_not_supported` | authorize | 可信回调 303，前提是响应模式受支持。 |
| `unsupported_grant_type` | token | 400。 |
| `login_required`、`consent_required`、`interaction_required`、`access_denied` | authorize | 可信回调 303。 |
| `invalid_token`、`insufficient_scope` | userinfo | 401/403 + Bearer challenge。 |
| `invalid_credentials`、`unauthenticated` | 浏览器写端或管理 API | 401。受保护的浏览器 GET 可 303 登录。 |
| `forbidden`、`csrf_failed`、`registration_closed` | OP 与管理 | 403。 |
| `flow_unavailable` | OP 继续流程 | 400 本地错误页。 |
| `consent_changed` | 同意表单 | 409 本地错误页，原签名表单对应的告知或同意状态已变化。 |
| `client_not_found` | 管理 | 404。 |
| `client_disabled`、`username_unavailable` | 管理/注册/改名 | 409。 |
| `rate_limited` | 登录、注册 | 429 + Retry-After。 |
| `server_error`、`temporarily_unavailable` | 适用端点 | 500/503；authorize 有可用可信回调时传 OAuth 错误。 |

### 17.2 Claims 速查

| Claim | ID Token | UserInfo | 来源/约束 |
|---|---|---|---|
| `iss` | 必有 | — | 配置的 issuer，精确匹配。 |
| `sub` | 必有 | 必有 | 不可变公开 subject，两响应一致。 |
| `aud` | 必有 | — | 单元素 JSON 数组，唯一值为请求 RP 的 client ID。 |
| `exp`、`iat` | 必有 | — | NumericDate 秒，ID Token TTL 300 秒。 |
| `auth_time` | 始终提供 | — | 用户实际完成密码认证的时间，`max_age` 时必须提供。 |
| `nonce` | 请求提供时必有 | — | 原样映射初始授权请求中的 `nonce`；封闭试用要求非空，若按验收放宽可选则在请求未提供时省略。 |
| `preferred_username` | — | `profile` 时返回 | 查询时的规范化用户名，可修改。RP 用 `iss + sub` 识别账号。 |

`azp`、`at_hash`、`c_hash`、`acr`、`amr` 不属于本文首期响应。单受众、Code Flow 且无认证强度扩展时允许省略。〔Core §2、§3.1.3.6、§5.3、§5.4〕

### 17.3 环境变量速查

| 目标 | 变量 |
|---|---|
| 入口、备案和合规 | `GINKGOID_ISSUER`、`GINKGOID_ICP_RECORD_NUMBER`、`GINKGOID_PSB_RECORD_NUMBER`、`GINKGOID_TERMS_VERSION`、`GINKGOID_PRIVACY_POLICY_VERSION`、`GINKGOID_PRIVACY_KEYS_FILE`、`GINKGOID_PRIVACY_JOURNAL_PATH`、`GINKGOID_LISTEN_ADDR`、`GINKGOID_TRUSTED_PROXY_CIDRS` |
| SQLite | `GINKGOID_DB_PATH` |
| 私钥与公钥轮换 | `GINKGOID_SIGNING_KEY_FILE`、`GINKGOID_JWKS_EXTRA_DIR` |
| 注册与认证 | `GINKGOID_ALLOW_REGISTRATION`、`GINKGOID_BCRYPT_COST`、`GINKGOID_BCRYPT_MAX_CONCURRENCY` |
| 离线授权 | `GINKGOID_ENABLE_OFFLINE_ACCESS` |
| 邮箱与回调域 | `GINKGOID_EMAIL_MODE`、`GINKGOID_ALLOWED_EMAIL_DOMAINS`、`GINKGOID_RP_REDIRECT_HOSTS`；邮件凭据见 §18.5。 |
| 限流 | `GINKGOID_REGISTER_LIMIT`、`GINKGOID_REGISTER_WINDOW_SECONDS`、`GINKGOID_LOGIN_LIMIT`、`GINKGOID_LOGIN_WINDOW_SECONDS` |
| 日志 | `GINKGOID_LOG_LEVEL` |

默认值和校验规则见 [§14.1](#141-环境变量)。

### 17.4 目录速查

| 要查的行为 | 入口 |
|---|---|
| 启动、迁移与管理员引导 | `src/cmd/ginkgoid/`、`src/internal/config/` |
| URL、参数及错误响应 | `src/internal/router/`、`src/internal/handler/` |
| 页面、模板与同源样式 | `src/web/templates/`、`src/web/static/` |
| 会话、授权与处置重放 | `src/internal/service/`、`src/internal/journal/`、`src/internal/model/` |
| 表、原子写入和清理 | `src/internal/store/`、`src/internal/store/migrations/` |
| JWKS、RS256、PKCE 与发信 | `src/internal/oidc/`、`src/internal/mailer/` |

### 17.5 推荐 lint 配置

将以下内容保存为 `revive.toml`，在 CI 固定审核过的 revive 版本。启用导出注释、包注释与常见错误检查。中文句号、协议条款、测试注释和复杂函数步骤仍由评审核对。 [revive 规则](https://github.com/revive-lint/revive/blob/master/RULES_DESCRIPTIONS.md)

```text
# revive.toml
severity = "error"
confidence = 0.8
errorCode = 1

# 导出标识符及包注释遵循 Go 文档格式。
[rule.exported]
[rule.package-comments]

# 同时检查 SQL 或事务错误被忽略等常见问题。
[rule.unhandled-error]
[rule.error-return]
[rule.error-naming]
[rule.context-as-argument]
```

## 18. 设计评估与中国大陆部署适配

### 18.1 评估结论

对个人维护、几百用户、已有可信 Web RP 的部署，单实例、SQLite WAL、标准库 HTTP 和 Code Flow + PKCE 合理。独立事务处理码消费、刷新轮换和撤销，能覆盖最关键的一致性问题。首期把 RP 限在能保管 secret 的服务端应用，也让客户端认证边界可控。

| 评估项 | 实施取舍 |
|---|---|
| 协议自实现 | 保留预定技术栈。上线门槛是先用独立 RP 库验收发现、登录、刷新、密钥轮换和错误路径。应用内只实现本项目需要的签名与协议拼装，RSA、随机性、TLS 使用 Go 标准库。 |
| 离线刷新和授权范围 | 默认关闭。启用后重用仅处置同一次授权，RP 按授权串行刷新，结果不明时重新授权。 |
| 会话和账号安全 | 正式使用前须验证邮箱。普通账户 30 天滑动，管理员固定 8 小时，RP 管理按 §12 校验会话、角色和 CSRF。换绑邮箱撤销账号的全部会话，主动登出撤销当前浏览器的历次会话。 |
| 公开自助注册 | 应用和 Compose 默认关闭，封闭试用用 CLI 创建账户。准备好用户告知、域名策略、账号恢复和发送限额后才开放。 |
| 个人信息生命周期 | 基础版本允许停用账号。上线处理真实用户之前还需落实数据查询、更正、撤回和删除渠道，含受控清理和备份处理；见 §18.6。 |

### 18.2 三种不同的验证

| 名称 | 能证明什么 | 配置与用途 |
|---|---|---|
| 邮箱验证 | 用户能收到某个邮箱的邮件并完成挑战。 | 例如提交 `alice@example.org` 后输入邮件验证码。可用于注册准入或现有账户绑定。 |
| 邮箱域限制 | 经过验证的邮箱域属于允许清单。 | 只允许精确的 `example.org` 时，`alice@sub.example.org` 和 `alice@example.org.other.net` 都不通过。若还要允许子域，将该子域逐条登记。把公开邮箱域放进清单时，该域的普通邮箱持有人也可满足准入条件。日常登录仍用用户名和密码。 |
| RP 回调域限制与归属核验 | 一个回调主机在运营者批准清单内，可另行核对域名控制。 | 例如只准 RP 登记 `notes.example.org`。自有域由管理者核验；其他域可先验证约定的 DNS TXT 值再加入允许清单。授权和换码仍比对完整 HTTPS URI。 |

邮箱验证码和域归属表达技术控制权，涉及法定真实身份认证的业务须使用适用的身份认证措施。服务主要面向中国大陆，运营者确认已有非经营性 ICP 备案。具体备案覆盖范围、RP 功能、服务器和备份位置及发信商按 §18.6 核对。

### 18.3 注册模式、允许清单与 OIDC 边界

| 模式 | 自助注册 | 已有账户与 RP |
|---|---|---|
| `verified` | 创建账户前必须完成邮箱挑战。 | 适用于所有账号。未验证邮箱的人工开通账户和历史账户只能取得验证用会话。 |
| `allowed_domains` | 邮箱挑战成功且邮箱域在全局允许清单后创建账户。 | 有效邮箱须继续符合当前全局清单。RP 可再设置更窄的独立清单；同一访问要满足全部适用条件。 |

- 邮箱先验证为普通的 ASCII `local@host`，只支持 dot-atom 本地部分且最多 64 字节，总长不超过 254 字节。拒绝 display name、引号、控制字符、地址列表、末尾点、IP 字面量。域名转小写并按 ASCII DNS 标签语法校验。本地部分保留原大小写和符号以供投递，已验证邮箱的唯一索引按 ASCII 大小写不敏感匹配。非 ASCII 域名由部署者预先配置 ASCII A-label，首期不处理 SMTPUTF8，也不做加号别名或点号归并。发信时只使用服务端校验后的地址。
- 注册或绑定发信前、确认时及 RP 准入时逐字符比较规范化域。初始授权、签码、换码、刷新和 UserInfo 都复查有效策略。有交互的用户可先跳同源绑定页；非交互授权返回 `interaction_required`，资格不符返回 `access_denied`；换码或刷新不满足资格采用 `invalid_grant`，UserInfo 发 Bearer `invalid_token`。如果新增邮箱限制后检测到旧授权的邮箱曾变更，按 §18.4 撤销旧凭据。资格变化无法撤回已交给 RP 的 JWT，现有 RP 本地 session 由 RP 管理。〔OIDC Core §3.1.2.6、§3.1.3、§5.3.3、§12；RFC 6749 §5.2；RFC 6750 §3.1〕
- 第一阶段邮箱用于 OP 内部准入，现有 Discovery、ID Token、UserInfo 无需增加 `email` 或 `email_verified`，RP 继续以 `iss + sub` 作为用户键。将来确有接入方需要邮箱时，再评估 `email` scope 和独立授权页面，按 Core §5.1、§5.4 控制 disclosure。
- 回调主机清单由 `GINKGOID_RP_REDIRECT_HOSTS` 指定。启用时，新增、编辑、授权及兑换均要求主机匹配，同时维持 §13.1 的完整 URI 匹配。对管理者已控制的站点可根据域名管理账户核验；如使用 DNS TXT，给每个待批准 RP 和精确 host 生成一条短期随机挑战，从可信解析器核对 `_ginkgoid-verify.<host>` 的完整值，并记录核验时间、方式和操作者。开发者获批后通过申请页在线核验 DNS。核验成功且所有 HTTPS 回调使用同一精确域名时自动批准。开发者后续只能替换回调路径，原协议、主机、端口和查询参数保持固定。变更到新域名需要重新申请和核验。
- 独立 RP 清单通过现有管理表单或 JSON 的新增可选字段 `allowed_email_domains` 编辑并由 Service 验证，JSON PATCH 可仅更新该字段，不能和 `disabled:true` 混用。允许清单空数组表示无额外限制。变更 RP 邮箱规则后，要求用户重新授权：在更新事务内撤销该 RP 已有 Access/Refresh Token，标记未消费码失效，清理该 RP 的待办流程与 consent。已消费码及刷新墓碑仍按 §8 清理窗口保留。全局规则或回调 host 清单变更时，短暂停机并对受影响 RP 执行同样操作，再用新配置启动，避免旧凭据在之后规则放宽时恢复有效。

### 18.4 邮箱流程

| 端点 | 输入 | 响应 |
|---|---|---|
| GET `/register` | 原流程可选 `tx`，可选 `ch`（PRG 回跳挑战句柄） | 200 展示必需邮箱验证流程，注册关闭时 403。 |
| POST `/register/email` | `email,csrf`，可选 `tx`，flow 或 form Cookie | 303 到 `GET /register`（携带挑战句柄并续期该注册表单 Cookie），避免浏览器刷新重放 POST；邮件投递结果与邮箱已占用状态走统一文案。错误输入 400，禁用或 CSRF 403，429 限流，发信系统整体不可用时 503。 |
| POST `/register` | 按 §6.5 提交，`email_challenge,email_code` 必填 | 成功 303 登录；挑战、绑定、失败次数、邮箱占用等统一 400，用户名冲突仍按 §6.5。 |
| GET `/account/email` | 正式或邮箱验证用会话，可选 `tx`、`ch`、flow 或 form Cookie | 200 显示首次绑定或换绑表单，已绑定邮箱只显示掩码，未认证 303 登录。 |
| POST `/account/email` | `action=send`（`email,current_password,csrf`）或 `action=confirm`（`email_challenge,email_code,csrf`）；关联流程时带 `tx` | 发信后 303 回到表单，验证成功后撤销相应会话并 303 登录。无会话或当前密码错误 401，挑战或输入 400，CSRF 403，限流 429，统一系统错误 503。 |

1. **发送。** 校验 CSRF、开放状态、发送模式、邮箱合法性和域。对来源和邮箱分别限制发送次数；账户侧在通过来源限流和密码限流桶检查后再用受控并发信号量校验 `current_password`。生成不可预测的 32 字节随机句柄与八位均匀随机数字（保留前导零），在短事务删除同浏览器、同用途和地址下未消费的旧挑战并写入新挑战，独立注册表单同步重置对应 Cookie 的 10 分钟有效期（带 `tx` 时挑战有效截止取 `min(now+600, flow.expires_at)` 并在页面提示剩余时间），提交后通过 TLS SMTP 发信并 PRG 303 回显。邮件只列出验证码、有效期和用途。已占用邮箱不写入有效验证码挑战，但通过同一 TLS SMTP 链路向该邮箱发送“有人尝试使用此邮箱在 GinkgoID 注册或绑定，如非本人操作请忽略”的安全提醒并返回相同格式的占位句柄与统一页面文案，消除响应耗时枚举侧信道。UI 不显示第三方 SMTP 原文。
2. **绑定。** 注册挑战绑定 flow/form Cookie、可选授权 `tx` 和目标邮箱。账户侧挑战还绑定用户、会话及发送时的原 `binding_id`，首次绑定的原 ID 为空。验证码使用独立服务密钥计算 HMAC-SHA256，以长度编码绑定挑战、用途、规范化邮箱和验证码。确认时恒时比较 MAC。数据库仅存验证码 MAC。换绑成功前保留原验证邮箱。SMTP 使用独立账户，发信方按实际域配置 SPF/DKIM/DMARC。
3. **尝试次数。** 发送默认每来源 10 分钟 10 次、每邮箱 1 小时 3 次，按已存在 SQLite 固定窗口实现。每挑战最多 10 分钟、最多 5 次错误。错误尝试在事务中条件递增并提交，避免错误响应回滚后可无限猜测；验证码失败后的同一窗口计数依然保留。
4. **原子确认。** 发信前完成告知。确认时在事务内重读告知版本、挑战、浏览器、用户、会话和原绑定状态，条件消费成功后，在同一事务创建或替换绑定并写入最少处理证据。每个绑定使用独立随机 `binding_id`。换绑按 §14.3 先记录旧绑定失效意图，提交时清理原绑定、在线同意及关联流程，标记未消费码失效，撤销该用户在所有浏览器的会话和 Access/Refresh Token。首次绑定撤销该用户的所有验证用会话。两种情况都在提交后清除当前会话 Cookie 并返回登录；首次绑定可保留仍有效的授权 `tx`，由新正式会话继续。发信在事务外进行。
5. **人工开通与存量账号。** `002_email.sql` 纳入首期必需迁移。CLI 开通的管理员、普通账户及没有有效验证记录的存量账户，输对密码后仅获得固定 10 分钟的 `setup_only` 会话。该会话只可完成邮箱验证和退出，权利受理页面继续公开。它不能访问正式账户页、改名、管理端或 RP 授权，不能滑动续期或原地升级成正式会话。补验证后重新完整登录。历史数据按真实绑定状态处理，不从用户名推断邮箱。若旧原型曾签发无验证邮箱的凭据，入口开放前撤销其会话、未消费码和派生令牌。

```sql
-- 002_email.sql 复用 001 的账户停用和授权码失效字段。
-- 保存当前已验证邮箱及绑定时确认的规则版本；既有用户无绑定，更换时保留原用户 subject。
CREATE TABLE user_emails (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    binding_id BLOB NOT NULL UNIQUE CHECK (length(binding_id) = 16),
    address TEXT NOT NULL UNIQUE COLLATE BINARY,
    domain TEXT NOT NULL COLLATE BINARY,
    policy_version TEXT NOT NULL DEFAULT '',
    verified_at INTEGER NOT NULL
) STRICT;

-- 保存邮箱挑战、隐私规则版本和尝试次数，浏览器与用途完成绑定后才能消费。
CREATE TABLE email_challenges (
    challenge_hash BLOB NOT NULL PRIMARY KEY CHECK (length(challenge_hash) = 32),
    browser_hash BLOB NOT NULL CHECK (length(browser_hash) = 32),
    address TEXT NOT NULL COLLATE BINARY,
    domain TEXT NOT NULL COLLATE BINARY,
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'bind')),
    policy_version TEXT NOT NULL DEFAULT '',
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE,
    expected_binding_id BLOB CHECK (length(expected_binding_id) = 16),
    flow_tx_hash BLOB CHECK (length(flow_tx_hash) = 32),
    code_mac BLOB NOT NULL CHECK (length(code_mac) = 32),
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    used_at INTEGER,
    CHECK (
      (purpose = 'register' AND user_id IS NULL AND session_id IS NULL AND expected_binding_id IS NULL)
      OR (purpose = 'bind' AND user_id IS NOT NULL AND session_id IS NOT NULL)
    )
) STRICT;
CREATE INDEX email_challenges_exp_idx ON email_challenges(expires_at);
CREATE INDEX email_challenges_session_idx ON email_challenges(session_id);
CREATE INDEX email_challenges_target_idx ON email_challenges(browser_hash, purpose, address);

-- 保存每个 RP 的附加邮箱域策略，空数组表示沿用全局策略。
CREATE TABLE client_email_policies (
    client_id TEXT PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
    domains_json TEXT NOT NULL CHECK (
        CASE WHEN json_valid(domains_json)
            THEN json_type(domains_json) = 'array'
            ELSE 0 END
    )
) STRICT;
```

```sql
-- 重发验证码时在同一写事务先移除同浏览器、同用途和地址下未消费的旧挑战，再插入新挑战。
DELETE FROM email_challenges
WHERE browser_hash = :browser_hash AND purpose = :purpose AND address = :address AND used_at IS NULL;

-- 记录一次失败并保留计数，事务由 Service 在返回用户错误前提交。
UPDATE email_challenges SET failed_attempts = failed_attempts + 1
WHERE challenge_hash = :hash AND used_at IS NULL AND expires_at > :now
  AND failed_attempts < 5;

-- 核对用途、Cookie、会话、邮箱域和验证码后，仅让一个事务完成绑定。
UPDATE email_challenges SET used_at = :now
WHERE challenge_hash = :hash AND used_at IS NULL AND expires_at > :now
  AND failed_attempts < 5;

-- 变更单个 RP 的准入策略时，保留码的使用历史。
UPDATE authorization_codes SET invalidated_at = :now
WHERE client_id = :client_id AND used_at IS NULL AND invalidated_at IS NULL;
```

Service 内用 `EmailVerificationService` 编排发送与确认，复用基础版的账户停用和码失效规则。消费端定义每个至多 5 个方法的接口，将创建、查询和消费挑战与绑定邮箱分开声明。Store 做 SQL 和清理。策略查询读取受控邮箱域与 RP 规则，和授权决策保持同一快照。按邮箱计数使用独立 HMAC 用途标签生成索引键，原地址不进入限流 key。Handler 负责表单。带 `tx` 时使用专属流程 Cookie，独立注册使用专属表单 Cookie，邮箱管理使用当前账号会话；换绑时清除这些表单和流程的相关 Cookie。`src/internal/mailer` 做标准库 TLS SMTP 传输，`main.go` 将发送函数注入 Service，外部发信走事务之外。没有额外的运行容器或运行时 Go 依赖。测试用 fake 邮件发送器捕获验证码。

### 18.5 配置和验收

| 配置 | 默认及规则 |
|---|---|
| `GINKGOID_EMAIL_MODE` | 默认 `verified`，可用 `allowed_domains` 附加全局邮箱域限制。 |
| `GINKGOID_ALLOWED_EMAIL_DOMAINS` | 逗号分隔精确域名，`allowed_domains` 下必非空。 |
| `GINKGOID_RP_REDIRECT_HOSTS` | 逗号分隔精确 HTTPS 回调 host；空则沿用每 RP 的完整 URI 登记。已知固定 RP 的生产部署设置此项。 |
| `GINKGOID_SMTP_PROVIDER` | 支持 `resend`、`aliyun` 和 `custom`，留空时使用 `custom`。 |
| `GINKGOID_SMTP_ADDR`、`GINKGOID_SMTP_USER` | `custom` 下必填。使用服务商预设时可留空，也可显式填写。连接使用隐式 TLS，通常使用 465 端口，校验 TLS 证书和服务器名。 |
| `GINKGOID_SMTP_FROM` | `serve` 必填，填写服务商控制台允许发信的邮件地址。 |
| `GINKGOID_SMTP_PASSWORD_FILE`、`GINKGOID_EMAIL_HMAC_KEY_FILE` | `serve` 必填，引用独立的只读 Secret 文件。HMAC 密钥为至少 32 随机字节，轮换时使所有未完成的挑战失效。 |

部署时将邮件覆盖文件与 §14.2 的 `compose.yaml` 一起加载。默认采用 `verified`，示例中的域名用于替换发信配置和回调主机。先替换地址并配置发信域，准备只读文件 `secrets/smtp-password` 和至少 32 随机字节的 `secrets/email-hmac-key`，其权限沿用签名密钥的运行 UID。验收后才将注册环境变量设为 `true`。

在 `.env` 中选择一个服务商，并在切换时一起更新地址、用户名、发件人和密码文件。要使用服务商的默认地址和用户名，将已有的 `GINKGOID_SMTP_ADDR` 和 `GINKGOID_SMTP_USER` 清空。

| 服务商 | 默认地址 | SMTP 用户名 | `secrets/smtp-password` 内容 |
|---|---|---|---|
| `resend` | `smtp.resend.com:465` | `resend` | 具备发信权限的 Resend API Key。使用已在 Resend 验证的发信域名。[官方 SMTP 配置](https://resend.com/docs/send-with-smtp) |
| `aliyun` | `smtpdm.aliyun.com:465`（华东 1 / 杭州） | 同 `GINKGOID_SMTP_FROM` | 在阿里云邮件推送控制台为该发信地址设置的 SMTP 密码。其他区域在 `GINKGOID_SMTP_ADDR` 中填写对应地址并使用 465 端口。[官方 SMTP 配置](https://help.aliyun.com/zh/direct-mail/user-guide/send-emails-using-smtp) · [区域地址](https://help.aliyun.com/zh/direct-mail/smtp-endpoints) |
| `custom` | 自行填写，例如 `smtp.example.org:465` | 由 SMTP 服务商提供 | 对应的 SMTP 认证凭据。 |

```yaml
# compose.email.yaml
services:
  ginkgoid:
    environment:
      GINKGOID_EMAIL_MODE: verified
      GINKGOID_RP_REDIRECT_HOSTS: notes.example.org
      GINKGOID_SMTP_PROVIDER: "${GINKGOID_SMTP_PROVIDER:-custom}"
      GINKGOID_SMTP_ADDR: "${GINKGOID_SMTP_ADDR:-}"
      GINKGOID_SMTP_USER: "${GINKGOID_SMTP_USER:-}"
      GINKGOID_SMTP_FROM: "${GINKGOID_SMTP_FROM:?请设置发件人地址}"
      GINKGOID_SMTP_PASSWORD_FILE: /run/ginkgoid/smtp-password
      GINKGOID_EMAIL_HMAC_KEY_FILE: /run/ginkgoid/email-hmac-key
    volumes:
      # 发送密码与验证码密钥只读挂载，不进入容器环境变量。
      - type: bind
        source: ./secrets/smtp-password
        target: /run/ginkgoid/smtp-password
        read_only: true
        bind:
          create_host_path: false
      - type: bind
        source: ./secrets/email-hmac-key
        target: /run/ginkgoid/email-hmac-key
        read_only: true
        bind:
          create_host_path: false
```

对正文与日志的检查包括验证码和完整邮件地址不进入例行日志、不随授权参数传给 RP。过期挑战在下一次清理删除，独立安全日志按适用期限保存。测试覆盖 ASCII 域大小写、后缀冒充、子域未列出、IP/非法域、正常邮件收发、重发失效、邮箱/浏览器/流程间串换、五次试错耗尽、并发一次成功、SMTP 失败后重发、原有账户补验证和换绑撤销。对允许域变更、RP 回调清单变更与禁用账号分别测试旧 code、Access/Refresh Token 和 RP 本地会话的行为。

### 18.6 中国大陆部署前的责任与交付

#### 备案和公开页面

部署基线为主要面向中国大陆的非经营性服务。运营者已确认有 ICP 备案，公开前核对正式 issuer、主办主体、服务项目、接入信息和实际网站备案号，保存查询或接入商核对结果。需要变更《备案登记表》填报信息时，按第 14 条提前 30 日通过工信部备案系统向原备案机关办理；停止服务时按第 15 条办理注销。公安联网备案按实际主体与属地要求确认适用性并记录开通日期；适用第 12 条时自网络正式联通起 30 日内办理，取得编号后按当地要求展示。首页底部中央展示核对后的 ICP 备案编号并链接工信部备案管理系统，可在登录、注册和隐私页沿用同一完整页脚。备案号从部署配置读取，示例值仅用于开发。 [《互联网信息服务管理办法》第 4、12 条](https://xzfg.moj.gov.cn/mobile/law/detail?LawID=1756) · [《非经营性互联网信息服务备案管理办法》第 13–15 条](https://www.miit.gov.cn/gyhxxhb/jgsj/cyzcyfgs/bmgz/xxtxl/art/2024/art_84a0cfa0ebd049bbbe751dca9a008e56.html) · [《计算机信息网络国际联网安全保护管理办法》第 12 条](https://xzfg.moj.gov.cn/mobile/law/detail?LawID=498)

```html
<footer>
  {{if .ICPRecordNumber}}
    <a href="https://beian.miit.gov.cn/" target="_blank" rel="noopener noreferrer">{{.ICPRecordNumber}}</a>
  {{end}}
  {{if .PSBRecordNumber}}
    <a href="{{.PSBRecordURL}}" target="_blank" rel="noopener noreferrer">{{.PSBRecordNumber}}</a>
  {{end}}
  <a href="/terms">账号服务协议</a>
  <a href="/privacy">个人信息处理规则</a>
</footer>
```

[《GinkgoID 账号服务协议》](GinkgoID-账号服务协议.md)和[《GinkgoID 个人信息处理规则》](GinkgoID-个人信息处理规则.md)是用户页面的同源正文。`/terms` 与 `/privacy` 无需账号。主体、联系方式、域名、版本、生效日期、托管及邮件说明从部署配置注入。正式发布前核对实际接收方、留存及已启用能力。登录、注册及邮箱提交前提供易于访问的协议、规则和当场告知。导入或人工创建真实用户账号也须在收集前完成告知与协议确认。首期注册和人工建号核对年满 14 周岁要求，采用页面主动确认等与风险相称的方式，默认无需收集出生日期和证件。发现误收后限制处理、核实并依法删除。确需处理未满 14 周岁未成年人的个人信息时，先落实专门处理规则、监护人同意、权利受理及适用的影响评估。 [《个人信息保护法》第 17、28、31、55 条](https://www.miit.gov.cn/zwgk/zcwj/flfg/art/2022/art_04a0f1fb5df244e39688fd5372623a8d.html) · [《网络数据安全管理条例》第 21、22 条](https://app.www.gov.cn/govdata/gov/202409/30/520076/article.html)

#### 处理依据和对外提供

| 场景 | 处理与记录 |
|---|---|
| 核心账号和登录 | 首期采用用户参与订立的账号服务协议。真实用户注册和人工建号前提供协议，明确账号注册、维护、停用及各方义务，记录接受版本和时间。在履行协议所需范围处理用户名、密码摘要、`sub` 和会话。履行法定义务的日志另行标明依据。隐私告知与可选目的的同意分别表达。 |
| 必需邮箱验证 | 自助注册、人工开通和存量账号均须有有效的已验证邮箱才开放正式使用。确认邮箱控制权是账号准入条件。上线前记录其必要性及处理依据，在首次提交邮箱前说明用途、受托投递和未完成验证的影响，并保留公开的权利受理渠道。 |
| RP 授权 | 提供登录所需的账号标识、认证时间 `auth_time` 及 §17.2 所列协议字段。账号标识 `sub` 在同一 issuer 下跨 RP 一致。仅在用户授权 `profile` 后提供用户名字段，邮箱留在 OP。逐 RP 核对是否同一处理者、独立处理、共同处理或委托处理，保存与实际角色对应的权利义务及受理渠道。向其他个人信息处理者提供时，按适用要求先告知实际接收方、用途、方式、字段等信息并取得单独同意。变更及撤回按 §9.4。 |
| SMTP、托管、日志或备份服务 | 记录服务商、处理地点、字段、目的、期限和访问权限。涉及委托处理时约定处理范围、返还或删除及安全义务，并监督履行。对依法适用的提供、委托处理情况记录至少保留 3 年。若有境外接收方，或实际邮件、日志、备份链路涉及向境外提供个人信息，按适用情形评估出境，并落实告知、单独同意及其他相应要求。 |
| RP 的实名功能 | 逐 RP 核对评论、发帖、即时通讯等功能。需要实名时由该 RP 或约定的核验渠道在功能开放前落实。GinkgoID 首期提供的邮箱验证结果只用于准入。 |

在首次启用需评估的处理活动前完成个人信息保护影响评估，包括向独立 RP 提供个人信息、委托 SMTP 或存储服务商处理、个人信息出境及其他法定情形。记录处理目的和方式的必要性、权益风险、控制措施及结论，由运营者签核。报告和处理情况记录至少保存 3 年。处理范围、接收方或部署链路实质变化时先复核并按适用情形更新评估、约定和告知。核对供应商、RP、日志、备份及境外远程访问链路。出境机制适用豁免时仍按适用要求落实告知、单独同意和影响评估。 [《个人信息保护法》第 20–23、38–39、55–56 条](https://www.miit.gov.cn/zwgk/zcwj/flfg/art/2022/art_04a0f1fb5df244e39688fd5372623a8d.html) · [《网络数据安全管理条例》第 12 条](https://app.www.gov.cn/govdata/gov/202409/30/520076/article.html)

运营者确认实际处理规模和适用条件。符合境内小型个人信息处理者简化规定时，可采用第 13、14 条的自查表和影响评估表。采用自查表开展审计时至少每 5 年一次，自查表至少保存 5 年；影响评估表至少保存 3 年。运营记录明确责任人、下次审计安排、材料保存与整改复查。 [《小型个人信息处理者个人信息保护简化措施规定》](https://www.cac.gov.cn/2026-07/24/c_1786638889704872.htm)

对提供信息发布或即时通讯等功能的 RP，接入验收记录适用的实名步骤和负责方，确认其在相关功能开放前完成。 [《网络安全法》第 26 条](https://www.cac.gov.cn/2025-12/29/c_1768735112911946.htm) · [《互联网用户账号信息管理规定》第 6、9 条](https://www.cac.gov.cn/2022-06/26/c_1657868775042841.htm)

#### 保存与清理

| 数据 | 首期保存策略 |
|---|---|
| 账号、邮箱、在线授权 | 在提供相关服务所需期间保存。换绑、撤回对应目的的同意、注销、服务结束或目的实现后，按适用条件清理。停用有处置目的和复核期限，不能作为长期保留账号资料的默认理由。 |
| 注销用户名保留记录 | 用独立用途密钥计算 HMAC。首期冷却期为注销起 90 天，用于降低原用户名被立即冒用的风险，到期清理。RP 用 `iss + sub` 绑定账号，恢复、重试和密钥轮换均不延长原冷却期。 |
| 邮箱挑战、限流和协议凭据 | 按 §8、§11 和 §18.4 清理。邮箱挑战过期后由下一轮清理删除。会话因外键依赖延迟清理时，仅在处理授权记录所需期间保留。 |
| 日常运行排障日志 | 保留 30 天，入口代理与应用一并设置轮换。 |
| 法定网络日志及对外提供、委托记录 | 依法适用的相关网络日志至少保留 6 个月；提供或委托处理情况记录至少保留 3 年。按用途单独储存和授权访问，避免将业务凭据、验证码和邮件原文纳入日志。 |
| 最少同意证据和评估记录 | 普通同意事件按目的设到期时间，有效授权期间可核对；授权结束后按适用依据确定是否仍须留存。法定提供、委托记录及评估材料按相应期限归档。业务授权撤回和账号删除与法定留存分开执行，只保留有依据的最少证据。 |
| 备份与权利办理记录 | 加密业务备份保留 30 天，覆盖用于恢复的各副本。权利请求办结后通常保留最少处理记录 90 天；后续恢复仍需用到的处置记录至少保留至相关快照到期，依法另有期限的从其规定。 |

公开规则、日志轮换、备份存储和实际清理须采用一致期限。依法须继续保存或旧加密备份暂难逐条删除时，限于存储和必要安全保护。恢复到生产前按 §14.3 重放处置并校验数据。运营者在上线记录实际适用的网络安全等级保护义务及日志范围，核验责任人、入口和应用的留存与访问控制。 [《个人信息保护法》第 19、47 条](https://www.miit.gov.cn/zwgk/zcwj/flfg/art/2022/art_04a0f1fb5df244e39688fd5372623a8d.html) · [《网络安全法》第 23、27 条](https://www.cac.gov.cn/2025-12/29/c_1768735112911946.htm)

应急预案记录值守人、发现时间和分级办法、通知渠道、法定报告时限、供应商协作及演练结果。发生或可能发生个人信息泄露、篡改或丢失时立即补救，按适用要求通知履职部门和个人。对适用《国家网络安全事件报告管理办法》第 4 条的其他网络运营者，发现或获知较大以上网络安全事件后，应向属地省级网信部门报告，最迟不超过 4 小时。按实际运营者类型和行业规定复核时限。 [《个人信息保护法》第 57 条](https://www.miit.gov.cn/zwgk/zcwj/flfg/art/2022/art_04a0f1fb5df244e39688fd5372623a8d.html) · [《国家网络安全事件报告管理办法》第 4–8 条](https://www.cac.gov.cn/2025-09/15/c_1759583017717009.htm)

#### 权利受理与恢复验收

1. `/account` 直接提供已授权 RP 的在线一键撤回、用户名修改及 `/account/email` 在线密码验证换绑，同时提供个人信息与注销的办理方式；`/privacy` 展示登录前也可使用的联系邮箱。运营者通过联系邮箱人工受理查阅、复制、更正、补充、删除、限制处理、注销、无法登录时的撤回同意、规则解释及符合条件的转移请求。受理后给出办理编号，及时核实并在适用的法定期限内处理。核实以当前账号控制权或已绑定渠道为主；无法登录时提供相称的人工核验，严禁索要密码、令牌或验证码。提供个人信息副本时排除凭据和他人信息，拒绝全部或部分请求时说明理由。
2. RP 授权可由用户在 `/account` 直接在线撤回，或无法登录时经核实后按 §9.4 执行 CLI 撤回。邮箱更正通过 `/account/email` 验证当前密码并验证新邮箱后换绑，也可通过公开渠道申请人工核实。若依法须移除邮箱且暂无已验证的替换邮箱，按 §14.3 记录独立处置并清理目标绑定和关联挑战，撤销正式会话、未消费码和派生令牌。有待补验证的账户只可完成邮箱验证及退出；权利受理入口继续公开。
3. 确认注销后，先按 §14.3 在 `/privacy-state/actions.log` 追加 `pending` 处置记录并 `fsync`，再事务清理账户，提交后追加 `completed` 记录。记录含带版本的 subject MAC、删除时现用户名的带版本指纹、办理编号、起始时间和状态。最后一位管理员注销前通过 §14.3 完成交接；若服务终止，停服后执行清理。用原注销处理时间计算用户名保留期，只有仍处于保留期才写保留记录。重放使用处置记录中的用户名指纹，避免因快照早于改名而保留错误名称。业务数据按下列外键顺序清理。法定留存的最少信息单独隔离并限制用途，与实际受托方同步执行应承担的删除。事务失败保留待执行记录，提交后才反馈完成。恢复重放时先以 `ListUserIdentities` 扫描比对 `subject_mac` 定位目标 `:user_id`。
4. 验收首页备案链接、公开隐私页面、现场告知，以及已登录和无法登录两条权利请求路径，实际走通 RP 撤回、用户名修改、邮箱换绑、最后一位管理员交接及注销。用注销或邮箱变更前的备份恢复，确认已完成与待执行处置都能重放，已撤回的绑定和权限不能恢复可用。 [《个人信息保护法》第 15、44–50 条](https://www.miit.gov.cn/zwgk/zcwj/flfg/art/2022/art_04a0f1fb5df244e39688fd5372623a8d.html) · [《网络数据安全管理条例》第 21、23–25 条](https://app.www.gov.cn/govdata/gov/202409/30/520076/article.html)

注销事务先从已确认的 `sub` 解析 `:user_id`。先执行邮箱清理，再执行基础清理。恢复时按同一顺序处理；目标已经不存在时可直接记录该次清理完成。

```sql
-- 删除账户绑定及其仍存在的邮箱挑战。
DELETE FROM email_challenges
WHERE user_id = :user_id
   OR session_id IN (SELECT id FROM sessions WHERE user_id = :user_id)
   OR address IN (SELECT address FROM user_emails WHERE user_id = :user_id);
DELETE FROM user_emails WHERE user_id = :user_id;
```

```sql
-- 001 基础清理，用户名保留使用原注销时间确定到期点。
INSERT INTO reserved_usernames(key_version, username_mac, reserved_until)
SELECT :username_key_version, :username_mac, :reserved_until WHERE :reserved_until > :now
ON CONFLICT(key_version, username_mac) DO UPDATE
SET reserved_until = MAX(reserved_usernames.reserved_until, excluded.reserved_until);
-- 对该用户的每个相关密钥版本重复执行，业务可查的最少证据仅保留有依据的部分。
DELETE FROM consent_events
WHERE key_version = :subject_key_version AND subject_mac = :subject_mac
  AND (retain_on_account_delete = 0 OR retain_until <= :now);
DELETE FROM access_tokens
WHERE code_id IN (SELECT id FROM authorization_codes WHERE user_id = :user_id);
DELETE FROM refresh_tokens
WHERE code_id IN (SELECT id FROM authorization_codes WHERE user_id = :user_id);
DELETE FROM authorization_codes WHERE user_id = :user_id;
DELETE FROM authorization_requests
WHERE reauth_session_id IN (SELECT id FROM sessions WHERE user_id = :user_id);
DELETE FROM consents WHERE user_id = :user_id;
DELETE FROM sessions WHERE user_id = :user_id;
DELETE FROM users WHERE id = :user_id;
```

#### 启用前验收

| 启用范围 | 运营者记录的验收材料 |
|---|---|
| 真实用户封闭试用及公开服务 | 正式版本的服务协议和隐私规则、用户告知与受理演练、接收方清单和适用的约定与事前评估、日志及应急演练、撤回与备份恢复记录。公开入口另核对实际备案和页脚。 |
| 新 RP 或处理目的变化 | 实际接收方及其责任、授权页和字段回读、适用的单独同意、需要时的影响评估与实名功能验收。 |
| 邮箱验证、用户名修改和浏览器登出 | 试用前完成 SMTP/存储链路确认、人工及自助邮箱验证、换绑及恢复、改名冲突与历史会话登出验收。跨境链路按实际情况复核相应要求。 |
| 离线授权 | 启用前完成离线选择、续用与撤回验收，以及浏览器登出后旧刷新凭据失效的验证。 |
