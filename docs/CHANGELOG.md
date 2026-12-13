# Changelog

本项目遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 格式，并使用 [语义化版本](https://semver.org/lang/zh-CN/) 管理版本。

## [v1.2.0] - 2026-12-13

- 明确撤回 RP 授权后旧表单失效，未过期请求可以重新确认。
- Nginx 入口按二进制 IPv6 前缀聚合 /64。已有部署需要更新映射文件并检查配置后重载。
- 开发者按账号跨应用限流，每个固定分钟窗口允许 6 次轮换和 20 次其他凭据管理请求，超限返回 429。
- CI 增加 gofmt 格式检查。

## [v1.2.0-rc.1] - 2026-12-13

- 公共页脚显示 OP 版本和 GitHub 仓库链接，发布时检查标签与页面版本一致。

- 注册和换绑邮箱共用验证码校验，注册错码不再占用密码计算名额。换绑发信后复核会话，已结束授权流程不能继续使用附属验证码。
- 密码登录和恢复增加跨来源的用户名限流。按写事务时间检查窗口与通行密钥挑战，冻结设备计入总数。管理员设置页隐藏 TOTP 开通入口。
- 恢复码与运维重置共用清理事务。密码更新及账号注销均检查主记录写入结果，增加并发重置、注销回滚与用户名冷却测试。

- 授权结果保留登记回调的固定查询串。提前检查 state，区分缺失和不支持的响应类型。统一令牌及撤销端点的客户端认证解析。
- 授权续接、同意、签码、换码、刷新与 UserInfo 复核客户端当前范围。修订号查询失败时停止展示同意页。增加并发刷新、主动退出、绝对到期与密钥验签回归测试。

- 已登录访问首页与普通登录页时进入账户页。管理员网页统一从「我的接入申请」建站，移除旧的 POST /admin/clients 表单入口，保留管理 API。
- 增加必填标记、回调与域名联动检查、错误回填及待核验草稿修改。保存修改会换发 DNS TXT，已核验申请锁定。
- 复用密码显隐控件，窄屏增加小按钮触控高度，按页加载申请脚本并为每个静态文件单独计算缓存版本。

- 收紧表单编码、单值请求头与管理 JSON 字段检查。统一浏览器表单错误和 CSRF 隐藏字段，保留各操作的令牌绑定。
- 到期 Cookie 显式删除，一次性客户端凭据在第 60 秒失效。页面进入前进后退缓存时清理已展示的凭据、二维码和恢复码。

- 合并 UserInfo 身份和策略查询，精简客户端预检字段，单枚访问令牌按客户端归属条件撤销。按撤销范围选择索引谓词。
- 后台清理先读后写，按 256 条候选分批提交，分开处理到期与撤销会话。增加执行计划、并发清理、部分失败重试和外键保留测试。

- 统一授权流程有效期、邮箱挑战时限、客户端认证和令牌批量撤销。将动态验证码和通行密钥记录移入模型层。
- 会话和 UserInfo 使用一致读快照。修复退出及授权拒绝时忽略流程写入故障、部分查询故障被当成凭据失效、续期沿用等待写锁前时间的问题。
- 新增临时 SQLite 故障回滚、过期边界、请求取消与页面错误响应测试。详见[事务说明](1.2.0-工程设计.md#业务事务与错误处理)。

- 按页面场景分开浏览器控制器，拆分账户运维、授权决策、同意和签码逻辑。分层检查覆盖 API、控制器、服务、模型和基础设施的直接导入。
- 公开 Markdown 与时序图改为预生成 HTML。Docker 构建自动生成，CI 检查产物一致性。普通 Go 构建在文档变更后需先执行 `go generate ./docs`。接入示例保留 IPv6 主机的方括号。

- 分离 OIDC 公开响应与服务结果，将 HTTP 入口和持久化迁至 controller 与 dao。登录方式错误由服务统一归类。
- 新增分层、Discovery 和响应字段测试。更新源码导读、升级核对与依赖评估，清理间接依赖声明。
- 保留原构建入口、端点、配置和数据库结构。详见[工程设计](1.2.0-工程设计.md)。

## [v1.1.0-rc.15] - 2026-12-12

- 将 SQLite 结构合并到单份初始化 SQL，空库一次性创建，已有完整数据库保留原业务状态。
- 支持 Resend 优先、阿里云 SMTP 兜底。增加全站、账户和发信预算限制，阿里云累计预算保留在 SQLite 中。
- 在根 README 集中维护源码导读、OIDC 契约、部署和恢复验收，并补齐中文源码注释与教学测试入口。

## [v1.1.0-rc.14] - 2026-12-11

- 将 Demo RP 迁入独立仓库。OP 构建、测试与文档各自维护，首页体验链接继续通过配置指定。
- 将部署参数、邮箱凭据和签名轮换密钥集中在 OP 的私有 `.env`。Compose 只读挂载该文件。

## [v1.1.0-rc.13] - 2026-12-11

- 修复申请获批后逾期领不到客户端凭据的问题。领取时自动复验过期的 DNS TXT，未领取的申请可以重验或删除。
- OIDC 在签码前遇到会话或邮箱状态变更时返回对应的交互步骤或协议错误，补齐静默强制重认证的边界行为。
- Demo 登录改为同源 POST，普通登录待办满额时按到期顺序淘汰，静默续期使用独立槽位。补充缓存、轮询、端口校验和容器资源限制。
- 修复测试参数与包选择、通配地址健康探针、处置日志尾部的内存占用，以及浏览器初始化、表单和冻结通行密钥管理体验。

## [v1.1.0-rc.12] - 2026-12-11

- 邮箱换绑先持久化独立处置意图，再提交 SQLite 事务。普通启动核对未完成的换绑，隔离恢复按旧绑定编号处置。日志锁等待支持上下文超时。
- OIDC 在写事务内复核 `max_age`，授权码重放通过客户端归属、回调地址和 PKCE 校验后才撤销派生凭据。
- 增加 JWKS 轮换的 Compose 挂载，以及恢复库的隔离验收与记录确认。恢复验收待确认时，常规服务拒绝启动。
- 为 OP 增加 CI 竞态测试入口，并补充换绑故障、认证时效、撤销归属和浏览器登出的回归测试。

## [v1.1.0-rc.11] - 2026-12-11

### 架构与工程优化

- 移除 OP 内部深度侵入的演示账号类型（`is_demo` / `user set-type` / `demo_account_fixed_credentials` 触发器），由 `013_drop_demo_account.sql` 平滑清理历史标记；保留低耦合的 `GINKGOID_DEMO_URL` 首页入口与独立 `demo-oidc-rp` 示例模块。
- 新增只读探活端点 `GET /healthz`、`GET /readyz` 及 `ginkgoid healthcheck` 子命令，并在 `compose.yaml` 中补齐健康检查、资源上限（`mem_limit`/`pids_limit`）与优雅停机宽限期（25s）。
- 周期清理拆分为按外键顺序执行的分表独立短写事务，且后台清理协程绑定进程退出信号上下文，避免大事务持锁触发 `SQLITE_BUSY` 或阻塞优雅停机。
- CLI `serve`、`admin`、`user` 统一改为先校验子命令与多余位置参数，再打开数据库与执行迁移；优化 `test/main.go` 参数传递顺序以支持按包执行测试。

### 安全与一致性修复

- 修复隐私处置日志 `Journal.Append` 在上次崩溃遗留无换行残片时直接追加导致 JSONL 损坏的问题（排他锁下自动截断修复残片），`ReadAll` 改为直接读取已加锁文件描述符并为 `Flock` 增加 `EINTR` 重试；邮箱换绑事务提交后改用脱离请求取消的独立超时上下文写处置日志。
- 新增 `ReadSecretFile` 统一校验私钥、隐私密钥环、SMTP 密码与邮箱 HMAC 密钥文件必须为普通文件且禁止其他用户权限（`0o007`）。
- `POST /browser/init` 与 `/authorize` 对 `extractRateLimitKey` 统一采用 fail-closed 策略；补齐全局 `Strict-Transport-Security`、兜底 `Content-Security-Policy` 以及敏感 303 重定向与错误响应的 `Cache-Control: no-store`。
- `Register` 与 `RecoverPassword` 在执行 `bcrypt` 前先只读预检邮箱挑战/恢复码有效性，防止伪造请求占满全局 `bcrypt` 并发信号量；通行密钥成功登录后同步解除 TOTP 连续失败锁定。
- 新增 `012_login_challenges_user_id.sql` 为已登录用户的待办登录/绑定挑战记录 `user_id`，确保注销与凭据吊销时精确清理。
- 统一管理端只读接口（`ListClients`、`GetClient`、`ListForReview`）的管理员邮箱域准入校验，补充管理员创建/编辑 RP 的 `Purpose`/`Contact` 长度上限，域名 DNS 核验后增加 30 分钟凭据领取有效期，`DisableUser` 联动暂停名下活跃 RP，`isRedirectHostAllowed` 统一忽略主机名大小写。
- SMTP 邮件正文统一规范化为 RFC 5321/5322 `CRLF`；`SendBindEmail` 将目标邮箱限流移至会话认证之后并改用不区分大小写判重，写库前校验流程剩余有效期；加固 Nginx 单段压缩 IPv6 `/64` 限流映射与 OIDC 元数据 429 JSON 分流；`demo-oidc-rp` 登出表单补充请求体大小限制。

## [v1.1.0-rc.10] - 2026-12-10

### 新增与优化

- 重写开发者接入指南并同步 RFC 9207 `iss`、RFC 7009 `POST /revoke` 与完整 Mermaid 时序图；新增纯 Go、零 CDN、符合严格 CSP 的内联 SVG 时序图渲染器与线上 `/developers` 章节目录页。
- 支持开发者自助删除误填的待核验应用草稿；启动时立即执行一次过期清理并输出未配置可信代理告警，CLI 接入结构化日志。

### 安全与细节修复

- 公开演示账号（`is_demo = 1`）补充禁止换绑邮箱与提交开发者认证申请；管理员同步禁止启用不可用的 TOTP。
- `demo-oidc-rp` 回调新增 RFC 9207 `iss` 精确校验；`docs/mermaid_svg.go` 动态计算画布宽度并增加自调用文字白色底衬，避免右侧裁切与生命线重叠。
- 修复 `browser-init.js` 瞬时网络错误守卫、`passkeys.js` Base64URL 补齐与 bfcache 恢复、`ui.js` 无障碍标签与空值保护、`LoadSecretKeyFile` 仅去尾换行，并将 `clients_verified_domain_idx` 升为部分唯一索引。

## [v1.1.0-rc.9] - 2026-12-10

### 新增

- 新增公开演示账号类型（`010_demo_account.sql`），锁定演示账号用户名与密码修改/恢复码，OP 首页支持配置 RP Demo 入口链接。
- OIDC 授权回调与 Discovery 支持 RFC 9207 `iss` 参数校验。
- 新增 RFC 7009 令牌撤销端点 `POST /revoke`（支持撤销 Refresh Token 与 Access Token）。
- 管理员支持撤销已通过的开发者资格，并自动以管理员暂停状态停用其名下 RP。
- 新增数据库迁移 `011_security_hardening.sql`，补齐高频查询索引、动态验证码失败计数与通行密钥克隆告警记录。

### 安全与稳定性修复

- 授权同意页补齐浏览器绑定、`prompt=login`、`max_age` 重认证校验及回调源域名展示，收紧 RP 展示 URL 校验。
- 管理员账号禁用无密码动态验证码登录；普通用户动态验证码增加连续 10 次失败锁定（密码登录后解锁）并收紧时间窗口至 `{-1, 0}`。
- 通行密钥注册与登录挑战改为在独立短事务中原子消费，新增 `CloneWarning` 审计与持久化标记。
- 开发者域名核验增加活跃域名互斥、待审核草稿上限（10 个）与限流，并补齐自助管理审计日志、`allowed_domains` 复核及前端危险操作确认。
- 修复灾备恢复 `maintenance restore-backup` 的截断尾行容错、发号器同步、旧用户名保留及大库索引性能问题，并在邮箱换绑提交后持久化处置日志。
- 统一 SMTP 发信总超时（8 秒）与并发上限（8），支持 587 端口强制 STARTTLS，规范 RFC 5322/2047 邮件头，并调整换绑发信与旧挑战清理顺序。
- 为 `/browser/init` 与 `/authorize` 增加 IP 限流，修复浏览器初始化脚本死循环，补齐 `X-Frame-Options: DENY` 与 `Sec-Fetch-Site` 检查，并引入只读事务与 `bcrypt` 短等待队列。
- `demo-oidc-rp` 独立遵循 `src/` + `test/` 目录规范；修复 `/session` 轮询风暴（15 秒基础间隔 + 指数退避 + 服务端缓存）、新增登出 CSRF 校验、ID Token `iat` 校验、`HEAD /login` 拦截与优雅停机。
- 加固 Nginx 429 错误页安全响应头与 JSON/IPv6 `/64` 映射，补充主站与 Demo 的 Docker Compose 权限收敛与日志轮转配置。

## [v1.1.0-rc.8] - 2026-12-09

- 账户页增加修改密码，集中展示账号安全入口和最近登录记录。
- RP Demo 首页支持按部署配置展示公开演示账号。
- 线上开发者指南显示当前 Issuer 对应的接口地址和请求示例。

## [v1.1.0-rc.7] - 2026-12-09

- 扩充开发者接入指南，补充登录和刷新时序、接口契约、请求示例及排查说明。
- 动态验证码可扫码设置，输错后可沿用同一密钥重试。通行密钥在确认密码后通过单独点击触发设备验证。

## [v1.1.0-rc.6] - 2026-12-09

### 新增

- 登录先输入用户名，再选择密码、动态验证码或通行密钥。动态验证码和通行密钥可在账户页启用，启用后均可独立登录。
- 新增一次性恢复码。恢复密码时撤销该账号的会话及派生凭据，并清除以前启用的可选登录方式和其余恢复码。

### 变更

- OP 与 RP Demo 共用简洁的页面排版，首页和账户页收拢重复入口。
- OP 与 Demo 分别从各自目录读取 `.env`。OP Compose 默认包含邮件配置，并兼容原有的邮件覆盖文件。

## [v1.1.0-rc.5] - 2026-12-09

### 新增

- OP 增加公开的开发者接入指南，展示实际 Issuer、Discovery 地址、应用接入流程和 OIDC 登录步骤。
- OP 展示完整服务协议和个人信息处理规则。RP Demo 提供独立的服务协议页面。

### 变更

- 主站与 RP Demo 升级到 SQLite 3.51.3，包含 WAL-reset 修复。
- 主站源码、测试和文档分别归入 `src/`、`test/`、`docs/`。RP 示例使用单层目录 `demo-oidc-rp/`，沿用原有 Compose 项目名。

## [v1.1.0-rc.4] - 2026-12-08

### 新增

- 运维可用 `maintenance reset-rate-limits` 清空应用的全部限流计数。

### 修复

- 主站的 429 页面和接口响应提供触发原因及等待时间。示例站在待完成登录达到容量上限时提示最近的预计恢复时间。
- Nginx 入口提供中文 429 错误页和 JSON 响应，并发送 `Retry-After`。

## [v1.1.0-rc.3] - 2026-12-08

### 新增

- 普通账户通过开发者资料审核后可申请和管理自己的 RP。DNS TXT 核验通过后自动批准站点。开发者仅能修改已登记的 HTTPS 回调路径。
- 管理员可暂停、恢复和删除 RP。开发者可管理自己的 RP，管理员暂停需由管理员恢复。暂停和删除立即撤销授权。

### 修复

- 撤回授权后，Demo 在读取账户资料和活动页面定时复核时清理本地会话。重新登录须由用户重新授权。
- 并行注册页各用独立表单 Cookie。登录和邮箱管理改用对应的浏览器或账户会话凭据，过期表单提供恢复入口。
- RP 管理沿用有效会话和角色校验，删除时保留操作确认。

## [v1.1.0-rc.2] - 2026-12-08

### 新增

- OIDC 授权端点支持表单 POST。浏览器经短期流程 Cookie 和 303 跳转到同源 GET 续接，继续使用已登录的会话。保留现有 GET、PKCE S256 和精确回调地址校验。
- 新增 `maintenance restore-backup`。检查 SQLite 完整性和外键，在一次写事务中重放已办结及待处理的换绑与注销，并使恢复副本中的旧会话和授权凭据失效。
- Go 接入示例共用主站 Tailwind 样式，提供分步登录与单点登录教程。采用独立 SQLite 数据库保存本站账号和会话，支持本机 HTTPS 和 Docker 反向代理部署。

### 修复

- 换绑验证码或账户注销校验未通过时，避免将请求写入独立处置日志。重放仅移除对应的旧邮箱绑定，保留快照中已验证的新绑定。

## [v1.1.0-rc.1] - 2026-12-08

### 新增

- 普通用户通过已验证邮箱注册。新账号使用从 `066001` 起递增的字符串标识，账户页显示最近两次成功登录的时间和 IP。
- 接入方通过页面填写站点资料，验证精确域名的 DNS TXT 后提交审核。审核通过后由申请人启用应用并领取一次性凭据。
- 重做账户、申请和管理页面的 Tailwind 样式。提供独立 Go RP 接入示例，支持配置 Resend 或阿里云 SMTP。

## [v1.0.0] - 2026-12-06

### Added
- **基础层 (`internal/model`, `internal/config`, `internal/oidc`, `internal/journal`, `internal/mailer`)**：
  - 领域实体、协议 TTL 常量、用户名/密码/邮箱/回调 URI/scope 纯值校验与隐私 HMAC 指纹派生。
  - 全量环境变量解析与校验、版本化隐私密钥环加载、IPv4/IPv6 `/64` 可信代理限流来源提取。
  - 无状态 RS256 ID Token 签发、PKCS#8 私钥与 SPKI 公钥校验、RFC 7638 JWK `kid` 指纹计算与去重排序 JWKS、PKCE S256 校验。
  - 独立处置日志 `/privacy-state/actions.log` 的跨进程 `flock` 互斥、追加式 JSONL 写入、文件与目录 `fsync` 及待重放记录读取。
  - 标准库隐式 TLS SMTP 发信传输，防 SMTP 换行头注入。
- **持久化层 (`internal/store`)**：
  - 内置 `001_init.sql` 与 `002_email.sql` STRICT 迁移脚本、WAL 模式与 `foreign_keys`/`busy_timeout`/`synchronous=FULL` 校验。
  - `BEGIN IMMEDIATE` 事务封装、授权码单次条件消费、刷新令牌单活跃约束与轮换/重用墓碑、固定窗口限流计数、周期清理与全量凭据失效。
- **业务服务层 (`internal/service`)**：
  - `AccountService`、`SessionService`、`EmailVerificationService`、`ClientService`、`AuthorizationService`、`TokenService`、`MaintenanceService`。
  - 完整 Authorization Code Flow + PKCE S256、RS256 ID Token、opaque Access/Refresh Token 轮换与重用检测、UserInfo、普通账户 30 天滑动会话、管理员 8 小时固定会话与 5 分钟密码确认窗口、浏览器级显式登出、必需邮箱验证与换绑处置、同意证据留存与撤回、启动前日志重放与策略校正。
- **Web 与 HTTP 适配层 (`web`, `internal/handler`, `internal/router`)**：
  - `embed.FS` 内嵌 HTML 模板、同源样式与 Web Locks API 浏览器关联初始化脚本。
  - Discovery、JWKS、`/authorize`、`/authorize/resume`、`/token`、`/userinfo`、浏览器交互页、管理后台及严格 JSON（拒绝重复键与未知字段）同源管理 API。
- **入口 CLI 与发布产物 (`cmd/ginkgoid`, `Dockerfile`, `compose.yaml`, `compose.email.yaml`, `.env.example`, `revive.toml`)**：
  - 支持 `serve`、`admin bootstrap/transfer`、`user create/reset-password/revoke-sessions/disable/revoke-rp/delete`、`maintenance invalidate-credentials`。
  - 非 root 只读容器镜像定义与 SQLite 独立卷挂载配置。

### Security
- 所有敏感凭据（会话、授权码、Access/Refresh Token、RP secret、邮箱挑战）仅持久化 SHA-256 摘要或 HMAC，不记录明文至日志。
- 授权码重放（RFC 6749 §4.1.2）与刷新令牌轮换重用（RFC 9700 §4.14.2）均在同一事务内撤销同次授权全部派生凭据并先提交后再返回 `invalid_grant`。
- 强制同源 `Origin`/`Referer` 校验与作用域隔离的 HMAC-SHA256 CSRF，纯同源页面与跨源回调页分别配置对应 CSP。
