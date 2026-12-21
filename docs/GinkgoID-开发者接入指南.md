# GinkgoID 开发者接入指南

GinkgoID 是基于 OpenID Connect 的统一身份认证提供方（OP）。本文用 `https://id.example.org` 代表 OP、`https://app.example.org` 代表接入网站（RP），实际接入时请替换为真实域名。部署 OP 或初始化管理员请参见[根目录 README](https://github.com/lushi78778/GinkgoID#first-admin)。

**接入边界与免责说明：** GinkgoID 按现状免费提供标准 OIDC 认证能力，**不向任何 RP 提供可用性、SLA、兼容性或专属技术支持承诺**。RP 运营者须独立承担自身站点内容、本地会话、客户端密钥保管、用户隐私告知及合规义务；如出现异常流量、凭据泄露、资料不实或违规情形，OP 有权随时限流、暂停或撤销 RP 接入而不承担赔偿责任。OP 核心数据默认存储于中国大陆境内，若 RP 部署于境外或经由境外网络接入，RP 应自行评估跨境网络连通性并独立履行相应的跨境合规义务。

## 1. 客户端模型与账号标识

- **仅支持机密客户端：** GinkgoID 支持授权码模式（Authorization Code）、强制 `S256` PKCE 与 `client_secret_basic` 认证。RP 必须具备可安全保管 `client_secret` 的后端；SPA 或移动端应通过自有后端完成换码并管理本站会话。
- **按 `(iss, sub)` 关联用户：** 按原样联合保存 `iss` 与 `sub`。`sub` 为不透明稳定标识，用户名可能变更，不得以用户名作为唯一主键。
- **最小化权限范围：** 首次联调建议使用 `openid`。需展示用户名时请求 `openid profile`，并从 UserInfo 读取 `preferred_username`。个人邮箱与第三方绑定信息仅限 OP 站内使用，**不向 RP 提供**；RP 如需联系邮箱应按自身业务另行采集与验证。
- **高级能力单独审批：** 需脱离 OP 在线会话继续访问时申请离线刷新（`offline_access`，仅对个人非受限账号开放）；需由 RP 后端实时校验 Access Token 状态时申请内省（Introspection）。两种能力须在接入申请中分别审批。

## 2. 申请、审核与领取密钥

1. 使用已完成邮箱验证的个人账号登录 OP，进入 `/developer` 提交申请（单管理员站点亦可直接由管理员提交并在 `/admin/apps` 审批）。领取或轮换密钥等敏感操作需在 5 分钟内完成近期强认证（可通过 `/reauth` 用密码或通行密钥刷新认证窗口；动态验证码为可选项）。
2. 保存申请草稿并填写应用名称、精确域名、隐私链接、登录回调与退出回调。三条链接均须使用 HTTPS，主机与登记域名完全一致，不含端口、用户信息或片段。回调按完整字符串精确匹配（含尾斜杠与固定查询参数），请勿在登记链接中预置 `code`、`state`、`iss`、`error` 等协议参数。

   | 字段 | 示例 |
   | --- | --- |
   | 应用名称 | 示例应用 |
   | 域名 | `app.example.org` |
   | 隐私链接 | `https://app.example.org/privacy` |
   | 登录回调 | `https://app.example.org/callback` |
   | 退出回调 | `https://app.example.org/signed-out` |

3. 提交草稿后，按页面提示在对应域名添加 DNS TXT 记录（例如 `_ginkgoid.app.example.org`，值为 `ginkgoid=<页面给出的证明>`），可用 `dig +short TXT _ginkgoid.app.example.org` 核对生效。证明有效期 24 小时，修改草稿重提后须同步更新 TXT。确认解析后点击「验证并送审」。
4. 管理员在 `/admin/apps` 核对资料并完成近期强认证后批准或退回。审批仅核验基本接入条件，不构成 OP 对该 RP 的信用或合规背书。
5. 批准后，申请人在 `/developer` 点击「领取密钥」。应用编号即为 `client_id`，`client_secret` 仅展示一次，须立即写入 RP 私有密钥配置。领取后应用状态变为「已启用」。
6. 变更回调后须重新完成登录与退出验收；更换域名需重新提交申请。常规密钥轮换保留既有用户授权；如怀疑密钥泄露，须选择「轮换密钥并撤销授权」以立即使旧密钥与既有授权同步失效。

个人账号最多同时处理 10 条草稿、待验证或待审核申请，有效应用及这些待办合计最多 50 条。暂停和待领密钥的应用仍占用额度。删除、拒绝、退回、撤回的申请释放额度并保留历史；重新保存或提交退回、撤回的申请需重新取得额度。新建申请限流仍然有效。站点自有应用不计入登记人的个人门户额度。门户每页显示 30 条，可按名称、域名或客户端编号检索及按状态筛选。分页保留筛选条件，写操作完成后返回默认列表。

域名通过 TXT 核验进入审核阶段才为本申请保留；证明过期后，新的有效核验可释放旧申请的域名并将旧申请退回。已批准的应用即使暂停也保留域名，删除应用才释放域名及相关授权。

## 3. 服务发现与验签公钥

RP 应在受信任配置中固定 HTTPS `issuer`，通过 Discovery 端点获取元数据并严格校验返回的 `issuer` 与配置逐字符一致。所有后端请求均须执行标准 TLS 证书校验。

| 字段 | 地址示例 | 调用方式 |
| --- | --- | --- |
| Discovery | <https://id.example.org/.well-known/openid-configuration> | RP 后端 GET |
| `authorization_endpoint` | <https://id.example.org/authorize> | 浏览器顶层 GET |
| `token_endpoint` | <https://id.example.org/token> | RP 后端 POST，Basic 认证 |
| `jwks_uri` | <https://id.example.org/jwks.json> | RP 后端 GET，公开 RS256 公钥 |
| `userinfo_endpoint` | <https://id.example.org/userinfo> | RP 后端 GET 或空请求体 POST，Bearer 认证 |
| `revocation_endpoint` | <https://id.example.org/revoke> | RP 后端 POST，Basic 认证 |
| `introspection_endpoint` | <https://id.example.org/introspect> | 获准 RP 后端 POST，Basic 认证 |
| `end_session_endpoint` | <https://id.example.org/end-session> | 浏览器 GET，用户确认退出 |

Discovery 与 JWKS 响应缓存 300 秒。验签时按 `kid` 匹配可信公钥，遇未知 `kid` 可受控刷新一次；仍未匹配或验签失败必须中止登录。密钥轮换过渡期内 JWKS 可同时发布新旧公钥。

## 4. 发起授权与处理回调

```mermaid
sequenceDiagram
    participant B as 用户浏览器
    participant R as RP 后端
    participant O as GinkgoID OP
    B->>R: 发起本站登录
    R->>R: 生成 state、nonce、verifier 并绑定浏览器
    R-->>B: 303 跳转至授权端点
    B->>O: GET /authorize，携带 S256 challenge
    O-->>B: 登录或重认证，并显示授权确认
    B->>O: 用户同意
    O-->>B: 303 至登记回调，携带 code 与 state
    B->>R: GET /callback
    R->>R: 校验并一次性消费 state
    R->>O: POST /token，Basic 认证和 verifier
    O-->>R: ID Token 与 Access Token
    R->>R: 校验签名和声明，可查询 UserInfo
    R-->>B: 写入本站会话 Cookie，303 至站内页面
```

1. 每次登录请求均须独立生成高熵随机数 `state`、`nonce` 与 PKCE `code_verifier`（建议各 32 字节安全随机数，无填充 Base64URL 编码），按 `state` 绑定当前浏览器会话、预期 `issuer`、回调地址与过期时间，并限制站内回跳路径仅允许站内白名单地址。
2. 由浏览器顶层导航至 `authorization_endpoint`，携带以下查询参数：

   | 参数 | 取值 |
   | --- | --- |
   | `response_type` | `code` |
   | `client_id`、`redirect_uri` | 已启用应用的 `client_id` 与精确登记的登录回调 |
   | `scope` | 空格分隔，必含 `openid`，可选 `profile` 或获批的 `offline_access` |
   | `state`、`nonce` | 本次随机值，长度上限分别为 512 与 256 字节 |
   | `code_challenge`、`code_challenge_method` | `BASE64URL-NOPAD(SHA256(verifier))` 与 `S256` |
   | `prompt` | 可省略，或取 `login`、`consent`、`login consent`、`none` |
   | `max_age` | 可省略，允许距上次认证的最大秒数，`0` 要求重新认证 |

   OP 以查询参数返回回调，请省略 `response_mode`、`display` 等未实现参数。首次在线授权需用户确认；若会话有效且既有在线同意已覆盖本次请求范围，普通授权或 `prompt=none` 可直接静默签发授权码。无有效会话返回 `login_required`，同意缺失或范围扩大返回 `consent_required`，账号受限或无权访问返回 `access_denied`。显式 `prompt=consent` 或请求 `offline_access` 时始终需要用户确认。

3. 回调返回 `code`、`state`、`iss`（或 `error`、`state`、`iss`）。RP 须拒绝重复参数、缺失或不匹配的 `state`、同时出现 `code` 与 `error` 的响应，并在原子消费待办状态后才向预期 OP 换码。OP 已声明 `authorization_response_iss_parameter_supported=true`（RFC 9207），所有成功与错误回调均携带 `iss`，RP 必须校验回调 `iss` 及 ID Token 中的 `iss` 与预期完全一致。
4. 处理完毕后使用 303 重定向至干净的站内页面；未知客户端或回调不匹配时 OP 将就地拒绝请求。

## 5. 换码、验签与本站会话

授权码有效期 60 秒且仅限使用一次。RP 后端以 `application/x-www-form-urlencoded` POST 至 `token_endpoint`（URL 不带查询参数），使用标准 OAuth 库通过 HTTP Basic 头提交表单编码后的 `client_id` 与 `client_secret`：

```http
POST /token HTTP/1.1
Host: id.example.org
Authorization: Basic <由 RP 后端生成>
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=<授权码>&redirect_uri=<表单编码后的原回调>&code_verifier=<原verifier>
```

成功响应返回 `id_token`（有效期 5 分钟）、`access_token`（最长有效 10 分钟的不透明凭据）、`token_type`、`expires_in` 与 `scope`；获批并经用户同意 `offline_access` 时额外返回 `refresh_token`。

1. 使用标准 OIDC 库验证 ID Token 的 RS256 签名，核对 `iss`、`aud`、`exp`、`iat` 与原 `nonce`；请求携带 `max_age` 时同时校验 `auth_time`。
2. 按需携带 `Authorization: Bearer <access_token>` 调用 `/userinfo`（URL 不带查询参数），核对返回 `sub` 与 ID Token 一致，获准 `profile` 时可读取 `preferred_username`。
3. 按 `(iss, sub)` 映射本站用户并建立 RP 自己的安全会话。RP 日志中禁止记录认证头、Cookie、授权查询串、表单体或任何令牌明文。
4. 授权码重放会触发 OP 撤销对应授权族。若换码请求因网络超时导致结果未知，应直接引导用户重新发起登录，切勿盲目重试兑换旧码。

## 6. 刷新、撤销、内省与修订

| 功能 | 调用与生命周期 |
| --- | --- |
| 刷新 | 获准离线刷新且用户同意 `offline_access` 后，使用 Basic 认证 POST `grant_type=refresh_token` 与 `refresh_token`（省略 `scope`）；响应不包含 ID Token。 |
| 轮换 | 每次刷新均轮换 Refresh Token，单枚最长 30 天，整族自首次换码起最长 90 天。临近族到期时，访问令牌和刷新令牌均受剩余期限限制，按响应的 `expires_in` 使用访问令牌。RP 须串行刷新并原子持久化新令牌；旧令牌重用将导致整族被撤销。 |
| 撤销 | 使用 Basic 认证 POST `token`（及可选 `token_type_hint`）至 `/revoke`。撤销所属授权族中的有效令牌将使整族失效；对未知或其他客户端的令牌同样返回 HTTP 200。该操作保留其他授权族和在线同意。 |
| 内省 | 获批 RP 使用 Basic 认证 POST `token`（及可选 `token_type_hint`）至 `/introspect`，仅可查询本客户端签发的 Access Token；无效或他方令牌返回 `active: false`。 |

离线授权在 OP 浏览器会话到期后仍可继续使用，但账号处置、主动退出、同意撤回、密码重置或客户端风控均可能令 OP 凭据提前失效。RP 应自行设置合理的本地会话期限，并在收到 `invalid_token` 或 `invalid_grant` 时立即清理失效凭据、引导用户重新授权。

当 RP 隐私说明发生实质性变化（如处理目的或信息范围扩大）时，RP 须在应用管理中发布新的授权说明修订（即使隐私链接地址不变），发布后旧授权码与令牌将失效并要求用户重新确认；OP 推进全站授权修订时同理。常规密钥轮换保留既有用户授权；怀疑密钥泄露时请选择「轮换密钥并撤销授权」，在替换密钥的同时立即撤销全部旧授权。

## 7. 从 RP 退出

若仅退出 RP 本站，直接销毁本站会话即可。若需联动退出 OP，先暂存跳转所需短期参数，销毁本站会话后将浏览器导航至 Discovery 的 `end_session_endpoint`，携带当前 OP 会话尚未过期的 `id_token_hint`（ID Token 自签发起有效 5 分钟，RP 本地会话可能更长）；需返回本站时同时提供逐字符匹配的 `post_logout_redirect_uri` 与一次性退出 `state`。

```mermaid
sequenceDiagram
    participant B as 用户浏览器
    participant R as RP 后端
    participant O as GinkgoID OP
    B->>R: 同源退出操作
    R->>R: 结束本站会话，保存一次性退出 state
    R-->>B: 跳转到发现文档中的退出端点
    B->>O: GET /end-session，携带 hint 和已登记退出回调
    O-->>B: 显示退出确认
    B->>O: 提交确认
    O-->>B: 303 回到已登记的退出回调
    B->>R: 核对退出 state，展示已退出页面
```

OP 将确认表单绑定到本次退出提示、回调和 `state`。请保留每个标签页自己的退出状态。OP 在确认时会重新检查当前授权、会话和登记地址，回调地址变更或凭据已失效时不会重定向到旧地址。详见 [RP 发起退出规范](https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout)。

用户在 OP 确认后，仅结束当前浏览器配置的 OP 会话及派生凭据；其他设备的 OP 会话及其他 RP 的本地会话不受影响。若 `id_token_hint` 过期、无有效 OP 会话或用户取消退出，RP 应保持本站已退出状态。

## 8. 联调验收与常见排障

| 现象 | 优先排查项 |
| --- | --- |
| Discovery 或验签失败 | `issuer` 是否逐字符一致、HTTPS 证书链、RS256 算法、`kid` 缓存及实例是否已启用 OIDC。 |
| 草稿无法送审 | 精确域名、TXT 记录名与值、DNS 生效传播、24 小时证明有效期及是否为最新草稿版本。 |
| 审核或领密失败 | 账号权限角色，以及是否需要通过 `/reauth` 刷新 5 分钟强认证窗口。 |
| 授权请求返回 400 | 应用是否处于已启用状态、回调地址逐字符匹配、PKCE `S256` 参数、重复或未支持参数。 |
| `invalid_client` | `client_id` 与 `client_secret` 是否匹配当前环境、Basic 编码是否正确、密钥轮换后 RP 是否已重载配置。 |
| `invalid_request` | 对照 [OAuth 2.0 令牌错误响应](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.2) 检查必填、空值和重复字段。已消费码的重放即使漏传 verifier 仍会撤销对应授权族。 |
| `invalid_grant` | 授权码是否已消费或超时、`code_verifier` / `redirect_uri` 是否一致、Refresh Token 是否重用或已被撤销。 |
| 429 或 503 | OP 内置入口限流或上游/网络波动所致；请展示可恢复提示并遵循 `Retry-After`，切勿在结果未知时盲目重放换码或刷新。 |

上线前请使用真实浏览器逐项验证：首次同意、同范围静默续接（`prompt=none`）、扩权与撤回后重新同意、拒绝授权、错误 PKCE 拒绝、回调重放拒绝、撤销后 UserInfo 失效、应用暂停及退出联动。获批离线刷新或内省的应用须补充验证对应生命周期。

## 9. Demo RP 与站点自有应用

[Demo 站点](https://demo.sso.xray.top/) 独立于 OP 部署，可通过[线上 Discovery](https://sso.xray.top/.well-known/openid-configuration) 核对当前 OP 公开能力。为普通 RP 或 Demo 登记时，按实际域名填写 `redirect_uri`、`post_logout_redirect_uri` 及有效隐私说明链接（例如 Demo 的 `https://demo.sso.xray.top/terms`），并确保 RP 兼容 RFC 9207 回调 `iss` 校验。

如需为演示站点配置受限体验账号，管理员可在 `/admin/users` 将普通账号设为「共享账号（仅允许指定应用）」并绑定完整 `client_id`。共享账号会话最长 8 小时，不允许绑定第三方、设置通行密钥/动态码、持有应用或导出个人资料。

对于自托管站点，除在 `/developer` 与 `/admin/apps` 线上申请审批外，运维者亦可在停服、备份并持有实例独占锁期间，通过 `site-app` 命令直接创建归属站点的自有应用及无个人邮箱的共享演示账号：

```sh
ginkgoid site-app prepare owner 'Demo' demo.example.org \
  https://demo.example.org/terms https://demo.example.org/callback https://demo.example.org/
```

完成 DNS TXT 核验（自营域名可按需显式传 `--confirm-domain-owned` 并记录确认原因）后，将演示密码通过私密文件或标准输入交给 `site-app activate owner <应用编号> demo`，并将输出重定向至仅运维者可读的文件以获取 `client_id` 与一次性 `client_secret`；配置完毕后应立即清理该临时文件。后续任一管理员均可在 `/admin/apps` 中完成近期强认证后管理该站点自有应用或轮换其密钥。

协议规范参考：[OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)、[RFC 7636 PKCE](https://www.rfc-editor.org/rfc/rfc7636)、[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) 与 [OIDC RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)。
