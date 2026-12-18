# GinkgoID 2.0 开发者接入指南

GinkgoID 是 OpenID Connect 身份提供方（OP）。接入方（RP）负责保管客户端凭据、验证身份结果和管理本站会话。本文用 `https://id.example.org` 代表 OP、`https://app.example.org` 代表 RP，接入时换成实际域名。部署 OP 或初始化管理员请看[根目录 README](https://github.com/lushi78778/GinkgoID#first-admin)。使用 1.x 的实例请查阅[该版本的接入指南](https://github.com/lushi78778/GinkgoID/blob/v1.5.0-alpha.1/docs/GinkgoID-开发者接入指南.md)。

## 1. 选定客户端和账号标识

- RP 需要能保管密钥的后端。2.0 支持机密客户端、授权码、S256 PKCE 和 `client_secret_basic`。SPA 或移动端可通过自己的后端接入，由后端管理客户端凭据和本站会话。
- 用 `(iss, sub)` 关联本站用户，按原样保存两个字符串。2.0 的 `sub` 是不透明标识，用户名可以修改。1.x 的客户端需要重新登记，旧 RP 用户应走本站已验证的账号关联流程。
- 首次联调使用 `openid`。需要显示用户名时请求 `openid profile`，从 UserInfo 读取 `preferred_username`。邮箱由 OP 管理，RP 如需联系邮箱应按本站用途另行采集和验证。
- 需要脱离在线 OP 会话继续授权时才申请离线刷新。需要由本站后端查询 Access Token 状态时才申请内省。两种能力分别审批。

## 2. 申请、审核与领取密钥

1. 用已验证邮箱的申请人账户登录，打开 `/developer`。单管理员站点用独立普通账号持有应用，由管理员审批。应用所有者和审核人必须是不同账号。申请前建议为应用所有者登记动态码，领取或轮换密钥时需要五分钟内的强认证。
2. 保存申请草稿。填写应用名称、精确域名、隐私链接、登录回调和退出回调。三条链接均使用 HTTPS，主机须与登记域名一致，不含端口、用户信息或片段。回调按完整字符串匹配，尾斜杠和固定查询参数都参与匹配。避免在登记链接里使用 `code`、`state`、`iss`、`error` 等协议参数。

   | 字段 | 示例 |
   | --- | --- |
   | 应用名称 | 示例应用 |
   | 域名 | `app.example.org` |
   | 隐私链接 | `https://app.example.org/privacy` |
   | 登录回调 | `https://app.example.org/callback` |
   | 退出回调 | `https://app.example.org/signed-out` |

3. 提交后，在 DNS 添加页面给出的 TXT 记录，例如名称 `_ginkgoid.app.example.org`，值为 `ginkgoid=<页面给出的证明>`。可用 `dig +short TXT _ginkgoid.app.example.org` 核对解析。证明有效期 24 小时，修改申请并重新提交后按页面更新 TXT。点击「验证并送审」后等待人工审核。
4. 管理员打开 `/admin/apps` 核对资料并批准。审核、客户端管理操作要求近期强认证，管理员审核窗口为五分钟。退回时填写原因，申请人可根据意见修改后重新提交、验证并送审。
5. 申请人在 `/developer` 点击「领取密钥」。列表中的应用编号就是 Client ID，Client Secret 只显示一次。将它写入 RP 私有配置或密钥管理系统。领取后客户端显示「已启用」。
6. 变更回调后重新走一次登录及退出验收，换域名需重新申请。轮换密钥前准备好同步 RP 配置，原密钥和旧授权将失效。

## 3. 服务发现和验签公钥

RP 在可信配置中固定 HTTPS issuer，从 Discovery 发现各端点。校验返回的 `issuer` 与配置逐字符一致。连接使用正常的 TLS 校验，Discovery 地址和端点取自可信配置及通过校验的元数据。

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

v2.0.0 的 Discovery 与 JWKS 缓存 300 秒。按 `kid` 取可信公钥验签，遇到未知 `kid` 时可受控刷新一次，仍找不到公钥或校验失败则终止登录。签名轮换期间 JWKS 可同时发布新旧公钥。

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

1. 每次登录独立生成 `state`、`nonce` 和 verifier，例如分别取 32 字节安全随机数，用无填充 Base64URL 编码。按 `state` 保存待办并绑定浏览器、可信 issuer、预期回调和过期时间。站内返回地址只接受允许的路径。
2. 由浏览器顶层打开授权端点，参数如下。

   | 参数 | 取值 |
   | --- | --- |
   | `response_type` | `code` |
   | `client_id`、`redirect_uri` | 已启用应用的编号和精确登记的登录回调 |
   | `scope` | 空格分隔，必含 `openid`，可带 `profile` 或获批的 `offline_access` |
   | `state`、`nonce` | 本次随机值，分别不超过 512 与 256 字节 |
   | `code_challenge`、`code_challenge_method` | `BASE64URL-NOPAD(SHA256(verifier))` 和 `S256` |
   | `prompt` | 可省略，或取 `login`、`consent`、`login consent`、`none` |
   | `max_age` | 可省略，允许距认证的最大秒数，`0` 要求重新认证 |

   2.0 以查询参数回调。发起时省略 `response_mode`、`display` 等未实现字段。首次在线授权需用户确认。会话有效且已有同意覆盖该客户端的新请求时，普通授权或 `prompt=none` 可直接获得一枚新码。没有有效登录态返回 `login_required`，同意缺失或范围扩大返回 `consent_required`，不允许访问该客户端返回 `access_denied`。RP 收到前两种错误后可由用户发起交互登录。显式 `prompt=consent` 或申请离线刷新时仍需用户确认。

3. 回调返回 `code` 与 `state`，或 `error` 与 `state`。拒绝重复参数、缺少或不匹配的 `state`、同时出现 `code` 与 `error` 的响应。原子消费待办后才允许向该流程预先确定的 OP 换码。Discovery 若声明 `authorization_response_iss_parameter_supported=true`，授权成功和错误回调都带 `iss`，RP 必须要求它出现且逐字符匹配预期 issuer。GinkgoID 从 v2.0.1 起声明此能力。在接入多家 OP 时，若某家不提供回调 `iss`，应为各签发方分别登记回调。ID Token 里的 `iss` 始终要验。
4. 回调处理完毕用 303 跳转到干净的站内地址。过期或失败重新发起授权。未知客户端或回调不匹配时，OP 就地拒绝请求。

## 5. 换码、验签与本站会话

授权码有效期 60 秒。RP 后端以 `application/x-www-form-urlencoded` POST 到 Token Endpoint，请求 URL 不带查询参数。用标准 OAuth 库将 Client ID 与 Client Secret 做表单编码后组成 HTTP Basic 认证。凭据通过认证头传入。

```http
POST /token HTTP/1.1
Host: id.example.org
Authorization: Basic <由 RP 后端生成>
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=<授权码>&redirect_uri=<表单编码后的原回调>&code_verifier=<原verifier>
```

成功返回 `id_token`、`access_token`、`token_type`、`expires_in` 和 `scope`。用户同意相应离线授权时还返回 `refresh_token`。在 v2.0.0 中，ID Token 有效期为 5 分钟，Access Token 是最长有效 10 分钟的不透明凭据。

1. 用标准 OIDC 库验证 RS256 签名，核对 `iss`、`aud`、`exp`、`iat` 与原 `nonce`。请求携带 `max_age` 时核对 `auth_time`。
2. 按需请求 `/userinfo`。使用一个 `Authorization: Bearer <access_token>` 头，URL 不带查询参数。校验返回 `sub` 与 ID Token 一致。获准 `profile` 时还可取得 `preferred_username`。
3. 按 `(iss, sub)` 映射本站账号，建立 RP 自己的安全会话。登录成功之后能访问哪些资源由 RP 决定。日志可记录路径、状态与关联编号，隐藏认证头、Cookie、授权查询串、表单及返回令牌。
4. 授权码仅使用一次。检测到有效重放时，OP 会撤销对应授权。网络超时且结果未知时，重新发起登录，避免重复兑换旧码。

## 6. 刷新、撤销和内省

| 功能 | 调用与生命周期 |
| --- | --- |
| 刷新 | 客户端获准离线刷新，用户同意 `offline_access` 后才有 Refresh Token。用 Basic 认证 POST `grant_type=refresh_token` 和 `refresh_token`。刷新沿用原权限，请求省略 `scope`。响应不包含 ID Token。 |
| 轮换 | 每次刷新都轮换 Refresh Token。每枚最长 30 天，授权族最长 90 天。客户端串行刷新并原子保存后继令牌。旧令牌重用会撤销整族。 |
| 撤销 | 用 Basic 认证 POST `token` 和可选 `token_type_hint` 到 `/revoke`。撤销本人授权族中的有效令牌将使该授权族失效。HTTP 200 也可能表示令牌未知或已失效。 |
| 内省 | 通过审批的 RP 用 Basic 认证 POST `token` 和可选 `token_type_hint` 到 `/introspect`，只查询自己的 Access Token。无效或其他客户端的令牌返回 `active: false`。 |

离线授权可在 OP 浏览器会话自然到期后继续使用。账号处置、主动退出、同意撤回或客户端变更可能使 OP 凭据失效。RP 根据本站使用场景设置会话时限，并用 UserInfo 或内省复核访问。

隐私说明涉及处理目的、范围等实质变化时，在应用管理中发布授权说明修订。同一个隐私链接也可以发布新修订。发布后，此应用旧的授权码和令牌失效，用户需要重新确认。站点推进全站授权修订时，同样的规则适用于所有应用。说明文字改动可以沿用当前授权修订。收到 `invalid_token` 或 `invalid_grant` 时结束失效凭据的使用，由用户重新发起授权。已经签发的 ID Token 在 RP 侧由 RP 按有效期和自己的会话规则处理。

常规密钥轮换保留用户授予的权限。怀疑密钥泄露时选择「轮换密钥并撤销授权」，在同一次操作中替换应用密钥并结束旧授权。通过 UserInfo 或内省复核的 RP 会观察到旧访问令牌失效。

## 7. 从 RP 退出

仅退出本站时，RP 直接结束自己的会话。同时退出 OP 时，先保留完成退出跳转需要的短期材料，再销毁本站会话。浏览器导航到 Discovery 的 `end_session_endpoint`，带上当前 OP 浏览器会话中尚未过期的 `id_token_hint`。需要回到本站时，还要提供逐字符匹配的 `post_logout_redirect_uri`，并生成和核对一次性退出 `state`。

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

OP 确认后结束当前浏览器相关会话及授权。其他浏览器的 OP 会话和其他 RP 的本地 Cookie 由各方各自管理。提示过期、无有效 OP 会话或用户取消时，RP 保持本站已退出状态，可引导用户到 OP 手动退出。

## 8. 上线验收

| 现象 | 优先检查 |
| --- | --- |
| Discovery 或验签失败 | issuer、HTTPS 证书、签名算法和 `kid`，确认实例已启用 OIDC。 |
| 草稿无法送审 | 精确域名、TXT 名称、解析传播、证明期限和最新草稿版本。 |
| 审核或领取失败 | 会话角色、应用所有者和审核者是否为不同账号，是否需要重做近期强认证。 |
| 授权请求 400 | 应用状态、回调逐字符比对、S256 参数、未知字段或重复参数。 |
| `invalid_client` | Client ID 和密钥是否来自同一环境，Basic 头是否正确，轮换后 RP 是否重载了配置。 |
| `invalid_grant` | 授权码是否消费或过期、verifier 和回调是否匹配、刷新是否重用或已撤销。 |
| 429 或 503 | 显示可恢复提示并遵循 `Retry-After`。换码和刷新提交结果未知时要避免盲目重放。 |

用真实浏览器检查首次同意、同范围静默续接、撤回及扩权后重新同意、拒绝、回调和退出。再验证错误 PKCE、回调重放、撤销后 UserInfo、应用暂停与签名轮换。获准刷新或内省的应用还需验收对应生命周期。保留版本与不含凭据的结果。

## 9. 现有 Demo RP 迁移

[Demo 站点](https://demo.sso.xray.top/) 独立于 OP 部署。[线上 Discovery](https://sso.xray.top/.well-known/openid-configuration) 可核对当前 OP 公布的能力。为此 RP 重新登记时，域名为 `demo.sso.xray.top`，登录回调为 `https://demo.sso.xray.top/callback`，建议从 `openid profile` 开始。隐私链接须指向 RP 实际生效的隐私说明。这个 Demo 的公开数据处理说明在 `https://demo.sso.xray.top/terms`，可核对内容后用于申请。若以首页作为退出返回地址，登记 `https://demo.sso.xray.top/` 并在 RP 的退出实现中使用同一个地址。

Demo v0.1.3 沿用 1.x 回调约定，硬性要求回调含 `iss`。迁移时使用支持该字段的 v2.0.1 或更新版本，并在 Discovery 核对已宣告此能力。完成兼容性准备、审批及领密后，更新 RP 私有配置并重新创建它的容器以加载配置。

演示账号应为普通账号，与应用所有者分开。客户端启用后，管理员在 `/admin/users` 将演示账号设为「共享账号（仅允许指定应用）」并填入完整 Client ID。通过公开注册创建的共享账号须具备独立验证邮箱；共享账号不持有应用、不绑定第三方、不登记通行密钥或动态码。策略生效后重新登录，验证演示账号可以进入 Demo、访问其他客户端则被拒绝。公开仓库仅记录接入方式。

单管理员自托管站点可由已经完成强认证设置的唯一管理员登记站点自有应用。应用归站点，登记人只作为历史记录保留。管理员交接后，由接任人在「RP 管理」里管理自有应用及轮换凭据。原登记人降级后不能通过开发者门户操作该应用。停服、备份并获取实例独占锁后，通过 `site-app` 运维命令登记和启用。一般开发者申请仍由另一管理员进行线上审批。

```sh
ginkgoid site-app prepare owner 'Demo' demo.example.org \
  https://demo.example.org/terms https://demo.example.org/callback https://demo.example.org/
```

命令返回应用编号、TXT 名称和值。添加 TXT 后，在独占实例期间将演示密码从私密文件或标准输入交给 `site-app activate owner <应用编号> demo`，将命令输出重定向到仅运维者可读的文件。已有自营域名可在本机显式添加 `--confirm-domain-owned`，由运维者确认域名归属并记录人工确认原因。启用事务同时创建客户端和无个人邮箱的共享演示账号，不写入虚构的邮箱验证记录，也不会把共享账号提升为应用所有者。Client ID 与一次性密钥分别位于输出文件的两行，完成 RP 配置后妥善清理该文件。如果启用已提交但交付文件丢失，当前管理员可在「RP 管理」中完成近期强认证后轮换该站点自有 RP 的密钥。

协议参考可查阅 [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)、[RFC 7636 PKCE](https://www.rfc-editor.org/rfc/rfc7636)、[RFC 9207 回调签发方标识](https://www.rfc-editor.org/rfc/rfc9207) 与 [RP 发起退出规范](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)。
