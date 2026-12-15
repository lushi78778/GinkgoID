# 开发者接入指南

读完本指南，你可以让服务端网站通过 GinkgoID 登录，校验用户身份，建立本站会话，并在用户退出或授权到期后停止访问。示例中身份提供方称为 OP，你的网站称为 RP。请将 `app.example.org` 替换为实际站点域名。

## 接入前先确定三件事

1. **谁保管密钥。** RP 后端负责保存 Client Secret、换码和验签。浏览器只负责跳转。纯前端应用和无法保密的原生客户端不适用。
2. **用什么识别账号。** 以 `(iss, sub)` 作为唯一键，按字符串保存，保留前导零。用户名可修改。GitHub 或 Gitee 由 OP 处理，RP 无需再向这些平台申请凭据。
3. **需要哪些权限。** 先用 `openid` 打通一次登录。需要用户名时增加 `profile`。只有后台确实需要持续访问时再评估离线授权。

第一轮联调使用 HTTPS、授权码模式、S256 PKCE 和 `client_secret_basic`。先完成登记，再按下文顺序验证发现文档、授权、换码和身份校验。

## 1. 登记与启用站点

1. **完成开发者认证**：登录并验证邮箱后，前往[开发者认证](/account/developer)提交个人或组织资料，等待管理员审核通过。
2. **填写应用资料**：进入[我的接入申请](/account/apps)，填写站点名称、精确域名、负责人、公开联系渠道、备案信息、信息处理地址、个人信息处理规则链接、接入用途与权限范围，并按行填写 HTTPS 回调地址。
   表单中带 * 的字段必填。填写时页面会检查完整域名、HTTPS 链接、重复回调和预留参数。输入阶段不会上传资料。请选择业务所需的最小权限，仅在需要用户名时申请 `openid profile`。页面提示无法确认备案真实性或域名归属，保存时还会检查站点准入限制。

3. **DNS TXT 核验**：保存申请后，按页面提示在对应域名下添加 TXT 记录（例如 `app.example.org` 对应 `_ginkgoid-verify.app.example.org`）。解析生效后点击「验证 DNS」，核验通过即自动批准。核验前可点击「修改草稿」回填资料，保存后请用新 TXT 记录替换旧记录。核验通过后不能再编辑原草稿。
4. **启用并保管凭据**：点击「启用应用并领取凭据」，将生成的 Client ID 与一次性显示的 Client Secret 写入 RP 后端的只读密钥文件或秘密管理系统。密钥轮换后需同步更新后端配置并验证换码链路。

> **域名与回调约束**：每份申请仅对应一个精确域名（根域与子域分别申请）。授权与换码请求中的 `redirect_uri` 必须与登记值**逐字符一致**（含协议、端口、路径、尾斜杠与固定查询参数），且不得预置 `code`、`state`、`iss`、`error`、`error_description`、`error_uri` 等响应参数。启用后开发者可自助修改已登记回调的路径；变更域名需重新申请。

## 2. 登录与授权时序

在后端为每次尝试分别生成独立的 `state`、`nonce` 和 `code_verifier`。可各取 32 个安全随机字节，用不带填充的 Base64URL 编码。以 `state` 区分多个标签页，关联浏览器会话、过期时间、回调地址和本站返回路径。只接受本站允许的返回路径。

收到回调先检查状态和签发方。拒绝授权时也要结束本次尝试。失败后让用户重新发起登录，避免重放已经使用过的授权码。

下面的时序图展示了从用户点击登录到 RP 建立本地会话的完整链路：

```mermaid
sequenceDiagram
    participant B as 浏览器
    participant R as RP 后端
    participant O as GinkgoID OP
    B->>R: GET /login
    R->>R: 生成 state、nonce、code_verifier 并绑定浏览器
    R-->>B: 303 重定向至 /authorize（携带 S256 challenge）
    B->>O: GET /authorize
    alt 无有效 OP 会话或需要重认证 / 同意
        O-->>B: 303 /login 或 /consent
        B->>O: 完成认证（密码 / 动态验证码 / 通行密钥）并确认授权
    end
    O-->>B: 303 /callback?code=...&state=...&iss=...
    B->>R: GET /callback
    R->>R: 校验并一次性消费 state，核对 iss 与配置一致
    R->>O: POST /token（Basic Auth + code + code_verifier）
    O-->>R: 200 JSON（id_token + access_token）
    R->>R: 通过 JWKS 验签 ID Token（RS256/iss/aud/exp/iat/nonce）
    R->>O: GET /userinfo（Bearer access_token）
    O-->>R: 200 JSON（sub 及可选 preferred_username）
    R->>R: 校验 UserInfo.sub == IDToken.sub，按 iss+sub 建会话
    R-->>B: Set-Cookie + 303 跳转至站内干净页面
```

- **单次流程隔离**：每次登录独立生成高熵 `state`、`nonce`、`code_verifier`，并与当前浏览器绑定。支持多标签页并行登录时，应按 `state` 独立索引待办记录，避免后打开的标签页覆盖前者。
- **回调防重放**：收到回调后先校验并原子消费 `state`，核对 `iss`（RFC 9207）与配置 Issuer 完全一致，再处理 `code` 或 `error`。完成后立刻 303 跳转至不含授权参数的站内页面，避免授权码残留在浏览器历史或日志中。
- **认证方式解耦**：用户可在 OP 侧使用密码、动态验证码或通行密钥登录，OP 复用同一浏览器的有效会话；RP 仅消费标准 OIDC 结果，不接触任何登录凭据。

## 3. 服务发现与签名公钥

推荐在启动时从 Discovery 元数据自动加载各协议端点，避免在代码中硬编码路径。

| 端点 | 本实例地址 | 说明 |
| --- | --- | --- |
| Discovery | <https://id.example.org/.well-known/openid-configuration> | 200 JSON，返回全部端点与支持的能力清单 |
| 授权端点 | <https://id.example.org/authorize> | 浏览器顶层 GET / 表单 POST 发起授权 |
| 令牌端点 | <https://id.example.org/token> | RP 后端换码与刷新令牌（`client_secret_basic`） |
| 撤销端点 | <https://id.example.org/revoke> | RP 后端主动撤销 Refresh / Access Token（RFC 7009） |
| 用户资料 | <https://id.example.org/userinfo> | Bearer Access Token 读取 `sub` 与用户名 |
| 签名公钥 | <https://id.example.org/jwks.json> | 200 JSON，按 `kid` 选取 RS256 公钥验签 |

默认配置下的 Discovery 核心响应示例：

```json
{
  "issuer": "https://id.example.org",
  "authorization_endpoint": "https://id.example.org/authorize",
  "token_endpoint": "https://id.example.org/token",
  "revocation_endpoint": "https://id.example.org/revoke",
  "userinfo_endpoint": "https://id.example.org/userinfo",
  "jwks_uri": "https://id.example.org/jwks.json",
  "scopes_supported": ["openid", "profile"],
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic"],
  "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
  "code_challenge_methods_supported": ["S256"],
  "authorization_response_iss_parameter_supported": true
}
```

> **缓存与轮换**：仅向配置的可信 HTTPS Issuer 拉取元数据，并验证响应中的 `issuer` 与配置逐字符一致。元数据与 JWKS 缓存遵循 `Cache-Control`（默认 300 秒）；遇到未知 `kid` 时最多受控刷新 JWKS 一次，仍不匹配即拒绝该令牌。

## 4. 授权接口（`/authorize`）

支持浏览器顶层 **`GET /authorize`**（查询参数）或顶层表单 **`POST /authorize`**（`application/x-www-form-urlencoded`，URL 不带查询参数）。`POST /authorize` 会先由 OP 303 跳转至同源续接页，再评估已有会话。

| 参数 | 必填 | 规则说明 |
| --- | --- | --- |
| `response_type` | 是 | 固定为 `code`。 |
| `client_id` | 是 | 已启用站点的 Client ID。 |
| `redirect_uri` | 是 | 与登记值逐字符一致的完整 HTTPS 回调地址。 |
| `scope` | 是 | 空格分隔，必含 `openid`；需要用户名时请求 `openid profile`（须在获批范围内）。 |
| `state` | 是 | 使用随机生成的非空值，最长 512 字节。回调时按解码后的值核对，缺失或不匹配时终止登录。 |
| `nonce` | 是 | 高熵防重放句柄，非空且不超过 512 字节，写入 ID Token 的 `nonce` 声明。 |
| `code_challenge` | 是 | `BASE64URL-NOPAD(SHA256(code_verifier))`，长度固定 43 字符。 |
| `code_challenge_method` | 是 | 固定为 `S256`。 |
| `prompt` | 否 | `login` 强制重认证，`consent` 强制重新同意，可组合 `login consent`；`none` 仅用于静默检查且须单独使用。 |
| `max_age` | 否 | 允许距上次认证的最大秒数（非负整数）；`0` 等价于强制重认证。 |
| `response_mode` | 否 | 显式传入时仅支持 `query`。 |
| `display` | 否 | 显式传入时仅支持 `page`。 |

发起授权示例（其中的 challenge 与下文换码示例的 verifier 对应同一 PKCE 测试向量；生产环境每次登录须随机生成 32 字节 verifier）：

```http
GET /authorize?response_type=code&client_id=rp1&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&scope=openid%20profile&state=EXAMPLE_STATE&nonce=EXAMPLE_NONCE&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1
Host: id.example.org
```

**回调约定**：
- 授权成功时浏览器收到 303 重定向，查询参数包含 `code`、`state` 与 `iss`（RFC 9207）。
- 已确认客户端与回调可信时，失败会重定向回回调并携带标准 `error`、`state` 与 `iss`（回调不会回传非必要内部细节，RP 应依据标准 `error` 码分支处理）。
- 客户端未知、回调不匹配、参数重复或无法唯一解析时，OP 直接在本地展示 400 错误页，不向未知地址重定向。
- 回调端须拒绝重复查询参数以及同时出现 `code` 与 `error` 的异常响应。

## 5. 令牌接口（`/token`）

**`POST /token`** 仅由 RP 后端调用，请求体为 `application/x-www-form-urlencoded`，URL 不得带查询参数。客户端采用 **`client_secret_basic`** 认证：将表单 URL 编码后的 `client_id` 与 `client_secret` 以 `:` 拼接并做标准 Base64 编码后置于 `Authorization: Basic ...` 请求头中，切勿在表单体内重复提交 `client_secret`。

| 场景 | 表单参数 | 规则说明 |
| --- | --- | --- |
| 授权码换令牌 | `grant_type=authorization_code`、`code`、`redirect_uri`、`code_verifier` | `code_verifier` 为原始 43–128 字符值；授权码有效期 60 秒且仅限单次消费，重放将触发已签发令牌吊销。 |
| 刷新令牌 | `grant_type=refresh_token`、`refresh_token`、可选 `scope` | 仅在开启离线访问并获授 `refresh_token` 时可用；`scope` 省略时沿用原授权，空值按省略处理。显式指定须为原授权非空子集。读取 UserInfo 需要保留 `openid`。 |

```http
POST /token HTTP/1.1
Host: id.example.org
Authorization: Basic cnAxOnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=EXAMPLE_CODE&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

```json
{
  "token_type": "Bearer",
  "access_token": "EXAMPLE_ACCESS_TOKEN",
  "expires_in": 600,
  "scope": "openid profile",
  "id_token": "EXAMPLE_SIGNED_ID_TOKEN"
}
```

- `access_token` 为不透明凭据，`expires_in` 为其剩余有效秒数（默认 600 秒）；响应头带 `Cache-Control: no-store`。
- `id_token` 用于验证本次认证，有效期 5 分钟；授权码换码必返 `id_token`，刷新响应返回新的 `access_token` 与轮换后的 `refresh_token`，RP 不应假设刷新响应携带 `id_token`。

## 6. 身份校验与 UserInfo

1. **严格校验 ID Token**：使用标准 OIDC 库验证 JWS 签名与算法 `RS256`，精确比对 `iss` 与配置 Issuer，确认 `aud` 包含本站 `client_id`，核验 `exp`、`iat` 与原始 `nonce`。若请求携带了 `max_age`，必须同时核对 `auth_time`（Unix 秒）满足时效要求。
2. **查询 UserInfo**：后端调用 **`GET /userinfo`**（或空请求体 `POST /userinfo`），携带单个 `Authorization: Bearer <access_token>` 请求头，不带查询参数。
3. **按 `iss + sub` 关联账号**：先确认 UserInfo 返回的 `sub` 与已验签 ID Token 的 `sub` 完全一致，再建立 RP 本地会话。**必须将 `sub` 作为字符串保存（保留前导零，如 `"066001"`）**；用户改名后 `sub` 永不变更。

```http
GET /userinfo HTTP/1.1
Host: id.example.org
Authorization: Bearer EXAMPLE_ACCESS_TOKEN

HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{"sub":"066001","preferred_username":"alice"}
```

> **数据最小化**：`sub` 始终返回，仅在获批并授予 `profile` 时返回 `preferred_username`。邮箱、密码、动态验证码、通行密钥与登录 IP 均保留在 OP，不会暴露给 RP。已有站内账号如需关联 GinkgoID，应由用户完成本站身份验证后显式绑定。

## 7. 刷新、主动撤销与退出

自助申请页目前只提供 `openid` 和 `openid profile`。Discovery 展示 OP 的全局能力，单个客户端仍受获批范围限制。若业务确需离线访问，请先确认 Discovery 已公布 `refresh_token` 与 `offline_access` 且站点获批相应范围；发起授权时追加 `scope=... offline_access` 与 `prompt=consent`，并在换码实收 `refresh_token` 后启用轮换刷新。

```mermaid
sequenceDiagram
    participant R as RP 后端
    participant O as GinkgoID OP
    R->>O: POST /token（grant_type=refresh_token, RT1）
    O-->>R: 200 JSON（新 access_token + 轮换后的 RT2）
    R->>R: 原子落盘 RT2 并作废 RT1
    opt 用户在 RP 侧主动退出
        R->>O: POST /revoke（Basic Auth + token=RT2）
        O-->>R: 200 OK（凭据已撤销）
    end
    opt 用户在 OP 侧撤回授权或管理员暂停 RP
        R->>O: GET /userinfo（Bearer access_token）
        O-->>R: 401 Unauthorized
        R->>R: 立即结束受影响的本站会话
    end
```

### 7.1 刷新令牌轮换

```http
POST /token HTTP/1.1
Host: id.example.org
Authorization: Basic cnAxOnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=EXAMPLE_REFRESH_TOKEN&scope=openid%20profile
```

- 单次刷新传入较小的 `scope` 只会收窄本次访问令牌。后续刷新省略 `scope` 时沿用原授权。若客户端当前获批范围已不能覆盖原授权，需按新的范围重新发起授权。
- OP 会话自然到期后，已独立取得的离线授权可继续刷新。用户在 OP 主动退出当前浏览器时，该浏览器历次会话关联的刷新令牌会被撤销。
- 刷新令牌单次闲置上限 30 天，同一次离线授权自首次签发起最长 90 天；到期后须引导用户重新授权。
- 对同一授权必须**串行刷新**并原子替换本地保存的 Refresh Token；重用已轮换的旧 Refresh Token 将触发整条授权链路的派生令牌撤销。

### 7.2 主动撤销令牌（RFC 7009 `/revoke`）

当用户在 RP 主动退出或解绑账号时，RP 后端可调用 **`POST /revoke`** 立即吊销已持有的 Refresh Token 或 Access Token（同样使用 `client_secret_basic` 认证）：

```http
POST /revoke HTTP/1.1
Host: id.example.org
Authorization: Basic cnAxOnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

token=EXAMPLE_REFRESH_TOKEN&token_type_hint=refresh_token
```

- 撤销 Access Token 只影响该枚令牌。要结束一次离线授权，请撤销其 Refresh Token，这会同时撤销该授权码派生的访问和刷新令牌。其他授权码对应的授权独立处理。
- `token_type_hint` 可选（`refresh_token` 或 `access_token`）；无论令牌是否已过期或不存在，只要客户端认证通过均返回 `200 OK`（符合 RFC 7009 §2.2）。
- 退出本站时，RP 应清除本地 Cookie、会话及服务端存储的令牌，并按需调用 `/revoke`。OP 暂未公布 `end_session_endpoint` 或后台登出通知；用户在 OP 撤回授权后，旧 Access Token 访问 `/userinfo` 会立即返回 `401`，RP 应据此及时结束本地会话。

## 8. 错误处理与上线核对

| 错误或现象 | 推荐处理方式 |
| --- | --- |
| OP 本地 400（未回跳回调） | 核对 Client ID、应用启用状态、精确回调地址及必选授权参数。 |
| 回调 `login_required` / `consent_required` / `interaction_required` | 结束静默探测并引导用户发起一次可交互顶层授权，切勿循环发送 `prompt=none`。 |
| 回调 `access_denied` | 终止本次登录并展示友好提示，允许用户主动重新发起。 |
| `/token` 或 `/revoke` 返回 `401 invalid_client` | 核对当前有效 Client Secret、应用状态以及 `Authorization: Basic` 编码方式。 |
| `/token` 返回 `400 invalid_grant` | 核对回调地址、PKCE `code_verifier` 及授权码 60 秒有效期；遇到重用或超时不明时重新发起授权。 |
| `invalid_request` / `invalid_scope` / `unsupported_grant_type` | 检查重复字段、参数编码、实际获批的 `scope` 与 Discovery 公布的 `grant_type`。 |
| `/userinfo` 返回 `401` 或 `403` | 检查 `WWW-Authenticate`；终止依赖该令牌的本地会话或引导重新授权。 |
| `429`、临时网络异常或 `5xx` | 遵循 `Retry-After` 退避重试；不要对 `5xx` 执行前端无限刷新，一次性授权码与旧刷新令牌切勿盲目重试。 |

**上线前核对清单**：
1. 完整走通：首次登录、同浏览器会话复用、用户拒绝授权、`state` / `nonce` / `iss` 不匹配、回调重放、JWKS 公钥轮换与用户撤回授权。
2. 如启用离线访问：额外核对用户拒绝 `offline_access`、串行刷新替换 Refresh Token 以及退出调用 `/revoke` 的行为。
3. **日志脱敏**：RP 访问日志与错误日志仅记录内部请求号与错误类别，严禁记录回调查询串（`code` / `state`）、`Authorization` 头或令牌正文。

协议参考：[OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth) · [OIDC Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig) · [PKCE (RFC 7636)](https://www.rfc-editor.org/rfc/rfc7636) · [Authorization Server Issuer Identification (RFC 9207)](https://www.rfc-editor.org/rfc/rfc9207) · [OAuth 2.0 Token Revocation (RFC 7009)](https://www.rfc-editor.org/rfc/rfc7009)

## 9. 交付前做一次故障演练

| 操作 | RP 应有表现 |
| --- | --- |
| 同一浏览器开两个标签分别登录 | 两次请求独立完成，返回各自页面 |
| 用户在授权页取消 | 保留原业务页面，显示可重新登录的提示 |
| 重复打开已经完成的回调 | 不再次换码或建立新会话 |
| 验签后发现 nonce 不符 | 丢弃结果，不写入本地用户表 |
| 在 OP 更改用户名后重新登录 | 更新显示名称，仍进入原业务账号 |
| 从第三方登录改为本地密码登录同一账号 | 识别到相同主体，无重复注册 |
| 两个后台任务同时要求刷新 | 按授权串行刷新，原子保存新的令牌，避免复用旧值 |

排障时记录时间、请求阶段、HTTP 状态和错误名。回调完整地址、Authorization 头、令牌和密钥都应从工单和访问日志中排除。
