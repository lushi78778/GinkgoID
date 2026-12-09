# 开发者接入指南

GinkgoID 是 OpenID Connect 身份提供方（OP）。接入网站（RP）负责发起登录、验证登录结果并建立自己的会话。RP 须有能保管 Client Secret 的后端。使用页面顶部的 Issuer 或 Discovery 地址初始化 OIDC 客户端。正文中的回调示例使用 `app.example.org`。接入时改成你自己登记的回调地址。

## 1. 登记站点

1. 登录并验证邮箱，在[开发者认证](/account/developer)提交个人或组织资料，等待管理员审核。
2. 通过后进入[我的接入申请](/account/apps)。填写站点名称、完整域名、负责人、公开联系渠道、备案信息、信息处理地址、隐私规则、接入用途和所需权限。HTTPS 回调地址每行一条。
3. 保存申请，按页面要求添加 DNS TXT。例如 `app.example.org` 对应 `_ginkgoid-verify.app.example.org`，记录值用申请页生成的值。点击「验证 DNS」，通过后自动批准。
4. 启用应用，保存 Client ID 和一次性显示的 Client Secret。客户端密钥只存于 RP 后端的密钥文件或秘密管理系统。轮换后更新 RP 配置，并确认新发起的登录可以换码。

每份申请对应一个精确域名，根域和各子域分别申请。授权请求、换码请求中的 `redirect_uri` 必须与登记值逐字符一致，包含协议、端口、路径、末尾斜杠与固定查询参数。回调不能预置 `code`、`state`、`error`、`error_description` 或 `error_uri` 等响应字段。开发者仅可修改已登记回调的路径。换域名须重新申请。

## 2. 登录时序

```text
Browser                 RP backend                   GinkgoID OP
   |                          |                            |
   |--- GET /login ---------->|                            |
   |                          | Save state, nonce, verifier|
   |<-- 303 /authorize -------|                            |
   |--- GET /authorize ----------------------------------->|
   |<-- Sign-in / consent if needed -----------------------|
   |--- Authenticate and confirm ------------------------->|
   |<-- 303 /callback?code=...&state=... --------------------|
   |--- GET /callback ------->|                            |
   |                          | Validate and consume state |
   |                          |--- POST /token ----------->|
   |                          |<-- ID / Access Token ------|
   |                          | Verify ID Token via JWKS   |
   |                          |--- GET /userinfo --------->|
   |                          |<-- sub, optional username -|
   |                          | Match sub; create session  |
   |<-- Set-Cookie + 303 -----|                            |
```

RP 为每次登录独立生成高熵的 `state`、`nonce` 和 `code_verifier`，把它们及发起时间、原回跳目标与本次浏览器绑定。支持多个页签时，按 `state` 分别保存待办记录。回调先验证并消费 `state`，再处理 `code` 或 `error`。未匹配、重复或过期的回调应停止处理。登录完成后，303 跳到站内干净 URL，避免授权码留在页面地址中。

OP 可以复用同一浏览器中的 GinkgoID 会话。每个 RP 的授权分别确认。用户可以在 OP 选择密码、动态验证码或已设置的通行密钥。RP 使用相同的 OIDC 流程，接收签发的身份结果，无需接触登录凭据。

## 3. 服务发现与签名公钥

| 接口 | 请求 | 成功响应 |
| --- | --- | --- |
| Discovery | `GET /.well-known/openid-configuration` | 200 JSON。读取 `issuer`、`authorization_endpoint`、`token_endpoint`、`userinfo_endpoint` 和 `jwks_uri`。 |
| JWKS | `GET /jwks.json` | 200 JSON，`keys` 数组包含 RSA 签名公钥。用 `kid` 选择对应的 RS256 公钥。 |

| 端点 | 本实例地址 |
| --- | --- |
| Discovery | <https://id.example.org/.well-known/openid-configuration> |
| 授权 | <https://id.example.org/authorize> |
| 换码与刷新 | <https://id.example.org/token> |
| 用户资料 | <https://id.example.org/userinfo> |
| 签名公钥 | <https://id.example.org/jwks.json> |

以下是默认配置的 Discovery 核心字段。生产接入读取实际元数据，地址无需写死在代码里。

```json
{
  "issuer": "https://id.example.org",
  "authorization_endpoint": "https://id.example.org/authorize",
  "token_endpoint": "https://id.example.org/token",
  "userinfo_endpoint": "https://id.example.org/userinfo",
  "jwks_uri": "https://id.example.org/jwks.json",
  "scopes_supported": ["openid", "profile"],
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic"],
  "code_challenge_methods_supported": ["S256"]
}
```

从 RP 配置中的可信 HTTPS Issuer 获取 Discovery，要求返回的 `issuer` 与配置完全相同。缓存元数据与公钥时遵守 `Cache-Control`（当前为 300 秒）。遇到未知 `kid` 可受控刷新 JWKS 一次，仍找不到就拒绝该令牌。密钥轮换时允许新旧公钥并存。RP 应从元数据读取可用的 scope、grant 和客户端认证方法。默认只开授权码，启用离线能力时才会公布 `refresh_token` 和 `offline_access`。

## 4. 授权接口

**`GET /authorize`** 使用查询参数。也可让浏览器顶层提交 **`POST /authorize`**，使用 `application/x-www-form-urlencoded`，所有参数放在表单体，URL 不带查询参数。POST 先由 OP 303 到同源续接页，再判断已有会话。RP 发起授权时使用浏览器顶层导航。

| 参数 | 规则 |
| --- | --- |
| `response_type` | 必填，固定为 `code`。 |
| `client_id` | 必填，已启用站点的 Client ID。 |
| `redirect_uri` | 必填，完整 HTTPS 回调，必须精确匹配。 |
| `scope` | 必填，空格分隔，必须包含 `openid`。需要用户名时申请并请求 `openid profile`。识别的权限须在获批范围内，以换码响应的 `scope` 为准。 |
| `state`、`nonce` | 各自非空，最多 512 字节。回调带回 `state`，ID Token 带回 `nonce`。 |
| `code_challenge` | 必填。对 ASCII verifier 做 SHA-256 后采用无填充 Base64URL 编码，正好 43 个字符。 |
| `code_challenge_method` | 必填，固定为 `S256`。 |
| `response_mode` | 可省略，显式指定时仅支持 `query`。 |
| `prompt` | 可省略。`login` 强制认证，`consent` 重新确认授权，可合用 `login consent`。`none` 仅用于非交互检查，必须单独使用。 |
| `max_age` | 可选，允许距上次认证的最大秒数，非负整数。`0` 要求重新认证。 |
| `display` | 可省略，显式指定时仅支持 `page`。 |

```http
GET /authorize?response_type=code&client_id=rp1&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&scope=openid%20profile&state=EXAMPLE_STATE&nonce=EXAMPLE_NONCE&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256 HTTP/1.1
Host: id.example.org
```

示例中的 challenge 与下文 verifier 来自同一个 PKCE 测试向量。实际登录每次重新生成 verifier，可取 32 个随机字节的无填充 Base64URL 编码。

成功时浏览器收到 303，回调查询参数包含 `code` 和 `state`。已确认回调可信时，授权失败会回传 `error`，可能附 `error_description`。客户端未知、回调不匹配、请求无法唯一解析或不支持的 `response_mode` 会在 OP 返回本地 400 页。回调端拒绝重复参数及同时出现 `code` 和 `error` 的响应。

## 5. 令牌接口

**`POST /token`** 由 RP 后端调用。请求体为 `application/x-www-form-urlencoded`，URL 不带查询参数。客户端通过 `Authorization: Basic ...` 认证。使用 OIDC 库时指定 `client_secret_basic`。自行构造时，分别对 Client ID 和 Client Secret 做表单编码，再以冒号拼接并做标准 Base64 编码。不要在表单中另送 `client_secret`。

| 场景 | 表单字段 |
| --- | --- |
| 授权码换令牌 | `grant_type=authorization_code`、`code`、`redirect_uri`、`code_verifier` 均必填。verifier 为原始 43 至 128 字符值，不是 challenge。授权码有效期 60 秒，仅可使用一次。 |
| 刷新令牌 | `grant_type=refresh_token`、`refresh_token` 必填。`scope` 可省略，指定时须是既有授权的非空子集。 |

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

`expires_in` 为 Access Token 的剩余有效秒数。Access Token 是不透明凭据。ID Token 用于验证本次认证，当前有效期为 5 分钟。Token 接口响应禁止缓存。授权码换码响应总有 ID Token，只有本次授予离线访问才会另返 `refresh_token`。刷新会返回新 Access Token 和新 Refresh Token，RP 应按刷新响应处理，无需依赖刷新响应包含 ID Token。

## 6. 身份校验和 UserInfo

1. 使用 OIDC 库验证 ID Token 的 JWS 签名及算法 RS256，精确匹配可信 `iss`，检查 `aud` 包含本站 Client ID，并校验 `exp`、`iat` 和原请求的 `nonce`。请求了 `max_age` 时，也要核对 `auth_time` 是否满足本次认证要求。时间字段为 Unix 秒。
2. 通过 **`GET /userinfo`** 发送单个 `Authorization: Bearer <Access Token>`。也支持空请求体的 POST。两种方法都不接受查询参数，POST 不能带非空请求体。
3. 比对 UserInfo 的 `sub` 与已验证 ID Token 的 `sub`，匹配后才建立 RP 本地会话。用 **`iss + sub`** 关联本站账号。将 `sub` 作为字符串保存，尤其保留前导零。改名后 `sub` 保持不变。邮箱留在 OP，RP 无法通过此接口取得邮箱、密码、验证码、通行密钥或登录 IP。

```http
GET /userinfo HTTP/1.1
Host: id.example.org
Authorization: Bearer EXAMPLE_ACCESS_TOKEN

HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{"sub":"066001","preferred_username":"alice"}
```

`sub` 始终返回，只有授予 `profile` 时才返回 `preferred_username`。用户名用于展示。已有账号如需与 GinkgoID 绑定，应由已经验证本站身份的用户显式完成。

## 7. 刷新、撤回和退出

通常用短期 Access Token 即可。若确需离线访问，先确认 Discovery 公布相应能力且站点获准请求。在授权请求中追加 `offline_access`，同时传 `prompt=consent`，等待用户单独同意。仅在换码实收 `refresh_token` 后启用刷新。

```text
RP backend                    GinkgoID OP
    |-- POST /token (RT1) ------->|
    |<-- access_token + RT2 ------|
    | Store RT2; retire RT1       |
    |                             |
    |-- GET /userinfo ---------->|
    |<-- 401 after revocation ----|
    | End affected local session |
```

```http
POST /token HTTP/1.1
Host: id.example.org
Authorization: Basic cnAxOnNlY3JldA==
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=EXAMPLE_REFRESH_TOKEN&scope=openid%20profile
```

省略 `scope` 时沿用原授权范围，显式空值会收到 `invalid_scope`。刷新令牌每次的闲置上限为 30 天，同一次离线授权从首次签发起总上限为 90 天。到期后需要用户重新授权。

对同一授权串行刷新，成功后原子替换保存在服务端的 Refresh Token。旧值被再次使用可能触发该次授权派生凭据撤销。换码或刷新超时而结果不明时，引导用户重新发起授权。不要盲目重试同一授权码或旧刷新令牌。用户在线撤回某站点的授权后，旧 Access Token 无法再访问 UserInfo。RP 应在访问受保护资料前复核，按需求设定本地会话的最大复核间隔。

退出本站由 RP 清除本站 Cookie、会话和服务端保存的令牌。退出 GinkgoID 则撤销当前浏览器关联的 OP 会话和派生凭据，其他浏览器仍可用。OP 暂未公布标准 `end_session_endpoint` 或后台登出通知。OP 已签出的 ID Token 无法被撤回。本站会话应按 UserInfo 的失效结果及时结束。

## 8. 错误处理和上线核对

| 错误或现象 | RP 处理 |
| --- | --- |
| OP 本地 400，浏览器未回调 | 核对 Client ID、启用状态、完整回调及授权参数。 |
| 授权回调 `login_required`、`consent_required`、`interaction_required` | 发起一次可交互的顶层授权。不要循环发送 `prompt=none`。 |
| 授权回调 `access_denied` | 结束这次登录，允许用户主动重试。 |
| `/token` 401 `invalid_client` | 核对当前密钥、应用状态及 Basic 认证方式。 |
| `/token` 400 `invalid_grant` | 核对回调地址、PKCE verifier 及授权码有效期。遇到重用或响应不确定时，重新发起授权。 |
| `invalid_request`、`invalid_scope`、`unsupported_grant_type` | 检查编码、重复字段、实际授予的 scope 与 Discovery 公布的 grant。 |
| `/userinfo` 401 或 403 | 查看 `WWW-Authenticate`。按失效或范围不足处理，终止依赖该凭据的本地会话或引导重获权限。 |
| 429、临时网络错误或 5xx | 尊重 `Retry-After`。对查询可以有限重试，换码与刷新按一次性凭据规则处理。 |

接入后核对首次登录、同浏览器再次登录、用户拒绝授权、`state` / `nonce` 不匹配、回调重放、签名公钥轮换和授权撤回。开启离线访问时，另核对用户拒绝离线、刷新后替换令牌以及退出后的行为。RP 日志可记内部请求号和错误类型，避免记录登录回调查询串、Basic 认证头或令牌正文。

协议参考：[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth)、[Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig)、[PKCE（RFC 7636）](https://www.rfc-editor.org/rfc/rfc7636)。
