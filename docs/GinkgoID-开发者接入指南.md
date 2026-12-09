# 开发者接入指南

GinkgoID 提供 OpenID Connect 登录。接入网站（RP）须有能保存客户端密钥的后端。用页面顶部的 Issuer 或 Discovery 地址初始化 OIDC 客户端。

## 1. 申请站点接入

1. 登录并验证邮箱，在[开发者认证](/account/developer)提交个人或组织资料，等待管理员审核。
2. 认证通过后进入[我的接入申请](/account/apps)，填写站点名称、完整域名、负责人、公开联系渠道、备案信息、信息处理地址、隐私规则、接入用途和所需权限。回调须为 HTTPS，每行一条。
3. 保存申请后，在申请指定的 DNS 名称加入 TXT 记录。例如域名为 `app.example.org`，核验名称为 `_ginkgoid-verify.app.example.org`。使用申请页给出的专属值并点击「验证 DNS」。核验通过自动批准。
4. 启用应用并保存一次性显示的 Client Secret。Client ID 和密钥供 RP 后端使用。密钥存入服务端环境变量或只读密钥文件。

每份申请对应一个精确域名。根域和各子域分别申请。注册回调与授权、换码时传入的地址须逐字符相同，含路径、端口和查询参数。开发者后续只可修改回调路径。换域名需要重新申请。

## 2. 实现登录

| 参数 | 设置 |
| --- | --- |
| 授权流程 | Authorization Code Flow，`response_type=code` |
| PKCE | `S256`。每次登录重新生成 `code_verifier`，把计算出的 `code_challenge` 放进授权请求。 |
| RP 客户端认证 | 后端通过 HTTP Basic（`client_secret_basic`）向 Token 端点认证。 |
| 范围 | `openid` 获取账号标识和认证时间。需用户名时申请并请求 `openid profile`。 |
| 账号主键 | 用验证后的 `iss + sub`。将 `sub` 按字符串保存，保留前导零。 |

1. 在 RP 保存本次 `state`、`nonce` 和 verifier。浏览器顶层跳转到 Discovery 指定的 `authorization_endpoint`，传入 Client ID、回调、scope 和上述校验参数。也支持顶层表单 POST。
2. 回调验证 `state`，处理授权错误。收到授权码后，后端向 `token_endpoint` 提交 `grant_type=authorization_code`、`code`、相同的 `redirect_uri` 及原 verifier。
3. 用 Discovery 的 JWKS 验证 ID Token 的 RS256 签名，以及 issuer、audience、有效期和 nonce。调用 UserInfo 时使用 Bearer Access Token，确认返回的 `sub` 与 ID Token 一致，再建立本站会话。

同一浏览器已有有效 GinkgoID 会话时，可以在接入站点间复用登录。每个站点首次请求的权限分别由用户确认。邮箱、密码和登录来源 IP 留在 GinkgoID。离线刷新仅在 Discovery 公布、站点可请求且用户明确允许时可用。

## 3. 处理撤回和排查

| 情况 | 处理 |
| --- | --- |
| 回调被拒绝 | 核对当前 Client ID 对应的完整回调及客户端启用状态。 |
| `invalid_client` | 核对 Client ID、当前密钥以及后端是否使用 HTTP Basic。 |
| `invalid_grant` | 核对码是否已用或过期、回调是否一致、是否使用了同一次请求的 verifier。必要时由用户重新发起授权。 |
| UserInfo 返回 401 或 403 | 结束本站使用这份凭据的会话，并引导用户重新发起登录或授权。 |
| HTTP 429 | 读取 `Retry-After` 并按提示重试。 |

用户在 GinkgoID 撤回站点授权后，旧 Access Token 不能再访问 UserInfo。RP 应在读取受保护数据前复核，按失效结果结束本地会话。退出 RP 和退出 GinkgoID 是不同入口，退出一处的效果取决于该次操作的范围。

协议参考见 [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth) 和 [Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig)。
