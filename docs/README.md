# GinkgoID

GinkgoID 是面向少量服务器端站点的 OpenID Connect 统一登录服务，采用单实例 Go + SQLite WAL 架构。

账号须验证邮箱后才能正式使用。用户可在账户页改用尚未被占用的用户名，接入站点继续用 `iss + sub` 识别账号。主动退出会撤销当前浏览器中历次 GinkgoID 会话及其派生凭据。

- [技术文档](GinkgoID-技术文档.md)
- [开发者接入指南](GinkgoID-开发者接入指南.md)
- [账号服务协议](GinkgoID-账号服务协议.md)
- [个人信息处理规则](GinkgoID-个人信息处理规则.md)
- [OP 账户与第三方登录设计](GinkgoID-OP账户与第三方登录设计.md)
- [RP Demo 接入教程](RP-Demo.md)
- [RP Demo 服务协议](RP-Demo-服务协议.md)
- [变更日志](CHANGELOG.md)

首期接入范围为预登记的服务端站点，使用顶层 GET 或表单 POST 发起 Authorization Code Flow，采用 PKCE S256 和 `client_secret_basic`。

## 账号安全与恢复

在「我的账户 → 修改密码」输入当前密码和新密码。保存后该账号在所有设备上的会话和派生授权凭据失效，用户可使用新密码或已设置的登录方式重新认证。

先输入用户名，再选择密码、动态验证码或通行密钥。登录后可在「我的账户 → 登录方式」验证当前密码并添加所需方式。动态验证码可扫码或手输密钥，再用当前 6 位验证码确认。添加通行密钥先确认密码，再点击「在设备上创建通行密钥」完成设备验证。启用动态验证码或通行密钥后，可直接使用对应方式登录。邮箱验证仍是账号的准入条件。

可在同一页面生成恢复码并离线保存。忘记密码时，输入用户名后选择「使用恢复码重置密码」。重置会结束该账号的全部会话，并清除已添加的动态验证码、通行密钥及其余恢复码。恢复后可以重新添加。未保存恢复码且忘记密码时，使用账号服务页提供的联系渠道。

### 公开演示账号

运维可将现有普通账号标为演示账号：

```sh
docker compose exec -T ginkgoid ginkgoid user set-type --username demo --type demo
```

演示账号不能修改用户名、修改密码或使用密码恢复码，可以像普通账号一样管理邮箱、动态验证码、通行密钥和站点授权。确需轮换演示密码时，先由运维用 `--type user` 切回普通账号，执行密码重置后再恢复演示类型。若从设置类型之前的快照恢复，也须在开放流量前重新标记。OP 首页的「体验统一登录」链接由 `GINKGOID_DEMO_URL` 指定，留空时隐藏。

## 注册与站点接入申请

启用 `GINKGOID_ALLOW_REGISTRATION` 后，普通用户通过邮箱验证码完成注册。用户名和已验证邮箱各自全局唯一，仅大小写不同的写法视为同一个用户名或邮箱。

1. 普通账号先在「我的接入申请」提交开发者认证。可选个人或组织，填写名称、联系人、接入用途和选填主页，联系邮箱沿用账号已验证邮箱。管理员在「开发者审核」通过后，申请人才可创建和管理自己的 RP。
2. 填写完整域名、名称、负责人、备案与信息处理资料、公开联系渠道、HTTPS 回调和授权范围。每份申请对应一个精确域名，子域名单独申请。添加页面提供的 DNS TXT 后点击「验证 DNS」，通过即自动批准。
3. 申请人启用客户端并领取一次性凭据。可修改本站回调的路径，协议、域名、端口和查询参数沿用登记值。申请人可暂停、恢复自己暂停的应用或删除自己的应用；管理员可暂停、恢复和删除所有 RP。暂停或删除立即撤销该 RP 的授权。恢复后用户需重新授权。

仓库提供 [Go 统一登录体验站](RP-Demo.md)。体验站共用前端样式，通过独立 SQLite 数据库保存本站账户，支持本机运行和 Docker 部署。

## 项目目录

| 路径 | 内容 |
|---|---|
| `src/` | 主站 Go 源码、数据库迁移、网页模板与静态资源 |
| `test/` | 主站测试入口与测试文件（并可联动执行 Demo 测试） |
| `demo-oidc-rp/` | 独立 Go OIDC 接入示例（遵循独立的 `src/`、`test/` 目录规范及 Docker 配置） |
| `deploy/` | Nginx 部署参考配置 |

## 质量检查与构建

修改网页或 Tailwind 样式后，使用 `npm ci` 和 `npm run build:css` 更新 `src/web/static/app.css`。该样式文件由 Go 内嵌，运行和部署时无需 Node.js 或 CDN。

```sh
gofmt -l src docs test demo-oidc-rp
go run ./test -race -count=1
go vet ./...
go -C demo-oidc-rp vet ./...
CGO_ENABLED=0 go build -trimpath -o ginkgoid ./src/cmd/ginkgoid
```

从仓库根目录执行 `go run ./test` 会运行两套测试，参数 `op` 或 `demo` 可只执行其中一套，其后的参数传给 `go test`。在 `test/testdata/` 中按包目录放置 `*_test.go`。测试入口使用 Go 的 `-overlay` 将测试放回对应包执行。

## 部署参考

OP 使用仓库根目录的 [`.env.example`](../.env.example)，Demo 使用 [`demo-oidc-rp/.env.example`](../demo-oidc-rp/.env.example)。在各自目录将示例复制成 `.env` 后填写实际配置。密钥各自保存在 Git 忽略的只读文件中。部署前按[技术文档](GinkgoID-技术文档.md#143-启动初始化与恢复)准备 OP 密钥，并按 [Demo 接入说明](RP-Demo.md#docker-和-nginx)准备 Client Secret。

从仓库根目录启动所需服务：

```sh
docker compose up -d --build
(cd demo-oidc-rp && docker compose up -d --build)
```

OP 默认使用宿主机回环端口 8080，Demo 默认 8081。在各自的 `.env` 用 `GINKGOID_HOST_PORT` 或 `OIDC_DEMO_HOST_PORT` 修改。旧的 OP `-f compose.yaml -f compose.email.yaml` 命令仍可用。

邮件发送可在 `.env` 中用 `GINKGOID_SMTP_PROVIDER` 选择 `resend`、`aliyun`（阿里云邮件推送）或 `custom`（默认）。发件人和密码文件的配置见[邮件配置说明](GinkgoID-技术文档.md#185-配置和验收)。

`/terms` 和 `/privacy` 从本目录读取协议正文。公开主体、联系邮箱、正式版本、生效日期、托管和邮件说明从部署环境的 `.env` 读取。确认接收方、数据流向和留存安排后，再填正式版本和日期。实际部署核对稿可以放在本目录的 `*.local.md`，由 Git 和 Docker 排除。

计划使用 Cloudflare 提供分发。实际启用后，在主站 `GINKGOID_PRIVACY_DISTRIBUTION` 和 Demo `OIDC_DEMO_PRIVACY_DISTRIBUTION` 分别填写已核实的地域说明。配置核对见[技术文档 §14.3](GinkgoID-技术文档.md#143-启动初始化与恢复)。

恢复业务快照时保持入口隔离，挂载最新独立处置日志和发号记录，在恢复副本上运行 `maintenance restore-backup`。命令会重放邮箱换绑和注销，并使备份中的会话和其他登录凭据失效。完整流程见[备份、恢复与密钥事件](GinkgoID-技术文档.md#备份恢复与密钥事件)。

需要清空当前应用限流计数时，在运行中的服务执行 `docker compose exec -T ginkgoid /usr/local/bin/ginkgoid maintenance reset-rate-limits`。命令仅清空应用计数。入口 Nginx 可通过更换限流共享区的名称并重载，独立重置入口计数。

对启用了 `limit_req_status 429` 的 Nginx 入口，可用 [deploy/nginx](../deploy/nginx) 中的错误页配置。在 `http` 中加载映射，在 HTTPS `server` 中加载错误页规则，将两个静态文件安装到 `/var/www/ginkgoid-errors/`。反代保持 `proxy_intercept_errors off`，让应用返回自己的重试时间。
