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
| `test/` | 测试入口和主站、Demo 的 Go 测试文件 |
| `demo-oidc-rp/` | 独立 Go OIDC 接入示例及 Docker 配置 |
| `deploy/` | Nginx 部署参考配置 |

## 质量检查与构建

修改网页或 Tailwind 样式后，使用 `npm ci` 和 `npm run build:css` 更新 `src/web/static/app.css`。该样式文件由 Go 内嵌，运行和部署时无需 Node.js 或 CDN。

```sh
gofmt -l src test demo
go run ./test -race -count=1
go vet ./...
go -C demo-oidc-rp vet ./...
CGO_ENABLED=0 go build -trimpath -o ginkgoid ./src/cmd/ginkgoid
```

从仓库根目录执行 `go run ./test` 会运行两套测试，参数 `op` 或 `demo` 可只执行其中一套，其后的参数传给 `go test`。在 `test/testdata/` 中按包目录放置 `*_test.go`。测试入口使用 Go 的 `-overlay` 将测试放回对应包执行。

## 部署参考

复制 `.env.example` 为 `.env`，按 [技术文档 §14.3](GinkgoID-技术文档.md#143-启动初始化与恢复) 与 [§18.5](GinkgoID-技术文档.md#185-配置和验收) 准备只读密钥文件后使用 `compose.yaml` 与 `compose.email.yaml` 启动，SQLite 数据库通过独立卷 `/data` 挂载，不入镜像。

邮件发送可在 `.env` 中用 `GINKGOID_SMTP_PROVIDER` 选择 `resend`、`aliyun`（阿里云邮件推送）或 `custom`（默认）。发件人和密码文件的配置见[邮件配置说明](GinkgoID-技术文档.md#185-配置和验收)。

`/terms` 和 `/privacy` 从本目录读取协议正文。公开主体、联系邮箱、正式版本、生效日期、托管和邮件说明从部署环境的 `.env` 读取。确认接收方、数据流向和留存安排后，再填正式版本和日期。实际部署核对稿可以放在本目录的 `*.local.md`，由 Git 和 Docker 排除。

计划使用 Cloudflare 提供分发。实际启用后，在主站 `GINKGOID_PRIVACY_DISTRIBUTION` 和 Demo `OIDC_DEMO_PRIVACY_DISTRIBUTION` 分别填写已核实的地域说明。配置核对见[技术文档 §14.3](GinkgoID-技术文档.md#143-启动初始化与恢复)。

恢复业务快照时保持入口隔离，挂载最新独立处置日志和发号记录，在恢复副本上运行 `maintenance restore-backup`。命令会重放邮箱换绑和注销，并使备份中的会话和其他登录凭据失效。完整流程见[备份、恢复与密钥事件](GinkgoID-技术文档.md#备份恢复与密钥事件)。

需要清空当前应用限流计数时，在运行中的服务执行 `docker compose exec -T ginkgoid /usr/local/bin/ginkgoid maintenance reset-rate-limits`。命令仅清空应用计数。入口 Nginx 可通过更换限流共享区的名称并重载，独立重置入口计数。

对启用了 `limit_req_status 429` 的 Nginx 入口，可用 [deploy/nginx](../deploy/nginx) 中的错误页配置。在 `http` 中加载映射，在 HTTPS `server` 中加载错误页规则，将两个静态文件安装到 `/var/www/ginkgoid-errors/`。反代保持 `proxy_intercept_errors off`，让应用返回自己的重试时间。
