# GinkgoID

GinkgoID 是面向少量服务器端站点的 OpenID Connect 统一登录服务，采用单实例 Go + SQLite WAL 架构。

账号须验证邮箱后才能正式使用。用户可在账户页改用尚未被占用的用户名，接入站点继续用 `iss + sub` 识别账号。主动退出会撤销当前浏览器中历次 GinkgoID 会话及其派生凭据。

- [技术文档](GinkgoID-技术文档.md)
- [账号服务协议发布草稿](GinkgoID-账号服务协议.md)
- [个人信息处理规则发布草稿](GinkgoID-个人信息处理规则.md)
- [变更日志](CHANGELOG.md)

首期接入范围为预登记的服务端站点，使用顶层 GET 或表单 POST 发起 Authorization Code Flow，采用 PKCE S256 和 `client_secret_basic`。

## 注册与站点接入申请

启用 `GINKGOID_ALLOW_REGISTRATION` 后，普通用户通过邮箱验证码完成注册。用户名和已验证邮箱各自全局唯一，仅大小写不同的写法视为同一个用户名或邮箱。

1. 登录后从「我的账户」进入「我的接入申请」，提交完整域名、网站名称、负责人、两类备案号、信息处理地址、公开联系渠道、隐私规则、回调地址、用途和权限范围。每份申请仅对应一个精确域名，子域名单独申请，回调地址必须使用该申请域名。
2. 添加申请页给出的 DNS TXT，再点击「验证 DNS」。通过后页面显示「提交审核」，用户提交才进入管理员队列。
3. 管理员在 RP 管理后台审核备案和申请资料。申请获批后，申请人确认当前密码，在申请页启用客户端并领取一次性凭据。启用后可轮换密钥或停用应用。

仓库提供 [Go 统一登录体验站](examples/oidc-rp/README.md)。体验站共用前端样式，通过独立 SQLite 数据库保存本站账户，支持本机运行和 Docker 部署。

## 质量检查与构建

修改网页或 Tailwind 样式后，使用 `npm ci` 和 `npm run build:css` 更新 `web/static/app.css`。该样式文件由 Go 内嵌，运行和部署时无需 Node.js 或 CDN。

```sh
gofmt -l cmd internal web
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -o ginkgoid ./cmd/ginkgoid
```

## 部署参考

复制 `.env.example` 为 `.env`，按 [技术文档 §14.3](GinkgoID-技术文档.md#143-启动初始化与恢复) 与 [§18.5](GinkgoID-技术文档.md#185-配置和验收) 准备只读密钥文件后使用 `compose.yaml` 与 `compose.email.yaml` 启动，SQLite 数据库通过独立卷 `/data` 挂载，不入镜像。

邮件发送可在 `.env` 中用 `GINKGOID_SMTP_PROVIDER` 选择 `resend`、`aliyun`（阿里云邮件推送）或 `custom`（默认）。发件人和密码文件的配置见[邮件配置说明](GinkgoID-技术文档.md#185-配置和验收)。

恢复业务快照时保持入口隔离，挂载最新独立处置日志和发号记录，在恢复副本上运行 `maintenance restore-backup`。命令会重放邮箱换绑和注销，并使备份中的会话和其他登录凭据失效。完整流程见[备份、恢复与密钥事件](GinkgoID-技术文档.md#备份恢复与密钥事件)。
