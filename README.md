# GinkgoID

GinkgoID 是面向少量服务器端站点的 OpenID Connect 统一登录服务，采用单实例 Go + SQLite WAL 架构。

账号须验证邮箱后才能正式使用。用户可在账户页改用尚未被占用的用户名，接入站点继续用 `iss + sub` 识别账号。主动退出会撤销当前浏览器中历次 GinkgoID 会话及其派生凭据。

- [技术文档](GinkgoID-技术文档.md)
- [账号服务协议发布草稿](GinkgoID-账号服务协议.md)
- [个人信息处理规则发布草稿](GinkgoID-个人信息处理规则.md)
- [变更日志](CHANGELOG.md)

首期接入范围为预登记的服务端站点，使用顶层 GET 发起 Authorization Code Flow，采用 PKCE S256 和 `client_secret_basic`。授权端点的 POST 支持和完整 OIDC 兼容性有独立验收项。

## 质量检查与构建

```sh
gofmt -l cmd internal web
go vet ./...
go test -race -count=1 ./...
CGO_ENABLED=0 go build -trimpath -o ginkgoid ./cmd/ginkgoid
```

## 部署参考

复制 `.env.example` 为 `.env`，按 [技术文档 §14.3](GinkgoID-技术文档.md#143-启动初始化与恢复) 与 [§18.5](GinkgoID-技术文档.md#185-配置和验收) 准备只读密钥文件后使用 `compose.yaml` 与 `compose.email.yaml` 启动，SQLite 数据库通过独立卷 `/data` 挂载，不入镜像。
