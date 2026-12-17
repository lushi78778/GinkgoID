# GinkgoID

> **GinkgoID 2.0**　[双库部署](docs/部署与运维.md#v2-deploy) · [升级与回退](docs/部署与运维.md#v2-upgrade) · [发布验收](docs/验收手册.md#v2-release)。部署时可选择 SQLite 或 MySQL 8。已有 1.x 实例需要为 2.0 准备独立配置和空库。

![GinkgoID 银杏标志](src/web/static/logo.png)

GinkgoID 是一个自托管的统一登录服务。用户用一个账号登录多个网站，在账户页管理登录方式、查看授权、下载资料或申请注销。网站通过 OpenID Connect 接入，由自己的服务器校验身份并建立本站会话。

适合有服务端后端、希望共用登录入口的多个网站。GinkgoID 以 Go 单实例运行，提供 OpenID Connect 授权码流程。接入网站需要在后端保管密钥、完成验签并管理自己的会话。

[文档导航](docs/README.md) · [接入指南](docs/GinkgoID-开发者接入指南.md) · [部署手册](docs/部署与运维.md) · [变更记录](docs/CHANGELOG.md)

## 选择起点

| 我想做什么 | 第一步 | 详细步骤 |
| --- | --- | --- |
| 使用或找回账号 | 在登录页输入用户名，或选择已绑定的平台 | [账户使用手册](docs/账户使用手册.md) |
| 让网站支持 GinkgoID | 准备 HTTPS 回调地址，在账户页申请开发者资格 | [开发者接入指南](docs/GinkgoID-开发者接入指南.md) |
| 开启 GitHub 或 Gitee 登录 | 分别登记平台应用，配置实例的回调地址 | [第三方登录](docs/第三方登录.md) |
| 处理账号异常或资料请求 | 在管理端核对用户身份、账号策略和授权范围 | [用户管理与数据治理](docs/用户管理与数据治理.md) |
| 维护实例 | 在同结构版本之间优先演练程序回退 | [2.0 升级与回退](docs/部署与运维.md#v2-upgrade) |

## 一次登录如何完成

假设用户从笔记网站进入。笔记网站是接入方（RP），GinkgoID 是身份提供方（OP）。如果用户选择 GitHub，GinkgoID 同时也是 GitHub 的 OAuth 客户端。

```mermaid
sequenceDiagram
    participant R as 笔记网站
    participant B as 浏览器
    participant G as GinkgoID
    participant U as GitHub 或 Gitee
    R->>B: 保存本站登录事务，跳转到授权地址
    B->>G: 请求登录笔记网站
    opt 选择第三方登录
        G->>B: 跳转至所选平台
        B->>U: 确认平台授权
        U->>B: 返回上游授权码
        B->>G: 访问平台专用回调
        G->>U: 换码并取得稳定身份
    end
    G->>B: 按需完成注册、邮箱验证和站点授权
    B->>R: 访问笔记网站回调，携带本站授权码
    R->>G: 后端换码并读取身份信息
    R->>B: 校验完成后写入笔记网站会话
```

两次回调使用各自的应用凭据和随机参数。上游账号只负责证明用户能登录 GinkgoID。下游网站只使用 GinkgoID 签发的身份，不能拿到 GitHub 或 Gitee 的访问令牌。若改用密码或通行密钥登录同一账号，下游关联不变。

网站用 `iss` 与 `sub` 的组合识别用户。用户名可改，邮箱用于准入，不作为身份声明传给网站。用户退出时会结束当前浏览器配置中历次 GinkgoID 会话。其他设备、第三方平台和接入网站的会话各自管理。

## 首次部署

准备 Docker Compose、可用的 HTTPS 域名和数据库。需要注册或初始化管理员时再准备邮件服务。在独立检出目录创建私有配置。

```sh
umask 077
test -e .env || cp .env.example .env
```

1. 按[2.0 配置说明](docs/部署与运维.md#v2-deploy)填写 issuer，显式设定 `GINKGOID_DB_DRIVER=sqlite` 或 `mysql`，核对卷权限和证书。
2. 构建镜像，对空库执行 `init`、`doctor`。默认仅提供探针。启用 Web 与邮件后按[初始管理员流程](docs/部署与运维.md#20-初始管理员预览)设置首位管理员。
3. 检查公网健康探针和登录页。启用 OIDC 时，登记一个测试客户端，从 RP 完成授权、换码、验签和退出。按[验收手册](docs/验收手册.md#v2-release)复核其余启用功能。

**已有数据时先备份。** 2.0 的结构升级由独占实例锁的 `migrate apply` 执行。日常启动核对结构和站点归属。先在隔离副本演练[升级与恢复](docs/部署与运维.md#v2-upgrade)。

## 本地开发与验证

使用 [go.mod](go.mod) 指定的 Go 工具链。下面的测试使用隔离数据，无需填写真实平台凭据。

```sh
go test -run 'TestExternalLifecycle|TestRouter_FullOIDCCodeFlowAndRefreshReuse' -count=1 -v ./src/internal/...
make check
```

2.0 支持通行密钥、动态码、管理员交接、开发者申请和数据治理。OIDC 与开发者门户分别默认关闭。初次启用时逐项完成现场验收。采用基础删除保证，隔离恢复会冻结历史账号和历史客户端。设计取舍和实测负载见[技术方案](docs/GinkgoID-2.0-技术改革方案.md)及[容量与限制](docs/beta容量与限制.md)。

`make check` 检查格式、公开文档、静态分析和完整竞态测试。包内测试可直接执行 `go test ./...`。改动代码前可从[工程设计](docs/工程设计.md)定位模块，修改页面或文档时参照[维护说明](docs/README.md#维护文档)。

[账号服务协议](docs/GinkgoID-账号服务协议.md) · [个人信息处理规则](docs/GinkgoID-个人信息处理规则.md)
