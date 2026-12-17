# GinkgoID

> **2.0 beta**　[技术方案](docs/GinkgoID-2.0-技术改革方案.md) · [双库试运行](docs/部署与运维.md#v2-core)。显式选择 SQLite 或 MySQL 8 后进入 2.0 核心服务，默认仅开放探针。试用前请阅读[验收记录](docs/验收手册.md)和[容量限制](docs/beta容量与限制.md)。下方完整 OP 使用说明适用于 1.x，切勿用旧配置或数据卷试装 2.0。

![GinkgoID 银杏标志](src/web/static/logo.png)

GinkgoID 是一个自托管的统一登录服务。用户用一个账号登录多个网站，在账户页管理登录方式、查看授权、下载资料或申请注销。网站通过 OpenID Connect 接入，由自己的服务器校验身份并建立本站会话。

适合有服务端后端、希望共用登录入口的多个网站。GinkgoID 采用 Go 单实例和 SQLite，提供 OpenID Connect 授权码流程。接入网站需要在后端保管密钥、完成验签并管理自己的会话。

[文档导航](docs/README.md) · [接入指南](docs/GinkgoID-开发者接入指南.md) · [部署手册](docs/部署与运维.md) · [变更记录](docs/CHANGELOG.md)

## 选择起点

| 我想做什么 | 第一步 | 详细步骤 |
| --- | --- | --- |
| 使用或找回账号 | 在登录页输入用户名，或选择已绑定的平台 | [账户使用手册](docs/账户使用手册.md) |
| 让网站支持 GinkgoID | 准备 HTTPS 回调地址，在账户页申请开发者资格 | [开发者接入指南](docs/GinkgoID-开发者接入指南.md) |
| 开启 GitHub 或 Gitee 登录 | 分别登记平台应用，配置实例的回调地址 | [第三方登录](docs/第三方登录.md) |
| 处理账号异常或资料请求 | 在管理端核对用户身份、账号策略和授权范围 | [用户管理与数据治理](docs/用户管理与数据治理.md) |
| 维护实例 | 新建实例从下方开始，已有实例先备份 | [升级和回退](docs/部署与运维.md#升级和回退) |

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

准备 Docker Compose、可用的 HTTPS 域名和邮件服务。在仓库根目录创建私有配置。

```sh
umask 077
test -e .env || cp .env.example .env
```

1. 按[配置说明](docs/部署与运维.md#配置文件和密钥)填写 issuer、签名与隐私密钥、发信渠道、代理和公开信息。自助注册和离线授权默认关闭，第三方登录可选。
2. 确认业务库与独立状态卷都会持久化。按[启动与探针](docs/部署与运维.md#启动与探针)校验配置、构建镜像、初始化首位管理员并启动服务。
3. 检查 `/readyz`，从浏览器登录并验证邮箱。再用一个测试网站完成授权、换码和退出。按[验收手册](docs/验收手册.md)核对其余启用的功能。

**已有数据时先备份。** 服务和运维命令打开旧库时都可能触发迁移。保留数据库一致性副本、独立处置日志、发号文件、配置与密钥。恢复前先做[隔离演练](docs/部署与运维.md#隔离恢复演练)。

## 本地开发与验证

使用 [go.mod](go.mod) 指定的 Go 工具链。下面的测试使用隔离数据，无需填写真实平台凭据。

```sh
go test -run 'TestExternalLifecycle|TestRouter_FullOIDCCodeFlowAndRefreshReuse' -count=1 -v ./src/internal/...
make check
```

2.0 技术改革方案见 [GinkgoID 2.0 技术改革方案](docs/GinkgoID-2.0-技术改革方案.md)。2.0 支持通过 `GINKGOID_DB_DRIVER=sqlite|mysql` 选择存储引擎，提供 `init`、`migrate` 和 `doctor` 命令。账号试用站支持邮箱注册与换绑、通行密钥、动态码、第三方登录、恢复通知和管理员交接。alpha.6 增加开发者门户、域名验证、接入审批、客户端管理和账号策略。alpha.7 支持个人数据下载、注销冷静期、账号清单导出、加密逻辑备份、隔离恢复和动态码密钥轮换。使用基础删除保证，旧快照恢复后历史账号被冻结。2.0 OIDC 与开发者门户分别默认关闭，仅供隔离测试。参见[部署与运维](docs/部署与运维.md)和[验收手册](docs/验收手册.md)。1.x 服务入口保持不变。

`make check` 检查格式、公开文档、静态分析和完整竞态测试。包内测试可直接执行 `go test ./...`。改动代码前可从[工程设计](docs/工程设计.md)定位模块，修改页面或文档时参照[维护说明](docs/README.md#维护文档)。

[账号服务协议](docs/GinkgoID-账号服务协议.md) · [个人信息处理规则](docs/GinkgoID-个人信息处理规则.md)
