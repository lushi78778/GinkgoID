# GinkgoID 2.0 RC1 发布前审计

审计起点为 `v2.0.0-beta.3`。本轮逐项复核[改革方案的发布验收矩阵](GinkgoID-2.0-技术改革方案.md#122-必须通过的验收用例)。站点使用 [sso.xray.top](https://sso.xray.top/login)，账号、应用、故障和恢复用例使用隔离数据库及合成测试数据。

## 逐项核对

| 编号 | 本轮验收证据 |
|---|---|
| DB01 | `TestInitAndPlan`、`TestInitRejectsUnrecognizedDatabase`、`TestApplyRejectsIssuerMismatch` 分别覆盖空库、重复初始化和库归属。容器双库演练复核只读根目录及数据卷权限。 |
| DB02 | `TestUpgradeBaselineToIdentity` 对照逐级升级与初装结构。校验和、索引与结构漂移另由迁移测试核对。 |
| DB03 | `TestApplyRefusedWhileInstanceLockHeld` 与 `TestMigrationFailureLeavesRecoverableState` 验证锁互斥和中断状态。普通运行入口检查待迁移版本后停止。 |
| DB04 | SQLite 占用写连接时的读可用性，MySQL 死锁回滚、连接失效及不确定提交分类分开验证。Docker 实际停启 MySQL 后重新取锁。 |
| DB05 | `TestLogicalContractMatchesAcrossEngines`、`TestDualEngine_BinaryKeysAndUnicode` 及事务分类测试覆盖类型、比较、唯一性和行数约定。 |
| AU01 | 注册邮箱并发、占用地址响应、邮箱换绑冲突及浏览器输入纠正分别由注册、邮箱换绑和 Chromium 用例覆盖。 |
| AU02 | `TestMFAFlow` 覆盖首因素、时间格和恢复码消费。Chromium 完成动态码登记、登录和恢复。 |
| AU03 | `TestExternalSignup`、`TestExternalIdentity`、`TestExternalBrowser` 使用上游与邮件替身验证重试、取消和并发。 |
| AU04 | `TestPasswordSessionGuard`、`TestKeepLastPasskey`、`TestAdminRecovery`、`TestLastAdminTransfer` 验证受限会话、最后因素和交接。Chromium 检查两个账号的旧会话失效。 |
| OP01 | `TestGrantLifecycle` 与 `TestProtocol` 覆盖换码绑定、并发、重放撤销和授权到期。 |
| OP02 | `TestGrantLifecycle` 核对刷新后继、单应用撤回与全账号失效的边界。 |
| OP03 | `TestProtocol` 在同意前改变共享策略，核对 `access_denied` 与流程 Cookie 清理。 |
| OP04 | `TestProtocol` 和真实浏览器跨站回归覆盖回调限制、浏览器隔离、客户端内省边界与 RP 发起退出。 |
| AD01 | `TestPortalManagement`、`TestPortalBoundaries` 与 Chromium 覆盖申请改版、重复审批、暂停和一次性密钥领取。 |
| GV01 | `TestClosureBoundary`、`TestRunPrivacyJobs_ClockAndHeadOfLine` 核对注销竞争、失败回滚和跨批次进度。浏览器验证冻结及凭票撤销。 |
| GV02 | `TestExportDelivery`、`TestSlowDownload` 和 Chromium 核对生成审计、资源上限、发送中断及 ZIP、CSV 下载。 |
| GV03 | `TestRecoveryAndRekey` 与 `TestOfflineCommands` 核对恢复隔离、历史账号冻结、新管理员复核与确认备份。新增真实本地 HTTPS 反代回归，验证复核页面可访问、公开端点关闭。 |
| GV04 | `TestRecoveryAndRekey`、`TestSigningRetirement` 与跨站 Chromium 核对混合密钥阻断、续跑、旧快照及公钥重叠。 |
| UI01 | 隔离 Chromium 在 390×844、1280×844 两种视口运行账号、授权与管理流程。公网从新浏览器上下文核对 HTTPS、键盘导航、规则页面与 OIDC 元数据。 |
| OPS01 | 候选版在 LinuxKit 容器复核非 root、断连、恢复和退出。RC1 标签在原生 Ubuntu 上重新通过双库部署、MySQL 断连和 SQLite 慢盘恢复。[RC1 Linux 验收](https://github.com/lushi78778/GinkgoID/actions/runs/49997122791) |
| OPS02 | 真实 Nginx HTTPS 参考配置覆盖九类路径、三种 Accept 和 429 的响应头。 |

## 复审整改

1. 恢复复核入口启动前检查账号 Web、邮件通道与公开功能开关。复核进程始终绑定回环，标准服务继续根据隔离标记拒绝启动。
2. 公开规则页面从登记的 issuer 展示服务地址，按部署者配置展示公开联系人、生效日期和信息处理范围。登录页可直接打开规则，文件版本仍来自各自修订日期。
3. Linux 演练新增上一版到候选版的换件检查。两版顺序使用隔离数据卷。候选版通过补发旧库待设置管理员的票据确认数据连续性，票据不进入日志。
4. 间接依赖 `filippo.io/edwards25519` 更新到 `v1.1.1`。发布前扫描未发现旧版告警对应的函数进入业务调用链，仍采用公告给出的修复版本。[Go 安全公告](https://pkg.go.dev/vuln/GO-2026-4503)

## 复现和边界

### 2026-12-17 实测记录

- 公网 `v2.0.0-beta.3` 在 390×844 和 1280×844 两种 Chromium 视口通过。检查登录、匿名账号页回跳、管理员初始化页、规则正文、健康探针、Discovery、JWKS 和指标隔离。
- RC1 业务代码在真实 Chromium 上完成两个视口的隔离回归。SQLite 全仓通过，MySQL 8.0.46 和 8.4.11 各通过 70 个 MySQL 子用例，其中 4 个使用真实浏览器。最终依赖更新后，SQLite 再跑全仓竞态和两项浏览器用例，两个 MySQL 版本各复测 66 个子用例。
- MySQL 8.0.16 以独立 amd64 容器复核兼容性下界，升级依赖前通过 66 个子用例，升级后复测 5 个重点用例。生产选型仍应核对受维护的小版本。
- RC1 在 LinuxKit 6.12.76 ARM64 运行 SQLite 3.51.3 与 MySQL 8.4.11。全新安装和 beta.3 换版接管均通过，Nginx HTTPS 为 27/27。两次验收使用本地临时镜像。
  - 全新安装镜像 ID 为 `sha256:efff805da64cb96e02a6f3ee2949207e5c35fcb2e96422bba1b38a182b39bcfe`。
  - 换版演练镜像 ID 为 `sha256:fc63e339f49ced7962e672b0ca874c77353183850fc8335caedab9fa919dbaf2`。
- Go 1.26.12 下通过源码格式、文档生成一致性、`go vet` 和 `govulncheck`。复测未发现已知漏洞。

### RC1 标签与现网验收

远端 `main` 和 `v2.0.0-rc.1` 在该轮均指向 `ab42981`。主分支、标签竞态测试、依赖扫描与原生 Ubuntu 验收均通过。慢盘用例测得块写 1523 毫秒，就绪探针返回 503，存活探针继续返回 200。解除延迟后原实例恢复就绪，SQLite 完整性检查通过。[主分支 CI](https://github.com/lushi78778/GinkgoID/actions/runs/49997119580) · [标签 CI](https://github.com/lushi78778/GinkgoID/actions/runs/49997120053) · [Linux 验收](https://github.com/lushi78778/GinkgoID/actions/runs/49997122791)

升级前已将 SQLite 数据目录、配置和容器编排留档并校验。部署沿用结构 13、原实例与密钥，签名公钥一致。升级后公网两种 Chromium 视口均显示 RC1，登录页、匿名回跳、规则页、健康探针及 Discovery、JWKS 正常。正式版准备时再次复核 RC1 健康和备份校验和。[线上登录页](https://sso.xray.top/login)

线上 SMTP 接收了带独立验收编号的测试邮件，收件人确认已收到。同机隔离实例使用合成账号与客户端，通过真实 Chromium 执行注册、密码登录、授权同意和 RP 退出，验证 PKCE 换码、ID Token 签名、UserInfo 和旧访问令牌失效。线上测试信与隔离注册验证码分别记录。隔离实例与临时数据已清理。

### 公网复查

公网检查只读取部署中的页面和协议元数据。保留浏览器的默认 TLS 校验，且用新浏览器上下文分开测试两种视口。

```sh
node test/ops/public-browser.cjs https://sso.xray.top v2.0.0-rc.1
```

浏览器环境和测试数据库配置见[验收手册](验收手册.md)。如部署已更新，将命令中的版本换成该站点的实际发布标签。构建依赖由 [go.mod](../go.mod) 与 [go.sum](../go.sum) 固定，使用 `go list -m all` 复现模块清单。实际第三方上游、实体认证器以及生产账号或数据恢复仍需各自的现场证据。扩大公开使用范围前由运营者核实规则页公开信息。
