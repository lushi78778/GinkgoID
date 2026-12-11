# GinkgoID 接入 Demo

这个独立 Go 进程作为 OIDC 接入方（RP），与主站共用 Tailwind 样式。首页只提供登录入口，登录后可退出本站并再次登录以体验会话复用。登录后展示 UserInfo 返回的用户名、经 ID Token 验证的账号标识（`iss` 和 `sub`），以及认证时间。

Demo 使用自己的 SQLite WAL 数据库，以 `iss + sub` 关联本站账户。SQLite 保存短期的授权流程和本站会话，浏览器凭据只保存摘要。授权码和 ID Token 在验证后丢弃。Access Token 用接入密钥派生的 AES-GCM 密钥加密并绑定到本站会话。每次访问账号页前向 OP 查询 UserInfo，活动的账号页默认每 15 秒复核并在限流或上游异常时自动指数退避。授权撤回、RP 暂停或删除后，OP 拒绝旧令牌，Demo 随即清除本地会话。令牌自然到期时尝试静默续接，只有会话及授权继续有效时才续期。

## 登记接入方

1. 确认 GinkgoID 已通过 HTTPS 提供 Discovery，管理员已经完成邮箱验证。
2. 在管理页登记一个 Demo 接入方，回调地址填 `https://rp.localhost:8443/callback`。如果配置了全局 `GINKGOID_RP_REDIRECT_HOSTS`，追加 `rp.localhost`，保留原有主机名。
3. 保存生成的 Client ID 和一次性展示的 Client Secret。准备一个可完成 GinkgoID 邮箱验证的测试账号。

## 本机启动

在运行浏览器的同一台电脑上安装 Go 1.26 和 mkcert。在仓库根目录下进入 `demo-oidc-rp/` 后创建本机证书。

```sh
mkdir -p -m 700 secrets
mkcert -install
mkcert -cert-file secrets/rp.localhost.pem -key-file secrets/rp.localhost-key.pem rp.localhost
```

将 Client Secret 写入 `secrets/client-secret`，文件权限设为 `0600`。`secrets/` 已被 Git 忽略。然后启动 Demo。

```sh
OIDC_DEMO_ISSUER=https://id.example.org OIDC_DEMO_CLIENT_ID='<Client ID>' go run ./src
```

将 `OIDC_DEMO_ISSUER` 换成实际登录域名。用同一台电脑的浏览器访问 [本地 Demo](https://rp.localhost:8443)，点击登录，完成身份认证和授权后会跳回本机。若系统或浏览器无法解析 `rp.localhost`，在本机 hosts 文件添加 `127.0.0.1 rp.localhost`。如果设置 `OIDC_DEMO_TLS_PORT` 改端口，登记的回调地址也须同步修改。

GinkgoID 通过浏览器重定向完成回调。Demo 只监听 `127.0.0.1`，用现有出网连接读取 Discovery 和 UserInfo、交换授权码。

直接运行二进制时还可用 `OIDC_DEMO_CLIENT_SECRET_FILE`、`OIDC_DEMO_TLS_CERT_FILE`、`OIDC_DEMO_TLS_KEY_FILE`、`OIDC_DEMO_DB_PATH` 指定文件路径。由反向代理提供 HTTPS 时，配对设置 `OIDC_DEMO_LISTEN_ADDR` 和 `OIDC_DEMO_PUBLIC_URL`。旧的命令行参数仍可用，显式传入时优先于环境变量。

## Docker 和 Nginx

1. 在 GinkgoID 管理端登记 Demo，精确回调为 `https://demo.example.org/callback`。如果操作方配置了回调主机清单，须将 Demo 主机加入清单。
2. 将 `demo-oidc-rp/.env.example` 复制为同目录下的 `.env`，填写 `OIDC_DEMO_ISSUER`、`OIDC_DEMO_PUBLIC_URL` 和 `OIDC_DEMO_CLIENT_ID`。将 Client Secret 保存到 `demo-oidc-rp/secrets/client-secret`，或通过 `OIDC_DEMO_SECRET_PATH` 指定其他只读文件。文件须允许容器用户 UID 10001 读取。
3. 在仓库根目录执行 `npm ci` 与 `npm run build:css`，更新 Demo 与主站共用的内嵌样式。然后在 `demo-oidc-rp/` 目录运行 `docker compose up -d --build`。SQLite 存放在独立的 `demo-data` 卷。
4. 将 Demo HTTPS 域名反向代理到宿主机的 `127.0.0.1:8081`。Nginx 要传递原始 Host，并为 Demo 使用自己的证书与访问日志。日志仅记录路径和状态，授权回调的查询参数无需记入日志。容器使用配置的 issuer 访问 GinkgoID，须能完成 DNS 和 TLS 校验。

通过浏览器打开 Demo，按页面引导登录并授权。点击「退出 Demo」，再次访问登录入口时可体验复用有效的 GinkgoID 会话。

Demo 登录入口链接到本站 `/terms`。[协议正文](RP-Demo-服务协议.md)与网页共用内容。部署时可通过 `OIDC_DEMO_OPERATOR`、`OIDC_DEMO_CONTACT_EMAIL`、`OIDC_DEMO_TERMS_VERSION` 配置公开资料。启用 Cloudflare 后，通过 `OIDC_DEMO_PRIVACY_DISTRIBUTION` 填写分发地域说明。Compose 沿用项目名 `oidc-rp` 和原有的数据卷。

未登录用户通过首页表单向 Demo 同源 `POST /login` 发起授权。普通登录和静默续期分别保留 48 和 16 个待办槽位。普通登录满额时淘汰最早过期的普通待办，续期槽位仍可用。同一会话的新续期替换其旧待办。公开入口可按可信来源对 `/login` 限速，以减少高负载下正常待办被淘汰。

## 公开演示账号

如需在未登录首页展示演示账号，将已在 GinkgoID 开通、验证邮箱的普通演示账号填入 Demo 自己的 `.env`，配置 `OIDC_DEMO_PUBLIC_USERNAME` 与 `OIDC_DEMO_PUBLIC_PASSWORD`。两项都留空时隐藏该区域。页面会明文公开这两个值，只填写专门用于演示的账号。设置展示值不会创建或修改 OP 账号。

## 本地检查

从仓库根目录执行（或在 `demo-oidc-rp/` 目录下直接运行 `go run ./test -race`）：

```sh
go run ./test demo -race
go -C demo-oidc-rp vet ./...
```
