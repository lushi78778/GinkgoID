# GinkgoID 本地接入 Demo

这个独立 Go 程序作为 OIDC 接入方（RP）。认证后，它展示 UserInfo 返回的用户名、经 ID Token 验证的账号标识（`iss` 和 `sub`），以及认证时间。页面只展示这些字段，邮箱验证由 GinkgoID 处理。

## 登记接入方

1. 确认 GinkgoID 已通过 HTTPS 提供 Discovery，管理员已经完成邮箱验证。
2. 在管理页登记一个 Demo 接入方，回调地址填 `https://rp.localhost:8443/callback`。如果配置了全局 `GINKGOID_RP_REDIRECT_HOSTS`，追加 `rp.localhost`，保留原有主机名。
3. 保存生成的 Client ID 和一次性展示的 Client Secret。准备一个可完成 GinkgoID 邮箱验证的测试账号。

## 本机启动

在运行浏览器的同一台电脑上安装 Go 1.26 和 mkcert。进入本目录后创建本机证书。

```sh
mkdir -p -m 700 secrets
mkcert -install
mkcert -cert-file secrets/rp.localhost.pem -key-file secrets/rp.localhost-key.pem rp.localhost
```

将 Client Secret 写入 `secrets/client-secret`，文件权限设为 `0600`。`secrets/` 已被 Git 忽略。然后启动 Demo。

```sh
go run . -issuer https://id.example.org -client-id '<Client ID>'
```

将 `-issuer` 换成实际登录域名。用同一台电脑的浏览器访问 [本地 Demo](https://rp.localhost:8443)，点击登录，完成身份认证和授权后会跳回本机。若系统或浏览器无法解析 `rp.localhost`，在本机 hosts 文件添加 `127.0.0.1 rp.localhost`。如果使用 `-port` 改端口，登记的回调地址也须同步修改。

GinkgoID 通过浏览器重定向完成回调。Demo 只监听 `127.0.0.1`，用现有出网连接读取 Discovery 和 UserInfo、交换授权码。

## 本地检查

```sh
go test -race ./...
go vet ./...
```
