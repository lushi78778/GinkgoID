# Dockerfile
# 第一阶段安装 Go 依赖并编译，模板、静态文件和数据库结构会随二进制打包。
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY src ./src
COPY docs/internal/docgen ./docs/internal/docgen
COPY docs/embed.go docs/GinkgoID-账号服务协议.md docs/GinkgoID-个人信息处理规则.md docs/GinkgoID-开发者接入指南.md ./docs/
RUN cd docs && go run ./internal/docgen
# SQLite 使用纯 Go driver，构建不需要 CGO。
RUN CGO_ENABLED=0 go build -trimpath -o /out/ginkgoid ./src/cmd/ginkgoid

# 第二阶段只带运行所需的程序和系统文件，由非 root 用户启动服务。
FROM debian:bookworm-slim
RUN install -d -o 10001 -g 10001 -m 0700 /data /privacy-state /run/ginkgoid
# 携带系统根证书，供隐式 TLS SMTP 校验证书链。
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ginkgoid /usr/local/bin/ginkgoid
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ginkgoid"]
CMD ["serve"]
