FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY docs/embed.go docs/GinkgoID-账号服务协议.md docs/GinkgoID-个人信息处理规则.md docs/RP-Demo-服务协议.md docs/GinkgoID-开发者接入指南.md ./docs/
COPY src/web ./src/web
WORKDIR /src/demo-oidc-rp
COPY demo-oidc-rp/go.mod demo-oidc-rp/go.sum demo-oidc-rp/*.go ./
COPY demo-oidc-rp/static ./static
COPY demo-oidc-rp/templates ./templates
RUN CGO_ENABLED=0 go build -trimpath -o /out/ginkgoid-rp .

FROM debian:bookworm-slim
RUN install -d -o 10001 -g 10001 -m 0700 /data /run/ginkgoid-rp
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ginkgoid-rp /usr/local/bin/ginkgoid-rp
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ginkgoid-rp"]
