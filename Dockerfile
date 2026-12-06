# Dockerfile
FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web ./web
# SQLite 使用纯 Go driver，构建不需要 CGO。
RUN CGO_ENABLED=0 go build -trimpath -o /out/ginkgoid ./cmd/ginkgoid

FROM debian:bookworm-slim
RUN install -d -o 10001 -g 10001 -m 0700 /data /privacy-state /run/ginkgoid
# 携带系统根证书，供隐式 TLS SMTP 校验证书链。
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ginkgoid /usr/local/bin/ginkgoid
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ginkgoid"]
CMD ["serve"]
