FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY web ./web
COPY examples/oidc-rp ./examples/oidc-rp
WORKDIR /src/examples/oidc-rp
RUN CGO_ENABLED=0 go build -trimpath -o /out/ginkgoid-rp .

FROM debian:bookworm-slim
RUN install -d -o 10001 -g 10001 -m 0700 /data /run/ginkgoid-rp
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ginkgoid-rp /usr/local/bin/ginkgoid-rp
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ginkgoid-rp"]
