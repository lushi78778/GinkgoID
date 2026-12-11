package main

import (
	"errors"
	"flag"
	"strconv"
	"strings"
)

// demoConfig 集中管理接入信息、监听和公开说明。命令行选项沿用旧名称。
type demoPublicAccount struct {
	Username string
	Password string
}

type demoConfig struct {
	Issuer, ClientID, SecretFile string
	PublicURL, Listen, DBPath    string
	CertFile, KeyFile            string
	Port                         int
	Terms                        demoTermsInfo
	PublicAccount                demoPublicAccount
}

func loadDemoConfig(flags *flag.FlagSet, args []string, lookup func(string) (string, bool)) (demoConfig, error) {
	env := func(key, fallback string) string {
		if value, ok := lookup(key); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
		return fallback
	}
	var cfg demoConfig
	var port string
	flags.StringVar(&cfg.Issuer, "issuer", env("OIDC_DEMO_ISSUER", ""), "GinkgoID 的 HTTPS issuer")
	flags.StringVar(&cfg.ClientID, "client-id", env("OIDC_DEMO_CLIENT_ID", ""), "GinkgoID 生成的 Client ID")
	flags.StringVar(&cfg.SecretFile, "client-secret-file", env("OIDC_DEMO_CLIENT_SECRET_FILE", "secrets/client-secret"), "Client Secret 文件路径")
	flags.StringVar(&cfg.CertFile, "cert", env("OIDC_DEMO_TLS_CERT_FILE", "secrets/rp.localhost.pem"), "本机 HTTPS 证书路径")
	flags.StringVar(&cfg.KeyFile, "key", env("OIDC_DEMO_TLS_KEY_FILE", "secrets/rp.localhost-key.pem"), "本机 HTTPS 私钥路径")
	flags.StringVar(&port, "port", env("OIDC_DEMO_TLS_PORT", "8443"), "本机 HTTPS 端口")
	flags.StringVar(&cfg.PublicURL, "public-url", env("OIDC_DEMO_PUBLIC_URL", ""), "反向代理的公网 HTTPS 地址")
	flags.StringVar(&cfg.Listen, "listen", env("OIDC_DEMO_LISTEN_ADDR", ""), "反向代理后的 HTTP 监听地址")
	flags.StringVar(&cfg.DBPath, "db", env("OIDC_DEMO_DB_PATH", "data/demo.db"), "SQLite 数据库文件")
	if err := flags.Parse(args); err != nil {
		return demoConfig{}, err
	}

	parsedPort, err := strconv.Atoi(port)
	if err != nil || parsedPort < 1 || parsedPort > 65535 {
		return demoConfig{}, errors.New("本机 HTTPS 端口必须是 1 至 65535 的整数")
	}
	cfg.Port = parsedPort
	cfg.Terms = demoTermsInfo{
		Operator:     env("OIDC_DEMO_OPERATOR", ""),
		Contact:      env("OIDC_DEMO_CONTACT_EMAIL", ""),
		Version:      env("OIDC_DEMO_TERMS_VERSION", "local-draft"),
		Distribution: env("OIDC_DEMO_PRIVACY_DISTRIBUTION", ""),
	}
	cfg.PublicAccount = demoPublicAccount{
		Username: env("OIDC_DEMO_PUBLIC_USERNAME", ""),
		Password: env("OIDC_DEMO_PUBLIC_PASSWORD", ""),
	}
	if (cfg.PublicAccount.Username == "") != (cfg.PublicAccount.Password == "") {
		return demoConfig{}, errors.New("演示账号和公开密码须一起设置")
	}
	return cfg, nil
}
