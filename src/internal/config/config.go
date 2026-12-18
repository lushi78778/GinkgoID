package config

// 把环境配置转换成应用内可用的类型，在启动处拦截无效组合。
// 配置同时决定网络边界。外部地址、可信代理和回调主机各有用途，请求头不能自行赋予代理信任。

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/model"
)

// EmailMode 表示邮箱准入校验策略。
type EmailMode string

const (
	// EmailModeVerified 要求所有账户完成邮箱验证，但不附加全局域限制。
	EmailModeVerified EmailMode = "verified"
	// EmailModeAllowedDomains 要求已验证邮箱域名位于全局允许清单内。
	EmailModeAllowedDomains EmailMode = "allowed_domains"
)

// PrivacyKeyRing 表示版本化隐私 HMAC 密钥环。
type PrivacyKeyRing struct {
	Active string
	Keys   map[string][]byte
}

// ExternalClient 为可选第三方登录应用配置。
type ExternalClient struct{ ID, Secret string }

// Config 保存经校验的 GinkgoID 运行时与 CLI 配置。
type Config struct {
	PortalEnabled        bool
	External             map[string]ExternalClient
	DemoURL              string
	Issuer               string
	ICPRecordNumber      string
	PSBRecordNumber      string
	TermsVersion         string
	PrivacyPolicyVersion string
	OIDCAuthRevision     int64
	PrivacyController    string
	PrivacyContactEmail  string
	LegalEffectiveDate   string
	PrivacyStorage       string
	PrivacyMailDelivery  string
	PrivacyDistribution  string
	PrivacyKeys          PrivacyKeyRing
	PrivacyJournalPath   string
	ListenAddr           string
	DBPath               string
	SigningKeyPEM        []byte
	JWKSExtraPEMs        [][]byte
	TrustedProxyCIDRs    []netip.Prefix
	AllowRegistration    bool
	EnableOfflineAccess  bool
	BcryptCost           int
	BcryptMaxConcurrency int
	RegisterLimit        int
	RegisterWindowSec    int64
	LoginLimit           int
	LoginWindowSec       int64
	LogLevel             slog.Level
	EmailMode            EmailMode
	AllowedEmailDomains  []string
	RPRedirectHosts      []string
	SMTPProvider         string
	SMTPAddr             string
	SMTPUser             string
	SMTPFrom             string
	SMTPPassword         string
	SMTPResendAddr       string
	SMTPResendFrom       string
	SMTPResendPassword   string
	MailDailyLimit       int
	AliyunMailDailyLimit int
	AliyunMailTotalLimit int
	EmailHMACKey         []byte
}

// Load 从配置查找函数加载并校验配置。requireServe 为 true 时额外要求签名及邮件配置。
func Load(lookup func(string) (string, bool), requireServe bool) (Config, error) {
	get := func(key, def string) string {
		if v, ok := lookup(key); ok {
			return v
		}
		return def
	}

	cfg := Config{
		Issuer:               get("GINKGOID_ISSUER", ""),
		DemoURL:              strings.TrimSpace(get("GINKGOID_DEMO_URL", "")),
		ICPRecordNumber:      get("GINKGOID_ICP_RECORD_NUMBER", ""),
		PSBRecordNumber:      get("GINKGOID_PSB_RECORD_NUMBER", ""),
		TermsVersion:         termsRevision,
		PrivacyPolicyVersion: privacyRevision,
		PrivacyController:    strings.TrimSpace(get("GINKGOID_PRIVACY_CONTROLLER_NAME", "")),
		PrivacyContactEmail:  strings.TrimSpace(get("GINKGOID_PRIVACY_CONTACT_EMAIL", "")),
		LegalEffectiveDate:   strings.TrimSpace(get("GINKGOID_LEGAL_EFFECTIVE_DATE", "")),
		PrivacyStorage:       strings.TrimSpace(get("GINKGOID_PRIVACY_STORAGE", "")),
		PrivacyMailDelivery:  strings.TrimSpace(get("GINKGOID_PRIVACY_MAIL_DELIVERY", "")),
		PrivacyDistribution:  strings.TrimSpace(get("GINKGOID_PRIVACY_DISTRIBUTION", "")),
		PrivacyJournalPath:   get("GINKGOID_PRIVACY_JOURNAL_PATH", "/privacy-state/actions.log"),
		ListenAddr:           get("GINKGOID_LISTEN_ADDR", ":8080"),
		DBPath:               get("GINKGOID_DB_PATH", "/data/ginkgoid.db"),
		SMTPProvider:         get("GINKGOID_SMTP_PROVIDER", "custom"),
		SMTPAddr:             get("GINKGOID_SMTP_ADDR", ""),
		SMTPUser:             get("GINKGOID_SMTP_USER", ""),
		SMTPFrom:             get("GINKGOID_SMTP_FROM", ""),
	}

	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return Config{}, errors.New("监听地址不能为空")
	}
	if cfg.Issuer != "" || requireServe {
		if err := ValidateIssuer(cfg.Issuer); err != nil {
			return Config{}, fmt.Errorf("GINKGOID_ISSUER: %w", err)
		}
	}
	if cfg.DemoURL != "" {
		if err := ValidateIssuer(strings.TrimSuffix(cfg.DemoURL, "/")); err != nil {
			return Config{}, fmt.Errorf("GINKGOID_DEMO_URL: %w", err)
		}
	}

	if cfg.LegalEffectiveDate != "" {
		if _, err := time.Parse(time.DateOnly, cfg.LegalEffectiveDate); err != nil {
			return Config{}, errors.New("GINKGOID_LEGAL_EFFECTIVE_DATE 必须使用 YYYY-MM-DD 格式")
		}
	}
	if !filepath.IsAbs(cfg.DBPath) {
		return Config{}, errors.New("GINKGOID_DB_PATH 必须为绝对路径")
	}
	if !filepath.IsAbs(cfg.PrivacyJournalPath) {
		return Config{}, errors.New("GINKGOID_PRIVACY_JOURNAL_PATH 必须为绝对路径")
	}
	privacyJSON := get("GINKGOID_PRIVACY_KEYS_JSON", "")
	if privacyJSON == "" {
		return Config{}, errors.New("GINKGOID_PRIVACY_KEYS_JSON 为必填项")
	}
	privacyKeys, err := parsePrivacyKeyRing([]byte(privacyJSON))
	if err != nil {
		return Config{}, fmt.Errorf("GINKGOID_PRIVACY_KEYS_JSON: %w", err)
	}
	cfg.PrivacyKeys = privacyKeys
	if requireServe {
		if cfg.PrivacyContactEmail != "" {
			email, _, err := model.NormalizeEmail(cfg.PrivacyContactEmail)
			if err != nil {
				return Config{}, fmt.Errorf("GINKGOID_PRIVACY_CONTACT_EMAIL: %w", err)
			}
			cfg.PrivacyContactEmail = email
		}
	}

	if cfg.TrustedProxyCIDRs, err = parseCIDRList(get("GINKGOID_TRUSTED_PROXY_CIDRS", "")); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_TRUSTED_PROXY_CIDRS: %w", err)
	}
	if cfg.External, err = externalClients(lookup); err != nil {
		return Config{}, err
	}
	if cfg.AllowRegistration, err = parseStrictBool(get("GINKGOID_ALLOW_REGISTRATION", "false")); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_ALLOW_REGISTRATION: %w", err)
	}
	if cfg.EnableOfflineAccess, err = parseStrictBool(get("GINKGOID_ENABLE_OFFLINE_ACCESS", "false")); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_ENABLE_OFFLINE_ACCESS: %w", err)
	}
	if cfg.BcryptCost, err = parseIntRange(get("GINKGOID_BCRYPT_COST", "12"), 10, 14); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_BCRYPT_COST: %w", err)
	}
	if cfg.BcryptMaxConcurrency, err = parseIntRange(get("GINKGOID_BCRYPT_MAX_CONCURRENCY", "2"), 1, 64); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_BCRYPT_MAX_CONCURRENCY: %w", err)
	}
	if cfg.RegisterLimit, err = parseIntRange(get("GINKGOID_REGISTER_LIMIT", "5"), 1, 10000); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_REGISTER_LIMIT: %w", err)
	}
	regWin, err := parseIntRange(get("GINKGOID_REGISTER_WINDOW_SECONDS", "3600"), 1, 86400)
	if err != nil {
		return Config{}, fmt.Errorf("GINKGOID_REGISTER_WINDOW_SECONDS: %w", err)
	}
	cfg.RegisterWindowSec = int64(regWin)

	if cfg.LoginLimit, err = parseIntRange(get("GINKGOID_LOGIN_LIMIT", "20"), 1, 10000); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_LOGIN_LIMIT: %w", err)
	}
	loginWin, err := parseIntRange(get("GINKGOID_LOGIN_WINDOW_SECONDS", "900"), 1, 86400)
	if err != nil {
		return Config{}, fmt.Errorf("GINKGOID_LOGIN_WINDOW_SECONDS: %w", err)
	}
	cfg.LoginWindowSec = int64(loginWin)

	if cfg.LogLevel, err = parseLogLevel(get("GINKGOID_LOG_LEVEL", "info")); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_LOG_LEVEL: %w", err)
	}

	modeStr := get("GINKGOID_EMAIL_MODE", string(EmailModeVerified))
	switch EmailMode(modeStr) {
	case EmailModeVerified, EmailModeAllowedDomains:
		cfg.EmailMode = EmailMode(modeStr)
	default:
		return Config{}, fmt.Errorf("GINKGOID_EMAIL_MODE 不支持取值 %q", modeStr)
	}
	if cfg.AllowedEmailDomains, err = parseDomainCSV(get("GINKGOID_ALLOWED_EMAIL_DOMAINS", "")); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_ALLOWED_EMAIL_DOMAINS: %w", err)
	}
	if cfg.EmailMode == EmailModeAllowedDomains && len(cfg.AllowedEmailDomains) == 0 {
		return Config{}, errors.New("GINKGOID_EMAIL_MODE=allowed_domains 时 GINKGOID_ALLOWED_EMAIL_DOMAINS 不能为空")
	}
	if cfg.RPRedirectHosts, err = parseDomainCSV(get("GINKGOID_RP_REDIRECT_HOSTS", "")); err != nil {
		return Config{}, fmt.Errorf("GINKGOID_RP_REDIRECT_HOSTS: %w", err)
	}

	if requireServe {
		if err := cfg.applySMTPProvider(cfg.SMTPProvider); err != nil {
			return Config{}, err
		}
		host, port, err := net.SplitHostPort(cfg.SMTPAddr)
		if err != nil || host == "" || port == "" {
			return Config{}, errors.New("GINKGOID_SMTP_ADDR 必须为 host:port 格式")
		}
		if cfg.SMTPUser == "" || cfg.SMTPFrom == "" {
			return Config{}, errors.New("GINKGOID_SMTP_USER 与 GINKGOID_SMTP_FROM 为必填项")
		}
		if _, _, err := model.NormalizeEmail(cfg.SMTPFrom); err != nil {
			return Config{}, fmt.Errorf("GINKGOID_SMTP_FROM: %w", err)
		}
		if cfg.SigningKeyPEM, err = decodeConfigBytes("GINKGOID_SIGNING_KEY_B64", get("GINKGOID_SIGNING_KEY_B64", ""), 1); err != nil {
			return Config{}, err
		}
		if extra := strings.TrimSpace(get("GINKGOID_JWKS_EXTRA_PEMS_B64", "")); extra != "" {
			for _, encoded := range strings.Split(extra, ",") {
				pem, err := decodeConfigBytes("GINKGOID_JWKS_EXTRA_PEMS_B64", encoded, 1)
				if err != nil {
					return Config{}, err
				}
				cfg.JWKSExtraPEMs = append(cfg.JWKSExtraPEMs, pem)
			}
		}
		smtpPassword, err := decodeConfigBytes("GINKGOID_SMTP_PASSWORD_B64", get("GINKGOID_SMTP_PASSWORD_B64", ""), 1)
		if err != nil {
			return Config{}, err
		}
		cfg.SMTPPassword = strings.TrimRight(string(smtpPassword), "\r\n")
		if cfg.SMTPPassword == "" {
			return Config{}, errors.New("GINKGOID_SMTP_PASSWORD_B64 解码后必须包含 SMTP 密码")
		}
		cfg.SMTPResendFrom = get("GINKGOID_SMTP_RESEND_FROM", "")
		resendPassword := get("GINKGOID_SMTP_RESEND_PASSWORD_B64", "")
		if cfg.SMTPResendFrom != "" || resendPassword != "" {
			if cfg.SMTPProvider != "aliyun" || cfg.SMTPResendFrom == "" || resendPassword == "" {
				return Config{}, errors.New("Resend 主通道须配齐 GINKGOID_SMTP_RESEND_FROM 和 GINKGOID_SMTP_RESEND_PASSWORD_B64，并使用 aliyun 作为兜底配置")
			}
			cfg.SMTPResendAddr = get("GINKGOID_SMTP_RESEND_ADDR", "smtp.resend.com:465")
			if cfg.SMTPResendAddr == "" {
				cfg.SMTPResendAddr = "smtp.resend.com:465"
			}
			host, port, err := net.SplitHostPort(cfg.SMTPResendAddr)
			if err != nil || host == "" || port == "" {
				return Config{}, errors.New("GINKGOID_SMTP_RESEND_ADDR 必须为 host:port 格式")
			}
			if _, _, err := model.NormalizeEmail(cfg.SMTPResendFrom); err != nil {
				return Config{}, fmt.Errorf("GINKGOID_SMTP_RESEND_FROM: %w", err)
			}
			raw, err := decodeConfigBytes("GINKGOID_SMTP_RESEND_PASSWORD_B64", resendPassword, 1)
			if err != nil {
				return Config{}, err
			}
			cfg.SMTPResendPassword = strings.TrimRight(string(raw), "\r\n")
			if cfg.SMTPResendPassword == "" {
				return Config{}, errors.New("GINKGOID_SMTP_RESEND_PASSWORD_B64 解码后的 API Key 不能为空")
			}
		}
		if cfg.MailDailyLimit, err = parseIntRange(get("GINKGOID_SMTP_DAILY_LIMIT", "150"), 1, 1000000); err != nil {
			return Config{}, fmt.Errorf("GINKGOID_SMTP_DAILY_LIMIT: %w", err)
		}
		if cfg.AliyunMailDailyLimit, err = parseIntRange(get("GINKGOID_SMTP_ALIYUN_DAILY_LIMIT", "100"), 1, 1000000); err != nil {
			return Config{}, fmt.Errorf("GINKGOID_SMTP_ALIYUN_DAILY_LIMIT: %w", err)
		}
		if cfg.AliyunMailTotalLimit, err = parseIntRange(get("GINKGOID_SMTP_ALIYUN_TOTAL_LIMIT", "1900"), 1, 1000000); err != nil {
			return Config{}, fmt.Errorf("GINKGOID_SMTP_ALIYUN_TOTAL_LIMIT: %w", err)
		}
		if cfg.EmailHMACKey, err = decodeConfigBytes("GINKGOID_EMAIL_HMAC_KEY_B64", get("GINKGOID_EMAIL_HMAC_KEY_B64", ""), 32); err != nil {
			return Config{}, err
		}
	}

	return cfg, nil
}

func (cfg *Config) applySMTPProvider(provider string) error {
	switch provider {
	case "", "custom":
		return nil
	case "resend":
		if cfg.SMTPAddr == "" {
			cfg.SMTPAddr = "smtp.resend.com:465"
		}
		if cfg.SMTPUser == "" {
			cfg.SMTPUser = "resend"
		}
		if cfg.SMTPUser != "resend" {
			return errors.New("使用 Resend 时 GINKGOID_SMTP_USER 必须为 resend 或留空")
		}
	case "aliyun":
		if cfg.SMTPAddr == "" {
			cfg.SMTPAddr = "smtpdm.aliyun.com:465"
		}
		if cfg.SMTPUser == "" {
			cfg.SMTPUser = cfg.SMTPFrom
		}
		if cfg.SMTPUser != cfg.SMTPFrom {
			return errors.New("使用阿里云邮件推送时 GINKGOID_SMTP_USER 必须与 GINKGOID_SMTP_FROM 一致")
		}
	default:
		return fmt.Errorf("GINKGOID_SMTP_PROVIDER 不支持取值 %q", provider)
	}
	return nil
}

// ValidateIssuer 校验 issuer 为规范化 HTTPS origin（不含末尾斜杠、path、query、fragment 或 userinfo）。
func ValidateIssuer(raw string) error {
	if raw == "" {
		return errors.New("issuer 不能为空")
	}
	if strings.HasSuffix(raw, "/") {
		return errors.New("issuer 不能包含末尾斜杠")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("issuer URI 语法无效")
	}
	if u.Scheme != "https" {
		return errors.New("issuer 必须使用 https")
	}
	if u.User != nil {
		return errors.New("issuer 不能包含 userinfo")
	}
	if u.Host == "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return errors.New("issuer 缺少主机名")
	}
	if u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return errors.New("issuer 不能包含 path、query 或 fragment")
	}
	return nil
}

func parsePrivacyKeyRing(data []byte) (PrivacyKeyRing, error) {
	var raw struct {
		Active string            `json:"active"`
		Keys   map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return PrivacyKeyRing{}, errors.New("隐私密钥环 JSON 格式无效")
	}
	if raw.Active == "" || len(raw.Keys) == 0 {
		return PrivacyKeyRing{}, errors.New("隐私密钥环缺少 active 或 keys")
	}
	keys := make(map[string][]byte, len(raw.Keys))
	for ver, hexStr := range raw.Keys {
		if ver == "" {
			return PrivacyKeyRing{}, errors.New("隐私密钥版本号不能为空")
		}
		decoded, err := hex.DecodeString(strings.TrimSpace(hexStr))
		if err != nil || len(decoded) < 32 {
			return PrivacyKeyRing{}, fmt.Errorf("隐私密钥版本 %q 必须为至少 32 字节的十六进制编码", ver)
		}
		keys[ver] = decoded
	}
	if _, ok := keys[raw.Active]; !ok {
		return PrivacyKeyRing{}, fmt.Errorf("活动隐私密钥版本 %q 不在 keys 中", raw.Active)
	}
	return PrivacyKeyRing{Active: raw.Active, Keys: keys}, nil
}

func decodeConfigBytes(name, encoded string, minBytes int) ([]byte, error) {
	data, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(data) < minBytes {
		return nil, fmt.Errorf("%s 必须为标准 Base64，解码后至少 %d 字节", name, minBytes)
	}
	return data, nil
}

// ExtractRateLimitKey 提取并归并限流来源标识：
// 先对 TCP peer 调用 Unmap()，命中可信代理 CIDR 时要求单值合法 X-Real-IP；IPv4 按 /32，IPv6 按 /64 归并。
func ExtractRateLimitKey(remoteAddr string, realIPHeaders []string, trustedProxies []netip.Prefix) (string, error) {
	clientAddr, err := ExtractClientIP(remoteAddr, realIPHeaders, trustedProxies)
	if err != nil {
		return "", err
	}
	return RateLimitKey(clientAddr), nil
}

// ExtractClientIP 识别请求来源。只有连接来自已配置的可信代理，才读取 X-Real-IP。
func ExtractClientIP(remoteAddr string, realIPHeaders []string, trustedProxies []netip.Prefix) (netip.Addr, error) {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, errors.New("无法解析对端 IP 地址")
	}
	peer = peer.Unmap()

	clientAddr := peer
	if isTrustedProxy(peer, trustedProxies) {
		if len(realIPHeaders) != 1 {
			return netip.Addr{}, errors.New("可信代理请求缺少单值 X-Real-IP")
		}
		parsed, err := netip.ParseAddr(strings.TrimSpace(realIPHeaders[0]))
		if err != nil {
			return netip.Addr{}, errors.New("X-Real-IP 地址不合法")
		}
		clientAddr = parsed.Unmap()
	}

	return clientAddr.WithZone(""), nil
}

// RateLimitKey 用完整 IPv4 地址或 IPv6 的 /64 前缀作为限流键。
func RateLimitKey(clientAddr netip.Addr) string {
	if clientAddr.Is4() {
		return clientAddr.String() + "/32"
	}
	return netip.PrefixFrom(clientAddr, 64).Masked().String()
}

func isTrustedProxy(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseCIDRList(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, errors.New("包含空 CIDR 项")
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("无效 CIDR %q: %w", p, err)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, errors.New("映射 IPv4 网络前缀过短")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func parseStrictBool(raw string) (bool, error) {
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("仅允许 true 或 false，收到 %q", raw)
	}
}

func parseIntRange(raw string, minVal, maxVal int) (int, error) {
	v, err := strconv.Atoi(raw)
	if err != nil || v < minVal || v > maxVal {
		return 0, fmt.Errorf("必须为 %d 到 %d 之间的整数", minVal, maxVal)
	}
	return v, nil
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch raw {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("不支持的日志级别 %q", raw)
	}
}

func parseDomainCSV(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	trimmed := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, errors.New("域名清单包含空项")
		}
		trimmed = append(trimmed, p)
	}
	return model.NormalizeDomainList(trimmed)
}

// String 隐藏 Config 中的敏感配置。
func (Config) String() string { return "<redacted>" }

// GoString 同样保护 %#v 调试输出。
func (v Config) GoString() string { return v.String() }

// LogValue 避免结构化日志展开配置字段。
func (v Config) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String 隐藏 ExternalClient 中的敏感配置。
func (ExternalClient) String() string { return "<redacted>" }

// GoString 同样保护 %#v 调试输出。
func (v ExternalClient) GoString() string { return v.String() }

// LogValue 避免结构化日志展开配置字段。
func (v ExternalClient) LogValue() slog.Value { return slog.StringValue(v.String()) }

// String 隐藏 PrivacyKeyRing 中的敏感配置。
func (PrivacyKeyRing) String() string { return "<redacted>" }

// GoString 同样保护 %#v 调试输出。
func (v PrivacyKeyRing) GoString() string { return v.String() }

// LogValue 避免结构化日志展开配置字段。
func (v PrivacyKeyRing) LogValue() slog.Value { return slog.StringValue(v.String()) }

func externalClients(lookup func(string) (string, bool)) (map[string]ExternalClient, error) {
	clients := map[string]ExternalClient{}
	for _, p := range []string{"github", "gitee"} {
		prefix := "GINKGOID_" + strings.ToUpper(p) + "_CLIENT_"
		id, _ := lookup(prefix + "ID")
		secret, _ := lookup(prefix + "SECRET")
		id, secret = strings.TrimSpace(id), strings.TrimSpace(secret)
		if (id == "") != (secret == "") {
			return nil, fmt.Errorf("%s 应用凭据须成对配置", p)
		}
		if id != "" {
			clients[p] = ExternalClient{ID: id, Secret: secret}
		}
	}
	return clients, nil
}
