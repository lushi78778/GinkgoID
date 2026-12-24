package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// ExternalClient 保存一个上游 OAuth 应用的成对凭据。
type ExternalClient struct{ ID, Secret string }

// Config 保存账号 Web 和 OIDC 服务所需的配置。
type Config struct {
	TrustedProxyCIDRs    []netip.Prefix
	SigningKeyPEM        []byte
	JWKSExtraPEMs        [][]byte
	External             map[string]ExternalClient
	AllowRegistration    bool
	PortalEnabled        bool
	OIDCAuthRevision     int64
	DemoURL              string
	ICPRecordNumber      string
	PSBRecordNumber      string
	TermsVersion         string
	PrivacyPolicyVersion string
	LegalEffectiveDate   string
	PrivacyController    string
	PrivacyContactEmail  string
	PrivacyStorage       string
	PrivacyMailDelivery  string
	PrivacyDistribution  string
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

func externalClients(lookup func(string) (string, bool)) (map[string]ExternalClient, error) {
	clients := map[string]ExternalClient{}
	for _, p := range []string{"github", "gitee", "huawei"} {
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
