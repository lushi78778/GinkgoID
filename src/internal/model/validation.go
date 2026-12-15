package model

// 实现与 I/O 无关的规范化和格式校验，供边界层和服务复用。
// 输入能否解析、规范化结果是什么由纯函数回答。是否可以执行具体操作还需要读取账号或策略状态。

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// 以下常量定义授权回调 URI 的限制。
const (
	MaxRedirectURIs      = 10
	MaxRedirectURILength = 2048
)

var (
	reservedRedirectQueryKeys = map[string]struct{}{
		"code":              {},
		"state":             {},
		"error":             {},
		"error_description": {},
		"error_uri":         {},
		"iss":               {},
	}
	knownScopesOrder = []string{"openid", "profile", "offline_access"}
)

// NormalizeUsername 校验并规范化用户名：仅允许 ASCII、转小写且符合 ^[a-z0-9][a-z0-9._-]{2,31}$，不去除空白。
func NormalizeUsername(raw string) (string, error) {
	if len(raw) < 3 || len(raw) > 32 {
		return "", errors.New("用户名长度须在 3 到 32 字节之间")
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c > 0x7f {
			return "", errors.New("用户名仅支持 ASCII 字符")
		}
		if c >= 'A' && c <= 'Z' {
			c = c - 'A' + 'a'
		}
		if i == 0 {
			if !isLowerAlnum(c) {
				return "", errors.New("用户名首字符须为 ASCII 字母或数字")
			}
		} else {
			if !isLowerAlnum(c) && c != '.' && c != '_' && c != '-' {
				return "", errors.New("用户名包含非法字符")
			}
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}

func isLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// ValidatePassword 校验密码满足合法 UTF-8、无 NUL、至少 12 个 Unicode 码点且不超过 72 字节（bcrypt 上限）。
func ValidatePassword(raw string) error {
	if err := ValidatePasswordEncoding(raw); err != nil {
		return err
	}
	if utf8.RuneCountInString(raw) < 12 {
		return errors.New("密码至少需要 12 个字符")
	}
	return nil
}

// ValidatePasswordEncoding 也适用于旧密码确认。最低字符数只在设置新密码时要求。
func ValidatePasswordEncoding(raw string) error {
	if len(raw) > 72 {
		return errors.New("密码字节长度不能超过 72")
	}
	if !utf8.ValidString(raw) {
		return errors.New("密码须为合法 UTF-8 字符串")
	}
	if strings.IndexByte(raw, 0) >= 0 {
		return errors.New("密码不能包含 NUL 字符")
	}
	return nil
}

// NormalizeEmail 校验普通 ASCII 邮箱地址（dot-atom 本地部分与 ASCII DNS 域名），保留本地大小写并将域名转小写。
func NormalizeEmail(raw string) (string, string, error) {
	if len(raw) == 0 || len(raw) > 254 {
		return "", "", errors.New("邮箱地址长度非法")
	}
	at := strings.IndexByte(raw, '@')
	if at <= 0 || at != strings.LastIndexByte(raw, '@') || at == len(raw)-1 {
		return "", "", errors.New("邮箱格式须为单个 local@host")
	}
	local := raw[:at]
	host := raw[at+1:]
	if len(local) > 64 {
		return "", "", errors.New("邮箱本地部分超过 64 字节")
	}
	if !isValidDotAtom(local) {
		return "", "", errors.New("邮箱本地部分不符合 dot-atom 规则")
	}
	domain, err := NormalizeDNSName(host)
	if err != nil {
		return "", "", err
	}
	return local + "@" + domain, domain, nil
}

func isValidDotAtom(local string) bool {
	if local[0] == '.' || local[len(local)-1] == '.' {
		return false
	}
	prevDot := false
	for i := 0; i < len(local); i++ {
		c := local[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		prevDot = false
		if !isAtext(c) {
			return false
		}
	}
	return true
}

func isAtext(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?', '^', '_', '`', '{', '|', '}', '~':
		return true
	default:
		return false
	}
}

// NormalizeDNSName 校验并小写化精确的 ASCII DNS 域名，拒绝 IP 字面量、末尾点及非法标签。
func NormalizeDNSName(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 253 {
		return "", errors.New("域名长度非法")
	}
	if strings.HasSuffix(raw, ".") || strings.HasPrefix(raw, ".") {
		return "", errors.New("域名不能以点开头或结尾")
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return "", errors.New("域名不能为 IP 字面量")
	}
	lower := strings.ToLower(raw)
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return "", errors.New("域名至少包含两级标签")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("域名标签长度非法")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("域名标签不能以连字符开头或结尾")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !isLowerAlnum(c) && c != '-' {
				return "", errors.New("域名包含非法字符")
			}
		}
	}
	// 拒绝纯数字顶级标签（避免全数字伪造 IPv4）。
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", errors.New("顶级域名不能全为数字")
	}
	return lower, nil
}

// NormalizeDomainList 校验、小写化、去重并排序域名列表。
func NormalizeDomainList(domains []string) ([]string, error) {
	if len(domains) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		norm, err := NormalizeDNSName(d)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	slices.Sort(out)
	return out, nil
}

// MaskEmail 将已验证邮箱掩码处理后用于页面回显，避免完整暴露本地部分。
func MaskEmail(address string) string {
	at := strings.IndexByte(address, '@')
	if at <= 0 {
		return "***"
	}
	local := address[:at]
	domain := address[at+1:]
	if len(local) <= 2 {
		return local[:1] + "***@" + domain
	}
	return local[:1] + "***" + local[len(local)-1:] + "@" + domain
}

// ValidateRedirectURI 校验单条 RP 回调地址符合绝对 HTTPS URI 及回调地址安全约束。
func ValidateRedirectURI(raw string) error {
	if len(raw) == 0 || len(raw) > MaxRedirectURILength {
		return errors.New("回调 URI 长度非法")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' || c == '*' {
			return errors.New("回调 URI 包含禁止字符")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("回调 URI 语法无效")
	}
	if u.Scheme != "https" {
		return errors.New("回调 URI 必须使用 https 协议")
	}
	if u.User != nil {
		return errors.New("回调 URI 不能包含 userinfo")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("回调 URI 不能包含 fragment")
	}
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("回调 URI 缺少有效主机名")
	}
	if u.RawQuery != "" {
		values, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return errors.New("回调 URI 查询参数语法无效")
		}
		for k := range values {
			if _, reserved := reservedRedirectQueryKeys[k]; reserved {
				return errors.New("回调 URI 查询参数不能预占 OAuth 响应字段")
			}
		}
	}
	return nil
}

// ValidateRedirectURIs 校验 RP 回调列表满足数量（1–10）、唯一性、单条合法性及可选主机白名单约束。
func ValidateRedirectURIs(uris []string, allowedHosts []string) error {
	if len(uris) == 0 || len(uris) > MaxRedirectURIs {
		return errors.New("回调 URI 数量须在 1 到 10 条之间")
	}
	var hostSet map[string]struct{}
	if len(allowedHosts) > 0 {
		hostSet = make(map[string]struct{}, len(allowedHosts))
		for _, h := range allowedHosts {
			hostSet[strings.ToLower(h)] = struct{}{}
		}
	}
	seen := make(map[string]struct{}, len(uris))
	for _, raw := range uris {
		if err := ValidateRedirectURI(raw); err != nil {
			return err
		}
		if _, dup := seen[raw]; dup {
			return errors.New("回调 URI 列表不能重复")
		}
		seen[raw] = struct{}{}
		if hostSet != nil {
			u, _ := url.Parse(raw)
			if _, ok := hostSet[strings.ToLower(u.Hostname())]; !ok {
				return errors.New("回调 URI 主机不在允许清单内")
			}
		}
	}
	return nil
}

// IsValidNQCHAR 判断字符串是否全部由 RFC 6749 §3.3 定义的 NQCHAR 字符组成。
func IsValidNQCHAR(token string) bool {
	if len(token) == 0 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		// RFC 6749 §3.3: NQCHAR = %x21 / %x23-5B / %x5D-7E
		if c == 0x21 || (c >= 0x23 && c <= 0x5b) || (c >= 0x5d && c <= 0x7e) {
			continue
		}
		return false
	}
	return true
}

// ParseScopeList 按 RFC 6749 §3.3 解析以单个或多个 ASCII 空格分隔的 scope 列表并校验 NQCHAR 语法。
func ParseScopeList(raw string) ([]string, error) {
	if raw == "" {
		return nil, errors.New("scope 不能为空")
	}
	parts := strings.Split(raw, " ")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, errors.New("scope 包含多余空白")
		}
		if !IsValidNQCHAR(p) {
			return nil, errors.New("scope 包含非法字符")
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("scope 不能为空")
	}
	return out, nil
}

// FilterKnownScopes 从已校验的 scope 列表中提取本项目支持的 scope 并按固定顺序规范化输出。
func FilterKnownScopes(scopes []string, allowOffline bool) string {
	present := make(map[string]struct{}, len(scopes))
	for _, s := range scopes {
		present[s] = struct{}{}
	}
	var out []string
	for _, known := range knownScopesOrder {
		if known == "offline_access" && !allowOffline {
			continue
		}
		if _, ok := present[known]; ok {
			out = append(out, known)
		}
	}
	return strings.Join(out, " ")
}

// HasScope 检查以空格分隔的规范 scope 字符串中是否包含目标 scope。
func HasScope(scopeStr, target string) bool {
	if scopeStr == "" || target == "" {
		return false
	}
	for _, s := range strings.Split(scopeStr, " ") {
		if s == target {
			return true
		}
	}
	return false
}

// IsScopeSubset 判断 requested 是否为 granted 的非空子集。
func IsScopeSubset(requested, granted string) bool {
	if requested == "" {
		return false
	}
	grantedSet := make(map[string]struct{})
	for _, s := range strings.Split(granted, " ") {
		if s != "" {
			grantedSet[s] = struct{}{}
		}
	}
	for _, s := range strings.Split(requested, " ") {
		if s == "" {
			return false
		}
		if _, ok := grantedSet[s]; !ok {
			return false
		}
	}
	return true
}

// MergeScopes 合并两个规范 scope 字符串并按固定顺序输出。
func MergeScopes(a, b string) string {
	var all []string
	if a != "" {
		all = append(all, strings.Split(a, " ")...)
	}
	if b != "" {
		all = append(all, strings.Split(b, " ")...)
	}
	return FilterKnownScopes(all, true)
}

// RemoveScope 从规范 scope 字符串中移除指定 scope 并保持固定顺序。
func RemoveScope(scopeStr, target string) string {
	if scopeStr == "" {
		return ""
	}
	var out []string
	for _, s := range strings.Split(scopeStr, " ") {
		if s != "" && s != target {
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

// ValidateTokenSelector 校验 TokenSelector 恰选择一个合法撤销维度。
func ValidateTokenSelector(sel TokenSelector) error {
	for _, id := range []*int64{sel.CodeID, sel.UserID, sel.SessionID, sel.PairUserID} {
		if id != nil && *id <= 0 {
			return errors.New("撤销目标的内部编号必须为正数")
		}
	}
	count := 0
	if sel.CodeID != nil {
		count++
	}
	if sel.SessionID != nil {
		count++
	}
	if sel.ClientID != nil {
		if *sel.ClientID == "" {
			return errors.New("ClientID 不能为空")
		}
		count++
	}
	if sel.UserID != nil {
		count++
	}
	if sel.PairUserID != nil || sel.PairClientID != nil {
		if sel.PairUserID == nil || sel.PairClientID == nil || *sel.PairClientID == "" {
			return errors.New("用户与 RP 组合选择器必须同时提供两项")
		}
		count++
	}
	if count != 1 {
		return errors.New("TokenSelector 必须恰选择一个撤销目标")
	}
	return nil
}

// ValidateBase64URL32 校验字符串为 32 字节数据的规范无填充 base64url 编码（43 字符）。
func ValidateBase64URL32(raw string) bool {
	if len(raw) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(decoded) == raw
}

// HashCredential 计算明文凭据的 SHA-256 摘要，用于数据库持久化与查询。
func HashCredential(raw string) [32]byte {
	return sha256.Sum256([]byte(raw))
}

// DerivePrivacyMAC 使用独立用途标签对值计算长度编码的 HMAC-SHA256 指纹。
func DerivePrivacyMAC(key []byte, purpose string, parts ...string) [32]byte {
	mac := hmac.New(sha256.New, key)
	writeLenPrefixed(mac, purpose)
	for _, p := range parts {
		writeLenPrefixed(mac, p)
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func writeLenPrefixed(w interface{ Write([]byte) (int, error) }, s string) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(len(s)))
	_, _ = w.Write(buf[:])
	_, _ = w.Write([]byte(s))
}
