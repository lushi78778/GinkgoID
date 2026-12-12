package handler

// 组装 HTTP 层依赖，集中实现页面、Cookie、表单、同源与 JSON 辅助方法。
// 请求进来先辨认载体并拒绝歧义，再将规范的入参交给服务。响应在这里选择 HTML、JSON 或跳转。

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lushi78778/GinkgoID/docs"
	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

const (
	cookieSession        = "__Host-ginkgo_session"
	cookieBrowser        = "__Host-ginkgo_browser"
	cookieForm           = "__Host-ginkgo_form"
	cookieFlowPrefix     = "__Host-ginkgo_flow_"
	cookieRegisterPrefix = "__Host-ginkgo_register_"

	maxBodyBytes   = 16 << 10 // 16 KiB，见技术文档 §6。
	maxOnceEntries = 64
	onceSecretTTL  = 60 * time.Second

	cspCrossRedirect     = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'self'; script-src 'self'"
	cspCrossRedirectInit = cspCrossRedirect + "; connect-src 'self'"
	cspSameOrigin        = cspCrossRedirect + "; form-action 'self'"
	cspSameOriginScript  = cspCrossRedirectInit + "; form-action 'self'"
)

var psbRecordNumberPattern = regexp.MustCompile(`公网安备\s*([0-9]{14})\s*号$`)

// Config 保存构建 HTTP Handler 所需的配置、公开 JWKS、模板文件系统与 Service 集合。
type Config struct {
	DemoURL              string
	Issuer               string
	ICPRecordNumber      string
	PSBRecordNumber      string
	TermsVersion         string
	PrivacyPolicyVersion string
	PrivacyController    string
	PrivacyContactEmail  string
	LegalEffectiveDate   string
	PrivacyStorage       string
	PrivacyMailDelivery  string
	PrivacyDistribution  string
	AllowRegistration    bool
	EnableOfflineAccess  bool
	TrustedProxyCIDRs    []netip.Prefix
	JWKS                 oidc.JWKS
	Services             *service.Services
	WebFS                fs.FS
	Clock                func() time.Time
	Logger               *slog.Logger
}

type onceSecretEntry struct {
	sessionID    int64
	clientID     string
	clientSecret string
	expiresAt    time.Time
}

// Handler 封装全部 OIDC 协议端点、浏览器交互页与管理员页面/API 的 HTTP 处理方法。
type Handler struct {
	cfg                    Config
	origin                 string
	templates              map[string]*template.Template
	clock                  func() time.Time
	logger                 *slog.Logger
	assetVersion           string
	termsHTML              template.HTML
	privacyHTML            template.HTML
	developerGuideHTML     template.HTML
	developerGuideSections []docs.GuideSection

	onceMu      sync.Mutex
	onceSecrets map[string]onceSecretEntry
}

// New 预解析全部内嵌 HTML 模板并构建 Handler 实例。
func New(cfg Config) (*Handler, error) {
	if cfg.Services == nil || cfg.WebFS == nil {
		return nil, errors.New("Services 与 WebFS 不能为空")
	}
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("Handler 需要合法的 HTTPS issuer")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	pageFiles := []string{
		"home.html", "terms.html", "privacy.html", "developer_guide.html",
		"login.html", "register.html", "consent.html",
		"account.html", "account_username.html", "account_password.html", "account_email.html", "account_login_methods.html",
		"admin_clients.html",
		"admin_client_detail.html", "admin_client_secret.html",
		"applications.html", "admin_applications.html", "developer.html", "admin_developers.html",
		"error.html",
	}
	tmpls := make(map[string]*template.Template, len(pageFiles))
	for _, name := range pageFiles {
		t, err := template.ParseFS(cfg.WebFS, "templates/layout.html", "templates/"+name)
		if err != nil {
			return nil, fmt.Errorf("解析模板 %s: %w", name, err)
		}
		tmpls[name] = t
	}
	assets := sha256.New()
	for _, name := range []string{"app.css", "ui.js", "browser-init.js", "passkeys.js"} {
		data, err := fs.ReadFile(cfg.WebFS, "static/"+name)
		if err != nil {
			return nil, fmt.Errorf("读取静态资源 %s: %w", name, err)
		}
		_, _ = assets.Write(data)
	}
	terms, err := docs.RenderArticle("GinkgoID-账号服务协议.md")
	if err != nil {
		return nil, err
	}
	privacy, err := docs.RenderArticle("GinkgoID-个人信息处理规则.md")
	if err != nil {
		return nil, err
	}
	guide, guideSections, err := docs.RenderDeveloperGuideWithTOC(u.Host)
	if err != nil {
		return nil, err
	}
	return &Handler{
		cfg:                    cfg,
		origin:                 u.Scheme + "://" + u.Host,
		templates:              tmpls,
		clock:                  cfg.Clock,
		logger:                 cfg.Logger,
		assetVersion:           fmt.Sprintf("%x", assets.Sum(nil)[:8]),
		termsHTML:              terms,
		privacyHTML:            privacy,
		developerGuideHTML:     guide,
		developerGuideSections: guideSections,
		onceSecrets:            make(map[string]onceSecretEntry),
	}, nil
}

// renderPage 渲染指定页面模板，设置防缓存头和指定 CSP。
func (h *Handler) renderPage(w http.ResponseWriter, status int, name string, csp string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	data["ICPRecordNumber"] = h.cfg.ICPRecordNumber
	data["PSBRecordNumber"] = h.cfg.PSBRecordNumber
	data["PSBRecordURL"] = psbRecordURL(h.cfg.PSBRecordNumber)
	data["TermsVersion"] = h.cfg.TermsVersion
	data["PrivacyPolicyVersion"] = h.cfg.PrivacyPolicyVersion
	data["AllowRegistration"] = h.cfg.AllowRegistration
	data["PrivacyMailDelivery"] = h.cfg.PrivacyMailDelivery
	data["AssetVersion"] = h.assetVersion
	data["Page"] = strings.TrimSuffix(name, ".html")

	var buf bytes.Buffer
	if err := h.templates[name].ExecuteTemplate(&buf, "layout", data); err != nil {
		h.logger.Error("渲染模板失败", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	// 表单导航需要可校验的来源。strict-origin 让 Referer 保留来源而省略路径和查询参数。
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func psbRecordURL(recordNumber string) string {
	const baseURL = "https://beian.mps.gov.cn/"
	if match := psbRecordNumberPattern.FindStringSubmatch(strings.TrimSpace(recordNumber)); match != nil {
		return baseURL + "#/query/webSearch?code=" + match[1]
	}
	return baseURL
}

func (h *Handler) renderLocalError(w http.ResponseWriter, status int, code, msg string) {
	h.renderPage(w, status, "error.html", cspSameOrigin, map[string]any{
		"Title":        "错误",
		"ErrorCode":    code,
		"ErrorMessage": msg,
	})
}

func writeJSON(w http.ResponseWriter, status int, noStore bool, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if noStore {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (h *Handler) setHostCookie(w http.ResponseWriter, name, value string, expiresUnix int64) {
	now := h.clock().UTC().Unix()
	maxAge := int(expiresUnix - now)
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  time.Unix(expiresUnix, 0).UTC(),
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearHostCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// singleCookieValue 返回同名 Cookie 的唯一值；若请求携带多个同名 Cookie 则拒绝以防 Cookie 注入。
func singleCookieValue(r *http.Request, name string) (string, bool) {
	var found string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			found = c.Value
			count++
		}
	}
	if count != 1 || found == "" {
		return "", false
	}
	return found, true
}

func countFlowCookies(r *http.Request) int {
	seen := make(map[string]struct{})
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, cookieFlowPrefix) {
			seen[c.Name] = struct{}{}
		}
	}
	return len(seen)
}

func extractFlowPairs(r *http.Request) []service.FlowPair {
	var pairs []service.FlowPair
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, cookieFlowPrefix) {
			tx := strings.TrimPrefix(c.Name, cookieFlowPrefix)
			if model.ValidateBase64URL32(tx) && model.ValidateBase64URL32(c.Value) {
				pairs = append(pairs, service.FlowPair{Tx: tx, FlowCookie: c.Value})
			}
		}
	}
	return pairs
}

// checkSameOrigin 按技术文档 §12.2 精确核验同源 Origin 或后备 Referer，并结合 Sec-Fetch-Site 纵深防护。
func (h *Handler) checkSameOrigin(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if origins := r.Header.Values("Origin"); len(origins) != 0 {
		return len(origins) == 1 && origins[0] == h.origin
	}
	refs := r.Header.Values("Referer")
	if len(refs) != 1 {
		return false
	}
	u, err := url.Parse(refs[0])
	return err == nil && u.User == nil && u.Scheme+"://"+u.Host == h.origin
}

// computeCSRF 使用指定密钥与长度编码的上下文绑定计算 HMAC-SHA256 CSRF 值，见技术文档 §12.2。
func computeCSRF(key string, parts ...string) string {
	mac := hmac.New(sha256.New, []byte(key))
	// 先写每段长度再写内容，确保不同字段边界生成不同的 HMAC 输入。
	for _, p := range parts {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(len(p)))
		_, _ = mac.Write(buf[:])
		_, _ = mac.Write([]byte(p))
	}
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// verifyCSRF 按当前操作的上下文重算表单令牌，并用恒定时间比较。
func verifyCSRF(provided, key string, parts ...string) bool {
	if provided == "" || key == "" {
		return false
	}
	expected := computeCSRF(key, parts...)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// parseURLEncodedForm 仅解析 application/x-www-form-urlencoded 请求体（≤16 KiB），并拒绝重复单值字段。
func parseURLEncodedForm(w http.ResponseWriter, r *http.Request) (map[string]string, error) {
	ct := r.Header.Get("Content-Type")
	mediaType := strings.TrimSpace(strings.Split(ct, ";")[0])
	if !strings.EqualFold(mediaType, "application/x-www-form-urlencoded") {
		return nil, errors.New("Content-Type 必须为 application/x-www-form-urlencoded")
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		return nil, err
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(vals))
	for k, list := range vals {
		if len(list) != 1 {
			return nil, fmt.Errorf("参数 %q 重复出现", k)
		}
		out[k] = list[0]
	}
	return out, nil
}

// parseSingleQuery 解析 GET 查询参数并拒绝任何重复键，见技术文档 §6。
func parseSingleQuery(r *http.Request) (map[string]string, error) {
	vals, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(vals))
	for k, list := range vals {
		if len(list) != 1 {
			return nil, fmt.Errorf("查询参数 %q 重复出现", k)
		}
		out[k] = list[0]
	}
	return out, nil
}

// decodeStrictJSONObject 读取 JSON 对象（≤16 KiB），先扫描拒绝重复键，再用 DisallowUnknownFields 解码，见技术文档 §12.1。
func decodeStrictJSONObject(w http.ResponseWriter, r *http.Request, dst any) error {
	ct := r.Header.Get("Content-Type")
	mediaType := strings.TrimSpace(strings.Split(ct, ";")[0])
	if !strings.EqualFold(mediaType, "application/json") {
		return errUnsupportedMediaType
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		return err
	}
	if err := checkJSONObjectNoDuplicateKeys(body); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("JSON 包含额外顶层值")
	}
	return nil
}

var errUnsupportedMediaType = errors.New("unsupported media type")

func checkJSONObjectNoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("请求体必须为 JSON 对象")
	}
	return scanObjectKeys(dec)
}

func scanObjectKeys(dec *json.Decoder) error {
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("JSON 对象键非法")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("JSON 键 %q 重复", key)
		}
		seen[key] = struct{}{}
		valTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := valTok.(json.Delim); ok {
			if err := skipComposite(dec, d); err != nil {
				return err
			}
		}
	}
	_, err := dec.Token() // 消费 '}'。
	return err
}

func skipComposite(dec *json.Decoder, open json.Delim) error {
	if open == '{' {
		return scanObjectKeys(dec)
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			if err := skipComposite(dec, d); err != nil {
				return err
			}
		}
	}
	_, err := dec.Token() // 消费 ']'。
	return err
}

func (h *Handler) extractRateLimitKey(r *http.Request) (string, error) {
	return config.ExtractRateLimitKey(r.RemoteAddr, r.Header.Values("X-Real-IP"), h.cfg.TrustedProxyCIDRs)
}

func randomFormKey() (string, error) {
	var b [32]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (h *Handler) renderFormExpired(w http.ResponseWriter, recoveryURL, label string) {
	h.renderPage(w, http.StatusForbidden, "error.html", cspSameOrigin, map[string]any{
		"Title": "表单已失效", "ErrorCode": "csrf_failed",
		"ErrorMessage": "表单已过期或浏览器状态已变化，请重新打开页面后提交。",
		"RecoveryURL":  recoveryURL, "RecoveryLabel": label,
	})
}

func (h *Handler) storeOnceSecret(sessionID int64, clientID, secret string) (string, error) {
	var b [24]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	handle := base64.RawURLEncoding.EncodeToString(b[:])
	now := h.clock().UTC()

	h.onceMu.Lock()
	defer h.onceMu.Unlock()
	for k, v := range h.onceSecrets {
		if now.After(v.expiresAt) {
			delete(h.onceSecrets, k)
		}
	}
	// 超过 64 条上限时淘汰最早过期的条目，保证有界内存，见技术文档 §12.1。
	for len(h.onceSecrets) >= maxOnceEntries {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range h.onceSecrets {
			if oldestKey == "" || v.expiresAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.expiresAt
			}
		}
		delete(h.onceSecrets, oldestKey)
	}
	h.onceSecrets[handle] = onceSecretEntry{
		sessionID:    sessionID,
		clientID:     clientID,
		clientSecret: secret,
		expiresAt:    now.Add(onceSecretTTL),
	}
	return handle, nil
}

func (h *Handler) consumeOnceSecret(handle string, sessionID int64, clientID string) (string, bool) {
	now := h.clock().UTC()
	h.onceMu.Lock()
	defer h.onceMu.Unlock()
	entry, ok := h.onceSecrets[handle]
	if !ok {
		return "", false
	}
	if now.After(entry.expiresAt) {
		delete(h.onceSecrets, handle)
		return "", false
	}
	if entry.sessionID != sessionID || entry.clientID != clientID {
		return "", false
	}
	delete(h.onceSecrets, handle)
	return entry.clientSecret, true
}

// Healthz 响应进程存活探针。
func (h *Handler) Healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

// Readyz 响应就绪探针并执行轻量只读数据库 Ping。
func (h *Handler) Readyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := h.cfg.Services.Maintenance.Ping(r.Context()); err != nil {
		h.logger.Error("就绪检查失败", "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (h *Handler) writeRateLimitOrBusy(w http.ResponseWriter, err error, jsonMode bool, recoveryURL string) bool {
	var rlErr *service.RateLimitError
	if errors.As(err, &rlErr) {
		reason := rateLimitReason(rlErr.Bucket)
		if jsonMode {
			w.Header().Set("Retry-After", strconv.FormatInt(rlErr.RetryAfterSeconds, 10))
			writeJSON(w, http.StatusTooManyRequests, true, map[string]any{
				"error": "rate_limited", "error_description": reason,
				"retry_after": rlErr.RetryAfterSeconds,
			})
		} else {
			h.renderRateLimit(w, "rate_limited", reason, "请在 "+rateLimitDuration(rlErr.RetryAfterSeconds)+"后重试。", rlErr.RetryAfterSeconds, recoveryURL, "返回操作页面")
		}
		return true
	}
	if errors.Is(err, service.ErrBcryptBusy) {
		w.Header().Set("Retry-After", "2")
		if jsonMode {
			writeJSON(w, http.StatusServiceUnavailable, true, map[string]string{"error": "temporarily_unavailable"})
		} else {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "服务繁忙，请稍后重试", http.StatusServiceUnavailable)
		}
		return true
	}
	return false
}

func (h *Handler) renderRateLimit(w http.ResponseWriter, code, reason, retryMessage string, seconds int64, recoveryURL, recoveryLabel string) {
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	h.renderPage(w, http.StatusTooManyRequests, "error.html", cspSameOrigin, map[string]any{
		"Title": "请求已限流", "ErrorCode": code, "ErrorMessage": reason, "RetryMessage": retryMessage,
		"RecoveryURL": recoveryURL, "RecoveryLabel": recoveryLabel,
	})
}

func rateLimitReason(bucket string) string {
	switch bucket {
	case "login", "login-totp-account", "passkey-start", "recovery", "login-settings", "login-settings-user", "password-change", "password-change-account":
		return "当前网络的密码校验次数已达上限。登录、改名和绑定邮箱共用此额度。"
	case "register":
		return "当前网络的注册提交次数已达上限。"
	case "email-ip":
		return "当前网络请求发送验证码的次数已达上限。"
	case "email-addr":
		return "此邮箱请求发送验证码的次数已达上限。"
	case "email-account":
		return "当前账户请求发送验证码的次数已达上限。"
	case "email-budget":
		return "邮件发送次数已达上限。"
	case "application-dns":
		return "此站点申请的 DNS 核验次数已达上限。"
	default:
		return "此操作的请求次数已达上限。"
	}
}

func rateLimitDuration(seconds int64) string {
	var parts []string
	if hours := seconds / 3600; hours > 0 {
		parts = append(parts, fmt.Sprintf("%d 小时", hours))
	}
	if minutes := seconds % 3600 / 60; minutes > 0 {
		parts = append(parts, fmt.Sprintf("%d 分", minutes))
	}
	if remaining := seconds % 60; remaining > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%d 秒", remaining))
	}
	return strings.Join(parts, " ")
}
