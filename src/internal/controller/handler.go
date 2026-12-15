package controller

// 组装 HTTP 层依赖，统一页面渲染、JSON 响应和错误提示。
// 请求进来先辨认载体并拒绝歧义，再将规范的入参交给服务。响应在这里选择 HTML、JSON 或跳转。

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/service"
)

// releaseVersion 与发布标签一致。服务版本和用户同意的协议、隐私规则版本独立维护。
const releaseVersion = "v1.4.0-alpha.1"

const (
	cookieSession        = "__Host-ginkgo_session"
	cookieBrowser        = "__Host-ginkgo_browser"
	cookieForm           = "__Host-ginkgo_form"
	cookieFlowPrefix     = "__Host-ginkgo_flow_"
	cookieRegisterPrefix = "__Host-ginkgo_register_"

	maxBodyBytes   = 16 << 10 // 16 KiB。
	maxOnceEntries = 64
	onceSecretTTL  = 60 * time.Second

	cspCrossRedirect     = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'self'; script-src 'self'; img-src 'self'"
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

// 启动时读取公开资源并分别计算版本。运行期间只读，修改单个脚本不会使其他资源的缓存失效。
type staticAsset struct {
	Version     string
	contentType string
	body        []byte
}

// Handler 封装全部 OIDC 协议端点、浏览器交互页与管理员页面/API 的 HTTP 处理方法。
type Handler struct {
	cfg                    Config
	origin                 string
	templates              map[string]*template.Template
	clock                  func() time.Time
	logger                 *slog.Logger
	assets                 map[string]staticAsset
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
		"external.html", "login.html", "register.html", "consent.html",
		"admin_auth.html", "account.html", "closure.html", "account_username.html", "account_password.html", "account_email.html", "account_login_methods.html",
		"admin_clients.html", "admin_users.html",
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
	assets := make(map[string]staticAsset)
	for _, name := range []string{"app.css", "logo.png", "ui.js", "browser-init.js", "passkeys.js", "applications.js"} {
		data, err := fs.ReadFile(cfg.WebFS, "static/"+name)
		if err != nil {
			return nil, fmt.Errorf("读取静态资源 %s: %w", name, err)
		}
		digest := sha256.Sum256(data)
		media := "application/javascript; charset=utf-8"
		if strings.HasSuffix(name, ".css") {
			media = "text/css; charset=utf-8"
		} else if name == "logo.png" {
			media = "image/png"
		}
		assets[name] = staticAsset{Version: fmt.Sprintf("%x", digest[:8]), contentType: media, body: data}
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
		assets:                 assets,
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
	data["ReleaseVersion"] = releaseVersion
	data["TermsVersion"] = h.cfg.TermsVersion
	data["PrivacyPolicyVersion"] = h.cfg.PrivacyPolicyVersion
	data["AllowRegistration"] = h.cfg.AllowRegistration
	data["PrivacyMailDelivery"] = h.cfg.PrivacyMailDelivery
	data["Providers"] = h.cfg.Services.Account.ExternalProviders()
	data["Assets"] = h.assets
	data["Page"] = strings.TrimSuffix(name, ".html")

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	var buf bytes.Buffer
	if err := h.templates[name].ExecuteTemplate(&buf, "layout", data); err != nil {
		h.logger.Error("渲染模板失败", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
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
	var target, label string
	switch code {
	case "domain_unverified", "dns_unavailable", "developer_approval_required":
		target, label = "/account/apps", "返回我的接入申请"
	case "csrf_failed", "login_required", "unauthenticated":
		target, label = "/login", "重新登录"
	}
	h.renderPage(w, status, "error.html", cspSameOrigin, map[string]any{
		"Title":        "错误",
		"ErrorCode":    code,
		"ErrorMessage": msg, "RecoveryURL": target, "RecoveryLabel": label,
	})
}

func writeJSON(w http.ResponseWriter, status int, noStore bool, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		data = []byte(`{"error":"server_error"}`)
		status = http.StatusInternalServerError
		noStore = true
	}
	w.Header().Set("Content-Type", "application/json")
	if noStore {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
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
	case "login", "login-password-account", "recovery-account", "login-totp-account", "passkey-start", "recovery", "login-settings", "login-settings-user", "password-change", "password-change-account":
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
