package authweb

import (
	"bytes"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"strconv"

	"github.com/lushi78778/GinkgoID/docs"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/model"
	"github.com/lushi78778/GinkgoID/src/internal/provider"
	"github.com/lushi78778/GinkgoID/src/internal/version"
	"github.com/lushi78778/GinkgoID/src/internal/view"
)

type page struct {
	ReleaseVersion    string
	DemoURL           string
	GuideSections     []docs.GuideSection
	OIDCEnabled       bool
	Restart           string
	Receipt, Deadline string
	ICPRecordNumber   string
	PSBRecordNumber   string
	PSBRecordURL      string
	ExportAllowed     bool
	managementPage
	Profile, Offline                      bool
	Scope, Hint, ReturnURI, State         string
	Applications                          []string
	CanManageAuthorizations               bool
	MaskedEmail, CreatedAt, CreatedISO    string
	CanChangeEmail                        bool
	emailHandle                           string
	Passkeys                              []identity.PasskeySummary
	Providers                             map[string]bool
	Provider, Mode, Submit, Resend        string
	Admin, CanRecover                     bool
	CanEnroll, HasTOTP                    bool
	Screen, Name, Message, Email, Subject string
	Enroll                                identity.Enrollment
	EnrollQR                              template.URL
	Registration                          bool
	Article                               template.HTML
	Version, DocumentTitle                string
	ApplicationPrivacy                    string
	PrivacyDocument                       bool
	Issuer, LegalEffectiveDate            string
	PrivacyController, PrivacyContact     string
	PrivacyStorage, PrivacyMail           string
	PrivacyDistribution                   string
	CSRF                                  func(string) string

	EmailRecipient, EmailContact, EmailPurpose string
}

// BrowserTitle 让键盘和读屏用户区分多步表单。标签页和浏览器历史中不拼接账号或票据。
func (p *page) BrowserTitle() string {
	switch p.Screen {
	case "home":
		return "GinkgoID"
	case "article":
		return p.DocumentTitle
	case "apps":
		if p.Admin {
			return "接入审核与客户端管理 · GinkgoID"
		}
		return "开发者门户 · GinkgoID"
	case "external":
		if p.Mode == "signup" {
			return "第三方注册 · GinkgoID"
		}
		return "确认绑定 · GinkgoID"
	}
	if title := screenTitles[p.Screen]; title != "" {
		return title + " · GinkgoID"
	}
	return "账号中心 · GinkgoID"
}

var screenTitles = map[string]string{
	"login":          "登录",
	"password":       "输入密码",
	"verify":         "验证身份",
	"recover":        "恢复双重验证",
	"register":       "注册账号",
	"confirm":        "验证邮箱并注册",
	"forgot":         "重置密码",
	"forgot-confirm": "设置新密码",
	"enroll":         "设置动态验证码",
	"retry":          "设置未完成",
	"setup":          "初始化管理员",
	"setup-confirm":  "设置管理员密码",
	"account":        "我的账号",
	"email-change":   "验证新邮箱",
	"security-error": "账号安全",
	"privacy":        "个人数据与注销",
	"closure":        "注销进度",
	"consent":        "确认授权",
	"end":            "确认退出",
	"guide":          "开发者接入指南",
	"users":          "账号管理",
	"audit":          "操作审计",
	"secret":         "保存客户端密钥",
	"manage-error":   "管理操作未完成",
}

// 已写出重定向、JSON 或下载内容时，处理器会保留空 Screen，避免二次写响应。
func (a *handler) respondPage(w http.ResponseWriter, r *http.Request, p *page, err error) {
	hdr := w.Header()
	path := r.URL.Path
	if r.Method == "POST" {
		switch path {
		case "/register/send", "/register":
			p.Restart = "/register"
		case "/forgot/send", "/forgot":
			p.Restart = "/forgot"
		case "/identify":
			p.Restart = "/login"
		case "/setup/send":
			p.Restart = "/setup"
		case "/developer", "/admin/apps", "/admin/users", "/closure":
			p.Restart = path
		}
	}
	if err != nil {
		status := 400
		var budget *identity.BudgetExceededError
		var field identity.FieldError
		switch {
		case errors.As(err, &field):
			p.Message = field.Error()
		case errors.Is(err, identity.ErrInvalidState), errors.Is(err, identity.ErrLastAdmin):
			p.Message = "状态已变化或当前条件不允许该操作，请刷新后核对。"
		case errors.Is(err, identity.ErrForbidden) && p.Path != "":
			status = 403
			p.Message = "权限不足或强认证已过期，请在五分钟内完成操作。"
		case errors.Is(err, identity.ErrHasherBusy):
			status = http.StatusServiceUnavailable
			hdr.Set("Retry-After", "1")
			p.Message = "密码验证繁忙，请稍后重试。"
		case errors.As(err, &budget):
			status = 429
			hdr.Set("Retry-After", strconv.FormatInt(budget.RetryAfter, 10))
			p.Message = "操作过于频繁，请稍后重试。"
		case errors.Is(err, identity.ErrUsernameTaken):
			p.Message = "用户名已被使用，请换一个。"
		case errors.Is(err, provider.ErrClient), errors.Is(err, provider.ErrGrant), errors.Is(err, provider.ErrLogin):
			p.Message = "授权已过期或无效，请从应用重新发起。"
		case errors.Is(err, identity.ErrInvalidInput):
			p.Message = "请检查用户名、密码和必填项。"
		case errors.Is(err, identity.ErrInvalidCode):
			p.Message = "验证码无效或已过期。"
		case errors.Is(err, identity.ErrExternalUnbound):
			p.Message = "该第三方账号尚未关联本站账号，请先使用此平台注册，或登录已有账号后再绑定。"
		case errors.Is(err, identity.ErrNotFound), errors.Is(err, identity.ErrInvalidToken), errors.Is(err, identity.ErrInvalidCredentials), errors.Is(err, identity.ErrForbidden), errors.Is(err, identity.ErrEmailTaken):
			p.Message = "验证未通过，请检查输入或重新登录。"
		default:
			status = 503
			p.Message = "服务暂时不可用，请稍后重试。"
		}
		if r.Header.Get("Accept") == "application/json" {
			hdr.Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": p.Message})
			return
		}
		if p.Screen == "" {
			p.Screen = "login"
		}
		a.render(w, p, status)
		return
	}
	if p.Screen != "" {
		a.render(w, p, 200)
	}
}

func (a *handler) render(w http.ResponseWriter, p *page, status int) {
	p.ReleaseVersion = version.Release
	p.ICPRecordNumber = a.cfg.ICPRecordNumber
	p.PSBRecordNumber = a.cfg.PSBRecordNumber
	p.PSBRecordURL = model.PoliceFilingURL(p.PSBRecordNumber)
	p.EnrollQR = view.TOTPQRCode(p.Enroll.Account, p.Enroll.Secret)
	var b bytes.Buffer
	if err := a.tmpl.Execute(&b, p); err != nil {
		http.Error(w, "页面暂不可用", 500)
		return
	}
	if p.EnrollQR != "" {
		// 仅在已授权的登记响应上允许内嵌图片，保留页面原有 CSP。
		csp := w.Header().Get("Content-Security-Policy")
		w.Header().Set("Content-Security-Policy", csp+"; img-src 'self' data:")
	}
	if len(a.providers) > 0 && (p.Screen == "login" || p.Screen == "register" || p.Screen == "account") {
		// 发起第三方 OAuth 授权的表单会 303 重定向至上游源；Chromium/WebKit 依据发起页的 form-action 校验重定向链。
		for _, v := range a.providers {
			allowCallback(w, v.client.AuthorizeOrigin())
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}
