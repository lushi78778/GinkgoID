package handler

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

// Terms 渲染公开账号服务协议页面。
func (h *Handler) Terms(w http.ResponseWriter, _ *http.Request) {
	h.renderPolicy(w, "terms.html", "账号服务协议", h.cfg.TermsVersion, h.termsHTML)
}

// Privacy 渲染公开个人信息处理规则页面。
func (h *Handler) Privacy(w http.ResponseWriter, _ *http.Request) {
	h.renderPolicy(w, "privacy.html", "个人信息处理规则", h.cfg.PrivacyPolicyVersion, h.privacyHTML)
}

func (h *Handler) renderPolicy(w http.ResponseWriter, name, title, version string, body template.HTML) {
	local, domain, _ := strings.Cut(h.cfg.PrivacyContactEmail, "@")
	h.renderPage(w, http.StatusOK, name, cspSameOrigin, map[string]any{
		"Title":               title,
		"PolicyBody":          body,
		"Draft":               version == "local-draft",
		"ServiceAddress":      h.cfg.Issuer,
		"LegalEffectiveDate":  h.cfg.LegalEffectiveDate,
		"PrivacyController":   h.cfg.PrivacyController,
		"PrivacyContactEmail": h.cfg.PrivacyContactEmail,
		"PrivacyContactLink":  "mailto:" + url.QueryEscape(local) + "@" + domain,
		"PrivacyStorage":      h.cfg.PrivacyStorage,
		"PrivacyDistribution": h.cfg.PrivacyDistribution,
		"EnableOfflineAccess": h.cfg.EnableOfflineAccess,
	})
}
