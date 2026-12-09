package handler

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/lushi78778/GinkgoID/docs"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

func policyHTML(name string) (template.HTML, error) {
	source, err := docs.Policies.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("读取协议 %s: %w", name, err)
	}
	// 页面模板负责标题和部署资料，正文由仓库 Markdown 提供。
	_, body, _ := bytes.Cut(source, []byte("\n"))
	body = bytes.ReplaceAll(body, []byte("](GinkgoID-账号服务协议.md)"), []byte("](/terms)"))
	body = bytes.ReplaceAll(body, []byte("](GinkgoID-个人信息处理规则.md)"), []byte("](/privacy)"))
	var rendered bytes.Buffer
	if err := goldmark.New(goldmark.WithExtensions(extension.Table)).Convert(body, &rendered); err != nil {
		return "", fmt.Errorf("渲染协议 %s: %w", name, err)
	}
	// Goldmark 禁用原生 HTML 与危险 URL。实际部署的资料由 html/template 转义。
	return template.HTML(rendered.String()), nil
}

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
		"EnableOfflineAccess": h.cfg.EnableOfflineAccess,
	})
}
