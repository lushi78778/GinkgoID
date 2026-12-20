package authweb

import (
	"github.com/lushi78778/GinkgoID/docs"
)

// 公开文档的站点参数由当前实例提供，正文使用随程序构建的产物。
func (a *handler) documentPage(p *page, path string) error {
	switch path {
	case "/developers":
		body, sections, err := docs.RenderDeveloperGuideWithTOC(a.host)
		if err != nil {
			return err
		}
		p.Screen, p.Article, p.GuideSections = "guide", body, sections
		p.Issuer, p.OIDCEnabled = a.origin, a.signing != nil
		p.Portal = a.cfg.PortalEnabled
	case "/terms", "/privacy":
		name := "GinkgoID-账号服务协议.md"
		p.Version = a.cfg.TermsVersion
		p.DocumentTitle = "GinkgoID 账号服务协议"
		if path == "/privacy" {
			name = "GinkgoID-个人信息处理规则.md"
			p.Version = a.cfg.PrivacyPolicyVersion
			p.PrivacyDocument = true
			p.DocumentTitle = "GinkgoID 个人信息处理规则"
		}
		// 站点地址以数据库登记的 issuer 为准，联系信息仅采用运维明确配置的公开值。
		p.Issuer, p.LegalEffectiveDate = a.origin, a.cfg.LegalEffectiveDate
		if p.LegalEffectiveDate == "" {
			// 默认沿用各文档的修订日期，显式部署值可覆盖。
			p.LegalEffectiveDate = p.Version
		}
		p.PrivacyController, p.PrivacyContact = a.cfg.PrivacyController, a.cfg.PrivacyContactEmail
		p.PrivacyStorage, p.PrivacyMail = a.cfg.PrivacyStorage, a.cfg.PrivacyMailDelivery
		p.PrivacyDistribution = a.cfg.PrivacyDistribution
		body, err := docs.RenderArticle(name)
		if err != nil {
			return err
		}
		p.Screen, p.Article = "article", body
	}
	return nil
}
