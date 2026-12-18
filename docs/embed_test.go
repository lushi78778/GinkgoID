package docs

// 验证内嵌文档和接入指南输出。
// 观察文章标题、目录和图形如何由 Markdown 转为页面内容。

import (
	"strings"
	"testing"
)

func TestRenderDeveloperGuideWithTOCAndSVGDiagrams(t *testing.T) {
	rendered, sections, err := RenderDeveloperGuideWithTOC("id.ginkgo.test")
	if err != nil {
		t.Fatalf("RenderDeveloperGuideWithTOC failed: %v", err)
	}
	htmlStr := string(rendered)
	if len(sections) < 8 {
		t.Fatalf("expected at least 8 h2 sections, got %d: %+v", len(sections), sections)
	}
	if !strings.Contains(htmlStr, "https://id.ginkgo.test/.well-known/openid-configuration") {
		t.Fatal("expected issuer host replacement in rendered guide")
	}
	if !strings.Contains(htmlStr, "https://id.ginkgo.test/revoke") {
		t.Fatal("expected /revoke endpoint in rendered guide")
	}
	if count := strings.Count(htmlStr, `<svg class="diagram-svg"`); count != 2 {
		t.Fatalf("expected 2 rendered SVG sequence diagrams, got %d", count)
	}
	_, firstDiagram, _ := strings.Cut(htmlStr, `<svg class="diagram-svg"`)
	firstDiagram, _, _ = strings.Cut(firstDiagram, "</svg>")
	if strings.Contains(firstDiagram, `viewBox="0 0 708 `) {
		t.Fatal("expected Diagram 1 SVG width to expand dynamically beyond 708px to prevent right-edge text clipping")
	}
	if strings.Contains(htmlStr, "GINKGOID_MERMAID_DIAGRAM_") {
		t.Fatal("unreplaced mermaid diagram placeholder found")
	}
	if strings.Contains(htmlStr, `style="`) {
		t.Fatal("rendered HTML must not contain inline style attributes (strict CSP)")
	}
}

func TestGuideHostAndDocumentBoundary(t *testing.T) {
	guide, err := RenderDeveloperGuide("[::1]:8443")
	if err != nil || !strings.Contains(string(guide), `href="https://[::1]:8443/authorize"`) {
		t.Fatalf("IPv6 链接不正确 %v", err)
	}
	guide, err = RenderDeveloperGuide(`a"><b>test</b>`)
	if err != nil || strings.Contains(string(guide), "<b>test</b>") || !strings.Contains(string(guide), "&lt;b&gt;test&lt;/b&gt;") {
		t.Fatalf("动态主机名未正确转义 %v", err)
	}
	if _, err := RenderArticle("README.md"); err == nil {
		t.Fatal("非公开源文不能作为站内正文读取")
	}
}

// 正式规则应直接说明实际注销期限和撤销票据。
func TestPublishedLegalArticles(t *testing.T) {
	for _, name := range []string{"GinkgoID-账号服务协议.md", "GinkgoID-个人信息处理规则.md"} {
		body, err := RenderArticle(name)
		if err != nil || strings.Contains(string(body), "测试站适用说明") || !strings.Contains(string(body), "15 天") || !strings.Contains(string(body), "撤销票据") {
			t.Fatalf("正式协议正文不完整 %s: %v", name, err)
		}
	}
}
