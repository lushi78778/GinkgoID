// Package docs 加载由公开 Markdown 预生成的页面正文和接入指南目录。
package docs

import (
	"embed"
	"fmt"
	"html"
	"html/template"
	"strings"
)

//go:generate go run ./internal/docgen

//go:embed generated/terms.html generated/privacy.html generated/guide.html
var articles embed.FS

// GuideSection 表示开发者接入指南的二级章节导航项。
type GuideSection struct {
	ID    string
	Title string
}

// RenderArticle 渲染内嵌文档的正文，标题与部署资料由页面模板负责。
func RenderArticle(name string) (template.HTML, error) {
	htmlBody, _, err := renderArticle(name, "")
	return htmlBody, err
}

// RenderDeveloperGuide 在公开请求示例中使用配置的身份服务主机名，并渲染接入指南。
func RenderDeveloperGuide(issuerHost string) (template.HTML, error) {
	htmlBody, _, err := renderArticle("GinkgoID-开发者接入指南.md", issuerHost)
	return htmlBody, err
}

// RenderDeveloperGuideWithTOC 渲染开发者接入指南并返回二级章节目录。
func RenderDeveloperGuideWithTOC(issuerHost string) (template.HTML, []GuideSection, error) {
	return renderArticle("GinkgoID-开发者接入指南.md", issuerHost)
}

func renderArticle(name, issuerHost string) (template.HTML, []GuideSection, error) {
	var file string
	switch name {
	case "GinkgoID-账号服务协议.md":
		file = "generated/terms.html"
	case "GinkgoID-个人信息处理规则.md":
		file = "generated/privacy.html"
	case "GinkgoID-开发者接入指南.md":
		file = "generated/guide.html"
	default:
		return "", nil, fmt.Errorf("未知公开文档 %q", name)
	}
	data, err := articles.ReadFile(file)
	if err != nil {
		return "", nil, err
	}
	out := string(data)
	// 仅替换受控正文中的示例主机，文本与链接属性中的动态值都需要转义。
	if issuerHost != "" {
		out = strings.ReplaceAll(out, "id.example.org", html.EscapeString(issuerHost))
	}
	return template.HTML(out), extractH2Sections(out), nil
}

func extractH2Sections(renderedHTML string) []GuideSection {
	var sections []GuideSection
	rest := renderedHTML
	for {
		start := strings.Index(rest, `<h2 id="`)
		if start < 0 {
			break
		}
		rest = rest[start+len(`<h2 id="`):]
		idEnd := strings.Index(rest, `">`)
		if idEnd < 0 {
			break
		}
		id := rest[:idEnd]
		rest = rest[idEnd+2:]
		closeIdx := strings.Index(rest, `</h2>`)
		if closeIdx < 0 {
			break
		}
		title := html.UnescapeString(stripHTMLTags(rest[:closeIdx]))
		if id != "" && title != "" {
			sections = append(sections, GuideSection{ID: id, Title: title})
		}
		rest = rest[closeIdx+len(`</h2>`):]
	}
	return sections
}

func stripHTMLTags(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		if r == '<' {
			inTag = true
			continue
		}
		if r == '>' {
			inTag = false
			continue
		}
		if !inTag {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}
