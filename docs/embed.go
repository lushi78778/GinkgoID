// Package docs 提供与仓库文档同源的协议、隐私规则与开发者接入指南正文。
package docs

// 将仓库内随二进制发布的 Markdown 转成站内文章。
// 接入指南另外提取二级标题和 Mermaid 图。Handler 得到正文和目录，模板负责页面布局。

import (
	"bytes"
	"embed"
	"fmt"
	"html"
	"html/template"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
)

// articles 包含公开网页需要的 Markdown 正文。
//
//go:embed GinkgoID-账号服务协议.md GinkgoID-个人信息处理规则.md GinkgoID-开发者接入指南.md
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
	source, err := articles.ReadFile(name)
	if err != nil {
		return "", nil, fmt.Errorf("读取文档 %s: %w", name, err)
	}
	_, body, _ := bytes.Cut(source, []byte("\n"))
	if issuerHost != "" {
		body = bytes.ReplaceAll(body, []byte("id.example.org"), []byte(issuerHost))
	}
	body = bytes.ReplaceAll(body, []byte("](GinkgoID-账号服务协议.md)"), []byte("](/terms)"))
	body = bytes.ReplaceAll(body, []byte("](GinkgoID-个人信息处理规则.md)"), []byte("](/privacy)"))

	text, diagrams := extractMermaidBlocks(string(body))
	var rendered bytes.Buffer
	md := goldmark.New(
		goldmark.WithExtensions(extension.Table),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
	if err := md.Convert([]byte(text), &rendered); err != nil {
		return "", nil, fmt.Errorf("渲染文档 %s: %w", name, err)
	}

	out := rendered.String()
	for i, svg := range diagrams {
		placeholder := fmt.Sprintf("<p>GINKGOID_MERMAID_DIAGRAM_%d</p>", i)
		out = strings.Replace(out, placeholder, svg, 1)
	}
	sections := extractH2Sections(out)
	// Goldmark 禁用原生 HTML 与危险 URL；SVG 仅由受控纯 Go 渲染器转义生成。
	return template.HTML(out), sections, nil
}

func extractMermaidBlocks(md string) (string, []string) {
	lines := strings.Split(md, "\n")
	var out []string
	var diagrams []string
	inMermaid := false
	var buf []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inMermaid && trimmed == "```mermaid" {
			inMermaid = true
			buf = buf[:0]
			continue
		}
		if inMermaid && trimmed == "```" {
			inMermaid = false
			src := strings.Join(buf, "\n")
			if svg, ok := renderMermaidSequenceSVG(src, len(diagrams)); ok {
				out = append(out, "", fmt.Sprintf("GINKGOID_MERMAID_DIAGRAM_%d", len(diagrams)), "")
				diagrams = append(diagrams, svg)
			} else {
				out = append(out, "```text", src, "```")
			}
			continue
		}
		if inMermaid {
			buf = append(buf, line)
		} else {
			out = append(out, line)
		}
	}
	if inMermaid {
		out = append(out, "```mermaid")
		out = append(out, buf...)
	}
	return strings.Join(out, "\n"), diagrams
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
