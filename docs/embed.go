// Package docs 提供与仓库文档同源的协议和隐私规则正文。
package docs

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

// articles 包含公开网页需要的 Markdown 正文。
//
//go:embed GinkgoID-账号服务协议.md GinkgoID-个人信息处理规则.md RP-Demo-服务协议.md GinkgoID-开发者接入指南.md
var articles embed.FS

// RenderArticle 渲染内嵌文档的正文，标题与部署资料由页面模板负责。
func RenderArticle(name string) (template.HTML, error) {
	return renderArticle(name, "")
}

// RenderDeveloperGuide uses the configured identity service host in public request examples.
func RenderDeveloperGuide(issuerHost string) (template.HTML, error) {
	return renderArticle("GinkgoID-开发者接入指南.md", issuerHost)
}

func renderArticle(name, issuerHost string) (template.HTML, error) {
	source, err := articles.ReadFile(name)
	if err != nil {
		return "", fmt.Errorf("读取文档 %s: %w", name, err)
	}
	_, body, _ := bytes.Cut(source, []byte("\n"))
	if issuerHost != "" {
		body = bytes.ReplaceAll(body, []byte("id.example.org"), []byte(issuerHost))
	}
	body = bytes.ReplaceAll(body, []byte("](GinkgoID-账号服务协议.md)"), []byte("](/terms)"))
	body = bytes.ReplaceAll(body, []byte("](GinkgoID-个人信息处理规则.md)"), []byte("](/privacy)"))
	var rendered bytes.Buffer
	if err := goldmark.New(goldmark.WithExtensions(extension.Table)).Convert(body, &rendered); err != nil {
		return "", fmt.Errorf("渲染文档 %s: %w", name, err)
	}
	// Goldmark 禁用原生 HTML 与危险 URL。部署字段由页面模板另外转义。
	return template.HTML(rendered.String()), nil
}
