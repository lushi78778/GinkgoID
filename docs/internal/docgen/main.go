// 命令 docgen 在 docs 目录生成站内文章。显式列出公开源文件，避免收录本地部署核对表。
package main

import (
	"bytes"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
)

func main() {
	check := flag.Bool("check", false, "只核对已生成的正文")
	flag.Parse()
	if !*check {
		if err := os.MkdirAll("generated", 0755); err != nil {
			log.Fatal(err)
		}
	}
	for _, item := range []struct{ source, target string }{
		{"GinkgoID-账号服务协议.md", "generated/terms.html"},
		{"GinkgoID-个人信息处理规则.md", "generated/privacy.html"},
		{"GinkgoID-开发者接入指南.md", "generated/guide.html"},
	} {
		source, err := os.ReadFile(item.source)
		if err != nil {
			log.Fatal(err)
		}
		body, err := render(item.source, source)
		if err != nil {
			log.Fatal(err)
		}
		if *check {
			old, err := os.ReadFile(item.target)
			if err != nil || !bytes.Equal(old, body) {
				log.Fatalf("%s 与源文不一致，请在项目根目录执行 go generate ./docs", item.target)
			}
			continue
		}
		if err := os.WriteFile(item.target, body, 0644); err != nil {
			log.Fatal(err)
		}
	}
}

func render(name string, source []byte) ([]byte, error) {
	_, body, _ := bytes.Cut(source, []byte("\n"))
	body = bytes.ReplaceAll(body, []byte("](GinkgoID-账号服务协议.md)"), []byte("](/terms)"))
	body = bytes.ReplaceAll(body, []byte("](GinkgoID-个人信息处理规则.md)"), []byte("](/privacy)"))

	text, diagrams := extractMermaidBlocks(string(body))
	var rendered bytes.Buffer
	md := goldmark.New(
		goldmark.WithExtensions(extension.Table),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
	if err := md.Convert([]byte(text), &rendered); err != nil {
		return nil, fmt.Errorf("渲染文档 %s: %w", name, err)
	}

	out := rendered.String()
	for i, svg := range diagrams {
		placeholder := fmt.Sprintf("<p>GINKGOID_MERMAID_DIAGRAM_%d</p>", i)
		out = strings.Replace(out, placeholder, svg, 1)
	}

	// Goldmark 禁用原生 HTML 与危险 URL；SVG 仅由受控纯 Go 渲染器转义生成。
	return []byte(out), nil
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
