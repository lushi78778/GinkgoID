package main

import (
	"strings"
	"testing"
)

func TestArticleRendering(t *testing.T) {
	source := []byte("# 标题\n\n[协议](GinkgoID-账号服务协议.md) [隐私](GinkgoID-个人信息处理规则.md)\n\n<script>alert(1)</script>\n\n[链接](javascript:example)\n")
	body, err := render("sample.md", source)
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	if !strings.Contains(s, `href="/terms"`) || !strings.Contains(s, `href="/privacy"`) || strings.Contains(s, "<script>") || strings.Contains(s, "javascript:") || strings.Contains(s, "标题") {
		t.Fatalf("正文渲染错误 %s", s)
	}
}
