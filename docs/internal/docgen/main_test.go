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

func TestRevisionVersion(t *testing.T) {
	for _, date := range []string{"2026-12-14", "2024-02-29"} {
		v, err := revisionVersion([]byte("# 标题\n\n修订日期：" + date + "\n\n正文"))
		if err != nil || v != date {
			t.Fatal(v, err)
		}
	}
	for _, s := range []string{"", "# 标题\n\n修订日期：2026-02-29", "# 标题\n\n修订日期：2026-12-14\n修订日期：2026-12-15"} {
		if _, err := revisionVersion([]byte(s)); err == nil {
			t.Fatal("接受无效修订日期")
		}
	}
}
