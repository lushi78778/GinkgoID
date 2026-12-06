// Package web 通过 embed.FS 嵌入 GinkgoID 的 HTML 模板与同源静态资源。
package web

import "embed"

// FS 保存内嵌的服务端 HTML 模板与同源静态样式、脚本文件。
//
//go:embed templates/*.html static/*
var FS embed.FS
