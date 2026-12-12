// Package web 通过 embed.FS 嵌入 GinkgoID 的 HTML 模板与同源静态资源。
package web

// 将 Go HTML 模板和静态资源嵌入二进制。
// Handler 渲染页面时从内嵌文件系统加载模板，静态资源路由也从这里读取构建后的文件。

import "embed"

// FS 保存内嵌的服务端 HTML 模板与同源静态样式、脚本文件。
//
//go:embed templates/*.html static/*
var FS embed.FS
