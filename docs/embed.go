// Package docs 提供与仓库文档同源的协议和隐私规则正文。
package docs

import "embed"

// Policies 包含公开网页需要的两份 Markdown 正文。
//
//go:embed GinkgoID-账号服务协议.md GinkgoID-个人信息处理规则.md
var Policies embed.FS
