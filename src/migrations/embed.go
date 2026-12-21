// Package migrations 内嵌两种引擎各自的单文件迁移脚本。
package migrations

import "embed"

// FS 提供按版本分段的 SQL，迁移器只执行目标引擎尚未应用的段。
//
//go:embed sqlite.sql mysql.sql
var FS embed.FS
