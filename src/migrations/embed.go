// Package migrations 内嵌双引擎迁移脚本。两套目录共享逻辑版本号，各自计算校验和。
package migrations

import "embed"

// FS 包含 sqlite/ 与 mysql/ 两个迁移目录，文件名为 NNNN_name.sql。
//
//go:embed sqlite/*.sql mysql/*.sql
var FS embed.FS
