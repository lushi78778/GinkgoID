package model

import (
	"regexp"
	"strings"
)

var policeFilingPattern = regexp.MustCompile(`公网安备\s*([0-9]{14})\s*号$`)

// PoliceFilingURL 为标准公安备案编号生成查询地址，其他格式链接到查询入口。
func PoliceFilingURL(record string) string {
	const base = "https://beian.mps.gov.cn/"
	if match := policeFilingPattern.FindStringSubmatch(strings.TrimSpace(record)); match != nil {
		return base + "#/query/webSearch?code=" + match[1]
	}
	return base
}
