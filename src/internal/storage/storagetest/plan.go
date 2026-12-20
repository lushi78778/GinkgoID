package storagetest

import (
	"slices"
	"strings"
	"testing"

	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

// Explain 直接检查生产 SQL 的访问路径。只保留索引和扫描信息，不记录参数、
// 原始 SQL 或 MySQL 展开后的条件。不要把估算行数或完整计划作为跨版本契约。
func Explain(t *testing.T, s *storage.Store, query string, args ...any) string {
	t.Helper()
	prefix := "EXPLAIN QUERY PLAN "
	if s.Driver() == storage.DriverMySQL {
		prefix = "EXPLAIN FORMAT=TRADITIONAL "
	}
	rows, err := s.Query(t.Context(), prefix+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	data := make([]*string, len(cols))
	dest := make([]any, len(cols))
	for i := range data {
		dest[i] = &data[i]
	}
	var steps []string
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			t.Fatal(err)
		}
		var fields []string
		for i, name := range cols {
			if data[i] == nil {
				continue
			}
			switch name {
			case "detail":
				fields = append(fields, *data[i])
			case "table", "type", "key", "Extra":
				fields = append(fields, name+"="+*data[i])
			}
		}
		steps = append(steps, strings.Join(fields, " "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(steps) == 0 {
		t.Fatal("缺少执行计划")
	}
	// SQLite 可能为批量参数重复报告相同的过滤步骤，折叠连续重复项以便阅读。
	plan := strings.Join(slices.Compact(steps), " | ")
	t.Logf("plan: %s", plan)
	return plan
}
