package testargs

// 检查测试入口识别包路径，区分测试选项及其值的约定。
// 用参数列表直接验证整理结果，隔离运行 go test 时的外部因素。

import (
	"slices"
	"testing"
)

func TestWithPackages(t *testing.T) {
	for _, tc := range []struct{ args, want []string }{
		{[]string{"-run", "TestX"}, []string{"-run", "TestX", "./..."}},
		{[]string{"./src/...", "-run=TestX"}, []string{"-run=TestX", "./src/..."}},
		{[]string{"-coverprofile", "./cover.out", "example.org/project/src"}, []string{"-coverprofile", "./cover.out", "example.org/project/src"}},
		{[]string{"-race", "-args", "./fixture"}, []string{"-race", "./...", "-args", "./fixture"}},
	} {
		if got := WithPackages(tc.args, "example.org/project", "./..."); !slices.Equal(got, tc.want) {
			t.Errorf("WithPackages(%v) = %v; want %v", tc.args, got, tc.want)
		}
	}
}
