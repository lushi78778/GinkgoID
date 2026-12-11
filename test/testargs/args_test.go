package testargs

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
