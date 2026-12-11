// 命令 test 将 demo-oidc-rp/test/testdata 中的测试文件通过 -overlay 交给对应 Go 包执行。
package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/lushi78778/GinkgoID/test/testargs"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	overlay, err := testOverlay(root)
	if err != nil {
		return err
	}
	temp, err := os.MkdirTemp("", "ginkgoid-demo-go-test-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)

	overlayPath := filepath.Join(temp, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0600); err != nil {
		return err
	}
	goArgs := append([]string{"test", "-overlay", overlayPath}, testargs.WithPackages(args, "github.com/lushi78778/GinkgoID/demo-oidc-rp", "./src/...")...)
	cmd := exec.Command("go", goArgs...)
	cmd.Dir = root
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("运行 demo-oidc-rp 测试失败: %w", err)
	}
	return nil
}

func testOverlay(root string) ([]byte, error) {
	cases := filepath.Join(root, "test", "testdata")
	replace := make(map[string]string)
	err := filepath.WalkDir(cases, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		relative, err := filepath.Rel(cases, path)
		if err != nil {
			return err
		}
		target := filepath.Join(root, relative)
		if _, err := os.Stat(filepath.Dir(target)); err != nil {
			return fmt.Errorf("测试文件 %s 的目标包路径不可用: %w", relative, err)
		}
		replace[target] = path
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(replace) == 0 {
		return nil, fmt.Errorf("在 %s 中未找到 Go 测试文件", cases)
	}
	return json.Marshal(struct {
		Replace map[string]string
	}{Replace: replace})
}
