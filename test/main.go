// 命令 test 将集中存放的测试文件交给各自的 Go 包执行。
package main

// 从独立 test 目录启动 OP 测试。
// 测试入口构造 Go overlay，把测试文件映射进源码包，让测试能使用包内标识符，源码目录仍可独立阅读。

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
	if len(args) > 0 {
		switch args[0] {
		case "op":
			args = args[1:]
		case "demo":
			return fmt.Errorf("Demo 测试请在独立的 GinkgoID-Demo-OIDC-RP 仓库运行 go run ./test -race ./...")
		}
	}

	root, err := os.Getwd()
	if err != nil {
		return err
	}
	overlay, err := testOverlay(root)
	if err != nil {
		return err
	}
	temp, err := os.MkdirTemp("", "ginkgoid-go-test-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)

	overlayPath := filepath.Join(temp, "overlay.json")
	if err := os.WriteFile(overlayPath, overlay, 0600); err != nil {
		return err
	}

	goArgs := append([]string{"test", "-overlay", overlayPath}, testargs.WithPackages(args, "github.com/lushi78778/GinkgoID", "./...")...)
	cmd := exec.Command("go", goArgs...)
	cmd.Dir = root
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("运行 OP 测试失败: %w", err)
	}
	return nil
}

func testOverlay(root string) ([]byte, error) {
	// testdata 下的相对路径与目标包路径一致。overlay 只对本次 go test 生效。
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
