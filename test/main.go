// 命令 test 将集中存放的测试文件交给各自的 Go 包执行。
package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	modules := []string{".", "demo-oidc-rp"}
	if len(args) > 0 {
		switch args[0] {
		case "op":
			modules, args = modules[:1], args[1:]
		case "demo":
			modules, args = modules[1:], args[1:]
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

	for _, module := range modules {
		if module == "demo-oidc-rp" {
			cmd := exec.Command("go", append([]string{"run", "./test"}, args...)...)
			cmd.Dir = filepath.Join(root, module)
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("运行 %s 模块测试失败: %w", module, err)
			}
			continue
		}
		goArgs := append([]string{"test", "-overlay", overlayPath}, args...)
		hasPkg := false
		for _, a := range args {
			if !strings.HasPrefix(a, "-") {
				hasPkg = true
				break
			}
		}
		if !hasPkg {
			goArgs = append(goArgs, "./...")
		}
		cmd := exec.Command("go", goArgs...)
		cmd.Dir = filepath.Join(root, module)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("运行 %s 模块测试失败: %w", module, err)
		}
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
