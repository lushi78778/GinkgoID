package architecture

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// TestLayerImports 只检查产品代码。集成测试允许跨层准备数据库和模拟服务。
func TestLayerImports(t *testing.T) {
	root := "../../src"
	// 每行列出该包允许直接依赖的内部包。装配入口负责连接所有层。
	allowed := map[string][]string{
		"provider":   {"identity", "storage", "model", "oidc"},
		"authweb":    {"provider", "oidc", "config", "identity", "storage", "mailer", "web", "model", "docs", "version", "view"},
		"storage":    {"config", "model", "migrations"},
		"identity":   {"mailer", "model", "storage", "upstream"},
		"upstream":   {"model"},
		"migrations": {},
		"version":    {},

		"config": {"model"},
		"model":  {}, "oidc": {}, "mailer": {}, "web": {}, "view": {},
	}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		layer, _, _ := strings.Cut(strings.TrimPrefix(filepath.ToSlash(rel), "internal/"), "/")
		if layer == "cmd" {
			return nil
		}
		deps, ok := allowed[layer]
		if !ok {
			t.Errorf("请为新包 %s 声明依赖边界", layer)
			return nil
		}
		files := token.NewFileSet()
		mode := parser.ImportsOnly
		if layer == "authweb" {
			mode = 0
		}
		file, err := parser.ParseFile(files, path, nil, mode)
		if err != nil {
			return err
		}
		if layer == "authweb" {
			checkWebCalls(t, files, file)
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if layer != "storage" && (name == "database/sql" || name == "modernc.org/sqlite" || name == "github.com/go-sql-driver/mysql") {
				t.Errorf("%s 直接依赖数据库 %s", path, name)
			}
			if strings.HasPrefix(name, "github.com/yuin/goldmark") {
				t.Errorf("%s 引入了构建期渲染器", path)
			}
			const module = "github.com/lushi78778/GinkgoID/"
			if !strings.HasPrefix(name, module) {
				continue
			}
			target := strings.TrimPrefix(name, module)
			target = strings.TrimPrefix(target, "src/")
			target = strings.TrimPrefix(target, "internal/")
			other, _, _ := strings.Cut(target, "/")
			if other != layer && !slices.Contains(deps, other) {
				t.Errorf("%s 不应依赖 %s", path, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// checkWebCalls 补充 import 无法发现的直接数据库操作。检查调用形式，不扫描
// 字符串和注释。URL.Query() 不带参数，不能把正常的协议参数解析当成数据库查询。
func checkWebCalls(t *testing.T, files *token.FileSet, file *ast.File) {
	t.Helper()
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "QueryRow", "Query", "Exec", "WithTx", "WithReadTx", "RetryTx":
			t.Errorf("%s：HTTP 层不应直接调用 %s，请使用领域入口", files.Position(sel.Pos()), sel.Sel.Name)
		}
		return true
	})
}
