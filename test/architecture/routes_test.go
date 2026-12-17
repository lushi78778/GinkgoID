package architecture

// 校验 1.x 路由安全域注册表：每条路由必须声明有效安全域且不重复；
// 路由只能登记在 router.routeTable 中，绕过路由表直接向 ServeMux 注册字面量路径会使 CI 失败。

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestRouterRegistersRoutesOnlyThroughTable 扫描 router 包源码，禁止在路由表之外直接调用 mux.HandleFunc/Handle。
func TestRouterRegistersRoutesOnlyThroughTable(t *testing.T) {
	dir := "../../src/internal/router"
	registrations := 0
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				return true
			}
			if ident, ok := sel.X.(*ast.Ident); !ok || ident.Name != "mux" {
				return true
			}
			registrations++
			if len(call.Args) == 0 {
				t.Errorf("%s: 路由注册缺少参数", fset.Position(call.Pos()))
				return true
			}
			if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if pattern, err := strconv.Unquote(lit.Value); err == nil {
					t.Errorf("%s: 路由 %q 绕过了安全域路由表，请登记到 routeTable 并声明安全域", fset.Position(call.Pos()), pattern)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if registrations == 0 {
		t.Fatal("未在 router 包发现任何路由注册调用，检查可能已失效")
	}
}
