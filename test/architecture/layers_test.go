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
		"authweb":    {"provider", "oidc", "config", "identity", "storage", "web", "model", "docs", "version", "view"},
		"storage":    {"config", "migrations"},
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
		source := strings.TrimPrefix(filepath.ToSlash(rel), "internal/")
		layer, _, _ := strings.Cut(source, "/")
		deps, ok := allowed[layer]
		if !ok && layer != "cmd" {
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
			for _, sel := range webStorageAccess(file) {
				t.Errorf("%s：HTTP 层不应直接访问 %s，请使用领域入口", files.Position(sel.Pos()), sel.Sel.Name)
			}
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
			if storageTestPath(target) && !storageTestPath(source) {
				t.Errorf("%s 不应依赖测试辅助包 %s", path, name)
			}
			if layer != "cmd" && other != layer && !slices.Contains(deps, other) {
				t.Errorf("%s 不应依赖 %s", path, name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// 双库测试辅助包可相互引用，业务包和命令入口都不能引入它们。
func storageTestPath(path string) bool {
	dir, _, _ := strings.Cut(strings.TrimPrefix(path, "storage/"), "/")
	return strings.HasPrefix(path, "storage/") && (dir == "mysqltest" || dir == "storagetest")
}

// webStorageAccess 检查选择器本身，覆盖直接调用、方法值和方法表达式。
// URL.Query() 是合法的请求解析。只排除直接无参调用，不能放行转交的数据库方法。
func webStorageAccess(file *ast.File) []*ast.SelectorExpr {
	var forbidden []*ast.SelectorExpr
	urlQueries := make(map[*ast.SelectorExpr]bool)
	ast.Inspect(file, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Query" && len(v.Args) == 0 {
				urlQueries[sel] = true
			}
		case *ast.SelectorExpr:
			if urlQueries[v] {
				return true
			}
			switch v.Sel.Name {
			case "QueryRow", "Query", "Exec", "WithTx", "WithReadTx", "RetryTx", "LockAdministration", "LockClient", "LockIssuance", "LockGrant", "LockUser", "AcquireInstanceLock":
				forbidden = append(forbidden, v)
			}
		}
		return true
	})
	return forbidden
}

func TestWebStorageAccess(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "sample.go", `package sample
        func handle() {
            _ = r.URL.Query()
            _ = "st.Exec(ctx, query)"
            // st.WithReadTx(ctx, read)
            query := st.Query
            query(ctx, sql)
            run(st.WithTx)
            (*storage.Store).LockUser(st, ctx, id)
            st.LockAdministration(ctx)
            st.LockIssuance(ctx, id, client, family)
            (st.Exec)(ctx, sql)
            st.QueryRow(ctx, sql)
        }`, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, sel := range webStorageAccess(file) {
		got = append(got, sel.Sel.Name)
	}
	if want := []string{"Query", "WithTx", "LockUser", "LockAdministration", "LockIssuance", "Exec", "QueryRow"}; !slices.Equal(got, want) {
		t.Fatalf("数据库访问识别结果 %v，期望 %v", got, want)
	}
}
