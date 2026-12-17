package architecture

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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
		"api":        {},
		"provider":   {"identity", "storage", "model", "oidc"},
		"authweb":    {"provider", "oidc", "config", "identity", "storage", "mailer", "web", "model", "docs", "version", "view"},
		"router":     {"controller"},
		"controller": {"api", "config", "model", "oidc", "service", "version", "view"},
		"service":    {"upstream", "config", "dao", "mailer", "model", "oidc"},
		"dao":        {"model"},
		"storage":    {"config", "model", "migrations"},
		"identity":   {"mailer", "model", "storage", "upstream"},
		"upstream":   {"model"},
		"migrations": {},
		"version":    {},

		"journal": {"model"},
		"config":  {"model"},
		"model":   {}, "oidc": {}, "mailer": {}, "web": {}, "view": {},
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
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if layer != "dao" && layer != "storage" && (name == "database/sql" || name == "modernc.org/sqlite" || name == "github.com/go-sql-driver/mysql") {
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
			if target == "docs" && layer == "controller" {
				continue
			}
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

// 检查参考配置中的路径规则，不依赖客户端主动声明 JSON。
func TestMachineLimitRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/nginx/rate-limit-map.conf")
	if err != nil {
		t.Fatal(err)
	}
	_, rules, ok := strings.Cut(string(raw), "map $uri $ginkgoid_limit_error_page {")
	if !ok {
		t.Fatal("应单独匹配规范化路径")
	}
	for _, path := range []string{"/.well-known/openid-configuration", "/jwks.json", "/token", "/userinfo", "/revoke", "/introspect", "/passkey/login", "/admin/api/clients", "/login", "/tokenized"} {
		matched := false
		for line := range strings.SplitSeq(rules, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && strings.HasPrefix(fields[0], "~") && fields[1] == "/_ginkgoid_errors/429.json;" && regexp.MustCompile(fields[0][1:]).MatchString(path) {
				matched = true
			}
		}
		if matched != (path != "/login" && path != "/tokenized") {
			t.Errorf("分流错误 %s", path)
		}
	}
}
