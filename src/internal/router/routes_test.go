package router

// 校验路由安全域注册表：每条路由必须声明有效安全域、方法与路径不重复，且每个安全域都有归属路由。

import (
	"strings"
	"testing"
)

func TestRoutesDeclareSecurityDomain(t *testing.T) {
	routes := Routes()
	if len(routes) == 0 {
		t.Fatal("路由表为空")
	}
	valid := map[SecurityDomain]bool{
		DomainOps: true, DomainPublic: true, DomainProtocol: true,
		DomainBrowser: true, DomainAccount: true, DomainDeveloper: true, DomainAdmin: true,
	}
	seen := make(map[string]string, len(routes))
	for _, rt := range routes {
		key := rt.Method + " " + rt.Path
		if rt.Method == "" || !strings.HasPrefix(rt.Path, "/") {
			t.Errorf("路由 %q 的方法或路径不合法", key)
		}
		if !valid[rt.Domain] {
			t.Errorf("路由 %s 未声明有效安全域: %q", key, rt.Domain)
		}
		if prev, dup := seen[key]; dup {
			t.Errorf("路由 %s 重复登记（已有安全域 %s）", key, prev)
		}
		seen[key] = string(rt.Domain)
	}
	used := make(map[SecurityDomain]bool)
	for _, rt := range routes {
		used[rt.Domain] = true
	}
	for domain := range valid {
		if !used[domain] {
			t.Errorf("安全域 %s 没有任何路由", domain)
		}
	}
}

func TestRoutesReturnsCopy(t *testing.T) {
	first := Routes()
	first[0].Domain = "tampered"
	if Routes()[0].Domain == "tampered" {
		t.Fatal("Routes 必须返回副本，调用方修改不应影响路由表")
	}
}
