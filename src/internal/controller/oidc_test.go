package controller

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCallbackPreservesRegisteredQuery(t *testing.T) {
	const base = "https://app.example.org/callback"
	for _, tc := range []struct{ query, sep string }{
		{"", "?"}, {"?", ""}, {"?z=%2f&flag&a=two%20words&z=2", "&"}, {"?next=?", "&"}, {"?tag=one&", ""},
	} {
		got := buildCallbackLocation(base+tc.query, map[string]string{"code": "abc", "state": "a+b&c", "error": ""})
		if got != base+tc.query+tc.sep+"code=abc&state=a%2Bb%26c" {
			t.Errorf("固定查询串被修改 %s", got)
		}
	}
}

func TestClientFormContract(t *testing.T) {
	for _, path := range []string{"/token", "/revoke"} {
		for _, tc := range []struct {
			body      string
			duplicate bool
			status    int
		}{
			{"client_id=app&client_secret=", false, 200}, {"client_id=other", false, 400}, {"client_secret=sample", false, 400},
			{"client_assertion=sample", false, 400}, {"client_assertion_type=sample", false, 400},
			{"token=one&token=two", false, 400}, {"", true, 401},
		} {
			req := httptest.NewRequest("POST", path, strings.NewReader(tc.body))
			req.SetBasicAuth("app", "test%2Bkey")
			if tc.duplicate {
				req.Header.Add("Authorization", req.Header.Get("Authorization"))
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			_, id, secret, ok := clientForm(w, req)
			if w.Code != tc.status || ok != (tc.status == 200) || ok && (id != "app" || secret != "test+key") {
				t.Errorf("%s 认证解析状态 %d，预期 %d", path, w.Code, tc.status)
			}
			if !ok && (w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "sample")) {
				t.Fatal("错误响应泄露输入或允许缓存")
			}
		}
	}
}
