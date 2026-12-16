package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http/httptest"
	"testing"
)

func TestCoreWebOptIn(t *testing.T) {
	env := storageEnv(t.TempDir(), "browser.db")
	lookup := envLookup(env)
	ctx := context.Background()
	if err := runInit(ctx, nil, lookup, io.Discard); err != nil {
		t.Fatal(err)
	}
	rt, closeDB, err := openRuntime(ctx, lookup, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	jobs := coreJobs{}
	check := func(status int) {
		t.Helper()
		app, err := coreHandler(ctx, rt, jobs, lookup)
		if status == 0 {
			if err == nil {
				t.Fatal("无效配置不应启动")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest("GET", "https://id.example.org/login", nil))
		if w.Code != status {
			t.Fatal(w.Code)
		}
	}
	check(404)
	env["GINKGOID_CORE_WEB"] = "true"
	check(0)
	jobs.enabled = true
	check(0)
	env["GINKGOID_EMAIL_HMAC_KEY_B64"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))
	env["GINKGOID_MFA_KEY_B64"] = env["GINKGOID_EMAIL_HMAC_KEY_B64"]
	check(0)
	env["GINKGOID_MFA_KEY_B64"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{6}, 32))
	check(200)
	env["GINKGOID_CORE_OIDC"] = "true"
	check(0)
	env["GINKGOID_CORE_OIDC"] = "false"
	env["GINKGOID_ALLOW_REGISTRATION"] = "true"
	check(0)
}
