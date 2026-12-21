package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

func TestOperationalHealth(t *testing.T) {
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		s := storagetest.Open(t, d)
		ctx := t.Context()
		if err := storage.Init(ctx, s, "https://id.example.org", time.Now()); err != nil {
			t.Fatal(err)
		}
		lock, err := s.AcquireInstanceLock(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Release()
		rt := &coreRuntime{Store: s, lock: lock}
		rt.passwordStats = func() identity.HashStats {
			return identity.HashStats{Waiting: 3, WaitTime: 1500 * time.Millisecond, Full: 2}
		}
		probe := coreProbe(rt)
		check := func(path string, status int) {
			t.Helper()
			w := httptest.NewRecorder()
			probe.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != status {
				t.Fatal(path, w.Code)
			}
		}
		check("/livez", 200)
		check("/readyz", 200)
		check("/metrics", 404)
		if l, _, err := rt.metrics("0.0.0.0:0"); err == nil {
			l.Close()
			t.Fatal("指标暴露到公网")
		}
		l, srv, err := rt.metrics("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		// 实际占满并发许可后，多余请求不能进入业务函数，探针仍独立可用。
		block := make(chan struct{})
		started := make(chan struct{}, maxRequests)
		done := make(chan struct{}, maxRequests)
		for range maxRequests {
			go func() {
				rt.stats.serve(httptest.NewRecorder(), httptest.NewRequest("GET", "/private", nil), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { started <- struct{}{}; <-block }))
				done <- struct{}{}
			}()
		}
		for range maxRequests {
			<-started
		}
		w := httptest.NewRecorder()
		rt.stats.serve(w, httptest.NewRequest("GET", "/sensitive", nil), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("超载请求未拒绝") }))
		if w.Code != 503 {
			t.Error(w.Code)
		}
		now := time.Now()
		if !rt.ready(ctx, now.Add(6*time.Second)) || rt.ready(ctx, now.Add(12*time.Second)) {
			t.Error("连续饱和判定错误")
		}
		check("/livez", 200)
		close(block)
		for range maxRequests {
			<-done
		}
		if !rt.ready(ctx, now.Add(18*time.Second)) {
			t.Fatal("释放许可后未恢复")
		}
		// 占用 SQLite 单写连接，或持有 MySQL 唯一键，模拟写入长时间等待。
		release := make(chan struct{})
		held := make(chan error, 1)
		finished := make(chan error, 1)
		go func() {
			finished <- s.WithTx(ctx, func(tx *storage.Store) error {
				_, err := tx.Exec(ctx, "INSERT INTO offline_guards VALUES('probe','blocked')")
				held <- err
				if err != nil {
					return err
				}
				<-release
				_, err = tx.Exec(ctx, "DELETE FROM offline_guards WHERE purpose='probe'")
				return err
			})
		}()
		if err := <-held; err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 2; i++ {
			short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
			ok := rt.ready(short, now.Add(time.Duration(18+6*i)*time.Second))
			cancel()
			if ok != (i == 1) {
				t.Error("写等待去抖异常", i, ok)
			}
		}
		close(release)
		if err = <-finished; err != nil {
			t.Fatal(err)
		}
		if !rt.ready(ctx, now.Add(40*time.Second)) {
			t.Fatal("写入未恢复")
		}
		w = httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		data, _ := io.ReadAll(w.Result().Body)
		for _, want := range []string{"ginkgoid_hash_waiting 3", "ginkgoid_hash_wait_seconds_total 1.500000", "ginkgoid_hash_queue_full_total 2"} {
			if !strings.Contains(string(data), want) {
				t.Error("缺少指标", want)
			}
		}
		if strings.Contains(string(data), "sensitive") || !strings.Contains(string(data), "ginkgoid_http_rejected_total 1") || !strings.Contains(string(data), "ginkgoid_write_probe_errors_total 2") {
			t.Fatal("指标错误")
		}
		if err := lock.Release(); err != nil {
			t.Fatal(err)
		}
		check("/readyz", 503)
		check("/livez", 200)
	})
}
