package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
)

type coreRuntime struct {
	*storage.Store
	lock  *storage.Lock
	stats coreStats
}

// openRuntime 先锁定实例再校验结构。服务入口不初始化或升级业务库。
func openRuntime(ctx context.Context, lookup func(string) (string, bool), readOnly bool) (*coreRuntime, func(), error) {
	cfg, st, err := openCoreStore(ctx, lookup, readOnly)
	if err != nil {
		return nil, nil, err
	}
	lock, err := st.AcquireInstanceLock(ctx)
	if err != nil {
		_ = st.Close(ctx)
		return nil, nil, err
	}
	closeRuntime := func() { _ = lock.Release(); _ = st.Close(context.Background()) }
	plan, err := storage.Plan(ctx, st)
	if err == nil {
		if blocked, why := planBlocked(cfg.Issuer, plan); blocked {
			err = errors.New(why)
		} else if len(plan.Pending) > 0 {
			err = errors.New("需先执行 migrate apply")
		} else {
			err = storage.VerifyStructure(ctx, st)
		}
	}
	if err != nil {
		closeRuntime()
		return nil, nil, fmt.Errorf("启动核对失败: %w", err)
	}
	return &coreRuntime{Store: st, lock: lock}, closeRuntime, nil
}

// coreProbe 存活探针不访问存储。只读模式仅核对锁与读池，不声明认证能力。
func coreProbe(st *coreRuntime) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if !st.ready(ctx, time.Now()) {
			http.Error(w, "not ready", 503)
			return
		}
		w.WriteHeader(200)
	})
	return mux
}
func runCore(parent context.Context, lookup func(string) (string, bool)) error {
	return serveCore(parent, lookup, "")
}

func serveCore(parent context.Context, lookup func(string) (string, bool), review string) error {
	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	jobs, err := loadCoreJobs(lookup)
	if err != nil {
		return err
	}
	st, closeRuntime, err := openRuntime(ctx, lookup, !jobs.enabled)
	if err != nil {
		return err
	}
	defer closeRuntime()
	if err := identity.CheckOfflineState(ctx, st.Store, offlineKey(lookup, "GINKGOID_MFA_KEY_B64"), review); err != nil {
		return err
	}
	addr, _ := lookup("GINKGOID_LISTEN_ADDR")
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = ":8080"
	}
	handler, err := coreHandler(ctx, st, jobs, lookup)
	if err != nil {
		return err
	}
	if review != "" {
		// 核对模式不启动后台任务，不暴露协议、注册、管理接口和就绪探针。
		addr = "127.0.0.1:18087"
		jobs.enabled = false
		app := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/setup", "/setup/send", "/enroll", "/activate", "/login", "/identify", "/verify", "/account", "/logout", "/static/core.css", "/static/core.js", "/static/app.css", "/static/logo.png", "/static/passkeys.js", "/terms", "/privacy":
				app.ServeHTTP(w, r)
			default:
				http.NotFound(w, r)
			}
		})
	}
	srv := http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	done := make(chan error, 2)
	var metrics *http.Server
	if addr, _ := lookup("GINKGOID_METRICS_ADDR"); addr != "" && review == "" {
		l, msrv, err := st.metrics(addr)
		if err != nil {
			return err
		}
		metrics = msrv
		go func() { done <- metrics.Serve(l) }()
	}
	go func() { done <- srv.ListenAndServe() }()
	worker := make(chan error, 1)
	if jobs.enabled {
		go func() { defer close(worker); worker <- jobs.run(ctx, st) }()
	} else {
		go func() { defer close(worker); worker <- watchInstanceLock(ctx, st) }()
	}
	// 先取消并等待任务或锁心跳退出，再释放实例锁和数据库连接。
	defer func() { stop(); <-worker }()
	var cause error
	select {
	case cause = <-done:
	case cause = <-worker:
	case <-ctx.Done():
	}
	st.stats.draining.Store(true)
	stop()
	timeout, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var metricsErr error
	if metrics != nil {
		metricsErr = metrics.Shutdown(timeout)
	}
	return errors.Join(cause, srv.Shutdown(timeout), metricsErr)
}

func watchInstanceLock(ctx context.Context, rt *coreRuntime) error {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := rt.lock.Check(checkCtx)
			cancel()
			if err != nil && ctx.Err() == nil {
				return errors.New("无法确认实例锁，停止服务")
			}
		}
	}
}
