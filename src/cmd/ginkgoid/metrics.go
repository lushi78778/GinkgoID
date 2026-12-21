package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

const maxRequests = 64

type coreStats struct {
	draining                              atomic.Bool
	active, rejected, requests            atomic.Int64
	limited, failures, writeErrors        atomic.Int64
	cleanupNS, cleanupPasses, backlog     atomic.Int64
	cleanupFailures, mailFailures         atomic.Int64
	cleaned, lastCleanup, privacyFailures atomic.Int64
	mu                                    sync.Mutex
	checked                               time.Time
	bad                                   int
	ready                                 bool
}

// 探测结果短时复用。实例锁丢失立即拒绝，写拥塞连续两次才摘流，存活探针不访问数据库。
func (rt *coreRuntime) ready(ctx context.Context, now time.Time) bool {
	m := &rt.stats
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.draining.Load() || rt.lock.Check(ctx) != nil || rt.Ping(ctx) != nil {
		return false
	}
	if now.Sub(m.checked) >= 5*time.Second {
		m.checked = now
		err := rt.ProbeWrite(ctx)
		// 驱动进入提交后可能无法中断磁盘同步。迟到的成功仍计入探针超时。
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			m.writeErrors.Add(1)
		}
		if err != nil || m.active.Load() >= maxRequests {
			m.bad++
			if m.bad >= 2 {
				m.ready = false
			}
		} else {
			m.bad = 0
			m.ready = true
		}
	}
	return m.ready
}

type measuredResponse struct {
	http.ResponseWriter
	status int
}

func (w *measuredResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *measuredResponse) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}
func (m *coreStats) serve(w http.ResponseWriter, r *http.Request, h http.Handler) {
	m.requests.Add(1)
	n := m.active.Add(1)
	defer m.active.Add(-1)
	if m.draining.Load() || n > maxRequests {
		m.rejected.Add(1)
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(503)
		fmt.Fprint(w, `{"error":"temporarily_unavailable"}`)
		return
	}
	result := &measuredResponse{ResponseWriter: w}
	h.ServeHTTP(result, r)
	if result.status == 429 {
		m.limited.Add(1)
	}
	if result.status >= 500 {
		m.failures.Add(1)
	}
}

// 独立回环监听器。即使误配也不能绑定通配地址或外部网卡。
func (rt *coreRuntime) metrics(addr string) (net.Listener, *http.Server, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return nil, nil, errors.New("指标仅允许回环 IP 与端口")
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if rt.passwordStats != nil {
			h := rt.passwordStats()
			fmt.Fprintf(w, `ginkgoid_hash_active %d
ginkgoid_hash_waiting %d
ginkgoid_hash_wait_total %d
ginkgoid_hash_wait_seconds_total %.6f
ginkgoid_hash_queue_full_total %d
ginkgoid_hash_timeouts_total %d
ginkgoid_hash_canceled_total %d
`, h.Active, h.Waiting, h.Waits, h.WaitTime.Seconds(), h.Full, h.TimedOut, h.Canceled)
		}
		db, wal := rt.PoolStats()
		m := &rt.stats
		fmt.Fprintf(w, `ginkgoid_http_requests_total %d
ginkgoid_http_active %d
ginkgoid_http_rejected_total %d
ginkgoid_http_limited_total %d
ginkgoid_http_errors_total %d
ginkgoid_db_in_use %d
ginkgoid_db_wait_total %d
ginkgoid_db_wait_seconds_total %.6f
ginkgoid_wal_bytes %d
ginkgoid_write_probe_errors_total %d
ginkgoid_cleanup_errors_total %d
ginkgoid_notification_errors_total %d
`, m.requests.Load(), m.active.Load(), m.rejected.Load(), m.limited.Load(), m.failures.Load(), db.InUse, db.WaitCount, db.WaitDuration.Seconds(), wal, m.writeErrors.Load(), m.cleanupFailures.Load(), m.mailFailures.Load())
		fmt.Fprintf(w, "ginkgoid_cleanup_passes_total %d\nginkgoid_cleanup_seconds_total %.6f\nginkgoid_cleanup_backlog %d\n", m.cleanupPasses.Load(), float64(m.cleanupNS.Load())/1e9, m.backlog.Load())
		fmt.Fprintf(w, "ginkgoid_cleanup_rows_total %d\nginkgoid_cleanup_last_success_timestamp_seconds %d\nginkgoid_privacy_job_errors_total %d\n", m.cleaned.Load(), m.lastCleanup.Load(), m.privacyFailures.Load())
		ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		defer cancel()
		if due, closures, err := identity.PrivacyBacklog(ctx, rt.Store, time.Now().Unix()); err == nil {
			fmt.Fprintf(w, "ginkgoid_privacy_outbox_due %d\nginkgoid_closures_due %d\n", due, closures)
		}
	})
	return l, &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10}, nil
}
