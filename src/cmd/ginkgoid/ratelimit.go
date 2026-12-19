package main

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
)

const (
	ingressLimitMaxEntries = 8192
	ingressLimitRetryAfter = "3"
	ingress429JSON         = `{"error":"rate_limited","error_description":"当前网络短时间内向 GinkgoID 发出的请求过多，建议等约 3 秒后重试。","retry_after":3}`
	ingress429HTMLCSP      = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-e0iGKeA7uAHvCr/mXC8DE52rp6pPZkRQbpNFBzDks6s='"
	ingress429JSONCSP      = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
	ingress429HTML         = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>请求已限流 - GinkgoID</title>
  <style>
    body{margin:0;background:#f2f4ef;color:#172822;font:1rem/1.65 system-ui,sans-serif}
    main{box-sizing:border-box;max-width:35rem;margin:clamp(2rem,8vw,5rem) auto;padding:1.6rem;border:1px solid #dbe3da;border-radius:1.25rem;background:#fff}
    h1{margin:0 0 .75rem;font-size:1.7rem}
    a{color:#205c45}
    @media(max-width:38rem){main{margin-inline:1rem}}
  </style>
</head>
<body>
  <main>
    <h1>请求已限流</h1>
    <p>当前网络在短时间内向 GinkgoID 发出的请求过多。</p>
    <p><strong>建议等约 3 秒后重试。</strong></p>
    <p><a href="/">返回首页</a></p>
  </main>
</body>
</html>`
)

type ingressClass uint8

const (
	classStatic ingressClass = iota + 1
	classMachine
	classPage
	classWrite
)

type ingressKey struct {
	class     ingressClass
	principal string
}

type ingressBucket struct {
	credits float64
	last    time.Time
}

// ingressLimiter 在进入并发槽位和数据库之前执行纯内存令牌桶限流。
// 按 IPv4 / IPv6 /64 与请求类别分桶，满表时新来源共享保底桶，防止内存膨胀。
type ingressLimiter struct {
	mu      sync.Mutex
	entries map[ingressKey]ingressBucket
	sweep   time.Time
}

func loadIngressRateLimitEnabled(lookup func(string) (string, bool)) (bool, error) {
	v, _ := lookup("GINKGOID_RATE_LIMIT")
	switch strings.TrimSpace(v) {
	case "", "on":
		return true, nil
	case "off":
		return false, nil
	default:
		return false, errors.New("GINKGOID_RATE_LIMIT 仅支持 on 或 off")
	}
}

func classifyIngress(method, path string) (ingressClass, float64, float64) {
	if strings.HasPrefix(path, "/static/") {
		return classStatic, 30, 90
	}
	switch path {
	case "/token", "/userinfo", "/introspect", "/revoke", "/jwks.json", "/.well-known/openid-configuration":
		return classMachine, 30, 60
	}
	if method == http.MethodGet || method == http.MethodHead {
		return classPage, 15, 45
	}
	return classWrite, 10, 30
}

func (l *ingressLimiter) allow(method, path, principal string, now time.Time) bool {
	class, rate, burst := classifyIngress(method, path)
	k := ingressKey{class: class, principal: principal}

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = make(map[ingressKey]ingressBucket)
	}
	if !now.Before(l.sweep) {
		for id, b := range l.entries {
			if now.Sub(b.last) >= time.Minute {
				delete(l.entries, id)
			}
		}
		l.sweep = now.Add(15 * time.Second)
	}
	if _, found := l.entries[k]; !found && len(l.entries) >= ingressLimitMaxEntries {
		// 优先驱逐已满额或最久未活跃的抽样条目，避免单来源洪泛将所有新正常用户挤入全局保底桶。
		var evictKey ingressKey
		var evictLast time.Time
		evictFound := false
		scanned := 0
		for id, entry := range l.entries {
			if !evictFound || entry.last.Before(evictLast) {
				evictKey, evictLast, evictFound = id, entry.last, true
			}
			scanned++
			if scanned >= 32 {
				break
			}
		}
		if evictFound {
			delete(l.entries, evictKey)
		} else {
			k.principal = ""
		}
	}
	b, ok := l.entries[k]
	if !ok {
		b.credits = burst
	} else {
		b.credits = min(burst, b.credits+max(0.0, now.Sub(b.last).Seconds())*rate)
	}
	b.last = now
	allowed := b.credits >= 1
	if allowed {
		b.credits--
	}
	l.entries[k] = b
	return allowed
}

func prefersJSON429(r *http.Request) bool {
	path := r.URL.Path
	switch {
	case path == "/.well-known/openid-configuration",
		path == "/jwks.json",
		path == "/token", path == "/userinfo", path == "/revoke", path == "/introspect",
		path == "/passkey" || strings.HasPrefix(path, "/passkey/"),
		strings.HasPrefix(path, "/admin/api/"):
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

func writeIngressRateLimited(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	hdr.Set("Retry-After", ingressLimitRetryAfter)
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("X-Frame-Options", "DENY")
	if prefersJSON429(r) {
		hdr.Set("Content-Security-Policy", ingress429JSONCSP)
		hdr.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(ingress429JSON))
		return
	}
	hdr.Set("Content-Security-Policy", ingress429HTMLCSP)
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(ingress429HTML))
}

func (l *ingressLimiter) wrap(rt *coreRuntime, cfg config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, err := config.ExtractRateLimitKey(r.RemoteAddr, r.Header.Values("X-Real-IP"), cfg.TrustedProxyCIDRs)
		if err != nil {
			http.Error(w, "请求来源无效", http.StatusBadRequest)
			return
		}
		if !l.allow(r.Method, r.URL.Path, ip, time.Now()) {
			rt.stats.requests.Add(1)
			rt.stats.limited.Add(1)
			writeIngressRateLimited(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
