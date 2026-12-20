package authweb

import (
	"net/http"
	"sync"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/config"
	"github.com/lushi78778/GinkgoID/src/internal/identity"
)

type quota struct {
	credits float64
	last    time.Time
}
type quotaKey struct {
	path, principal string
	client          bool
}
type protocolLimits struct {
	mu      sync.Mutex
	entries map[quotaKey]quota
	sweep   time.Time
}

// 入口按端点与来源限流，认证成功后才使用客户端额度。满表时新主体共享同端点的保底桶。
func (l *protocolLimits) allow(k quotaKey, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = make(map[quotaKey]quota)
	}
	if !now.Before(l.sweep) {
		for id, q := range l.entries {
			if now.Sub(q.last) >= time.Minute {
				delete(l.entries, id)
			}
		}
		l.sweep = now.Add(15 * time.Second)
	}
	if _, found := l.entries[k]; !found && len(l.entries) >= 4096 {
		k.principal = ""
	}
	q, ok := l.entries[k]
	rate := 30.0
	if k.client {
		rate = 60
	}
	if !ok {
		q.credits = 2 * rate
	} else {
		q.credits = min(2*rate, q.credits+max(0.0, now.Sub(q.last).Seconds())*rate)
	}
	q.last = now
	accepted := q.credits >= 1
	if accepted {
		q.credits--
	}
	l.entries[k] = q
	return accepted
}

func (a *handler) source(r *http.Request) (string, error) {
	ip, err := config.ExtractRateLimitKey(r.RemoteAddr, r.Header.Values("X-Real-IP"), a.cfg.TrustedProxyCIDRs)
	if err != nil {
		return "", identity.ErrInvalidInput
	}
	return ip, nil
}

func (a *handler) admit(w http.ResponseWriter, r *http.Request, client string) bool {
	k := quotaKey{r.URL.Path, client, client != ""}
	if !k.client {
		ip, err := a.source(r)
		if err != nil {
			protocolError(w, 400, "invalid_request")
			return false
		}
		k.principal = ip
	}
	if a.limits.allow(k, time.Now()) {
		return true
	}
	w.Header().Set("Retry-After", "1")
	protocolError(w, 429, "temporarily_unavailable")
	return false
}

func (a *handler) admitPage(r *http.Request) error {
	ip, err := a.source(r)
	if err != nil {
		return err
	}
	if !a.limits.allow(quotaKey{r.URL.Path, ip, false}, time.Now()) {
		return &identity.BudgetExceededError{Bucket: r.URL.Path, RetryAfter: 1}
	}
	return nil
}
