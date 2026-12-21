package provider

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lushi78778/GinkgoID/src/internal/identity"
	"github.com/lushi78778/GinkgoID/src/internal/oidc"
	"github.com/lushi78778/GinkgoID/src/internal/storage"
	"github.com/lushi78778/GinkgoID/src/internal/storage/storagetest"
)

// TestCapacity 只在隔离测试库运行。每轮按并发度同时放行，分别统计完成、超时和散列许可拒绝。
func TestCapacity(t *testing.T) {
	if os.Getenv("GINKGOID_TEST_CAPACITY") != "1" {
		t.Skip("显式启用容量演练")
	}
	storagetest.EachDriver(t, func(t *testing.T, d storage.Driver) {
		ctx := t.Context()
		s := storagetest.Open(t, d)
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		must(storage.Init(ctx, s, "https://id.example.org", time.Now()))
		random := identity.NewBrowserToken
		b := identity.Operator{Token: random(), Browser: random()}
		secret, verifier := random(), random()
		storagetest.Synthetic(t, s, b.Token, b.Browser, secret)
		client, err := Authenticate(ctx, s, "alpha", secret+"alpha")
		must(err)
		hasher, err := identity.NewHasher(identity.DefaultPasswordParams, 2, nil)
		must(err)
		encoded, err := hasher.HashContext(ctx, "capacity-test-123")
		must(err)
		grant := func(ctx context.Context) (string, error) {
			h, err := startInteractive(ctx, s, Request{Client: client.ID, Redirect: client.Redirect, Scope: "openid offline_access", Challenge: oidc.ComputeS256Challenge(verifier)}, b)
			if err != nil {
				return "", err
			}
			r, err := Decide(ctx, s, b, h, "allow", "policy")
			return r.Code, err
		}
		last := 1
		for _, size := range []int{1000, 10000, 100000} {
			for last < size {
				n := min(250, size-last)
				args := make([]any, 0, n*5)
				for range n {
					last++
					raw := make([]byte, 16)
					binary.BigEndian.PutUint64(raw[8:], uint64(last))
					name := fmt.Sprintf("user%d", last)
					args = append(args, last, raw, name, name, 1)
				}
				_, err = s.Exec(ctx, "INSERT INTO users(id,subject,username,username_key,created_at) VALUES "+strings.TrimSuffix(strings.Repeat("(?,?,?,?,?),", n), ","), args...)
				must(err)
			}
			for _, c := range []int{1, 8, 32} {
				codes := make([]string, c)
				tokens := make([]Tokens, c)
				// 每路独立授权族，避免把同一刷新令牌重用当作正常并发。
				for _, kind := range []string{"password", "exchange", "refresh", "userinfo", "mixed"} {
					for round := 0; round <= 3; round++ {
						if kind == "exchange" {
							for i := range c {
								codes[i], err = grant(ctx)
								must(err)
							}
						}
						work := func(ctx context.Context, i int) error {
							switch kind {
							case "password":
								ok, e := hasher.Verify(ctx, encoded, "capacity-test-123")
								if !ok && e == nil {
									return errors.New("密码校验失败")
								}
								return e
							case "exchange":
								r, e := Exchange(ctx, s, client, codes[i], client.Redirect, verifier)
								tokens[i] = r
								return e
							case "refresh":
								r, e := Refresh(ctx, s, client, tokens[i].Refresh)
								tokens[i] = r
								return e
							case "userinfo":
								_, e := Inspect(ctx, s, tokens[i].Access, nil)
								return e
							default:
								if i%4 == 0 {
									_, e := s.Exec(ctx, "UPDATE users SET policy_version=policy_version+1 WHERE id=?", size-i)
									return e
								}
								var id int64
								return s.QueryRow(ctx, "SELECT id FROM users WHERE username_key=?", fmt.Sprintf("user%d", size-i)).Scan(&id)
							}
						}
						var wg sync.WaitGroup
						gate := make(chan struct{})
						lat := make([]time.Duration, c)
						errs := make([]error, c)
						for i := range c {
							wg.Go(func() {
								<-gate
								start := time.Now()
								op, cancel := context.WithTimeout(ctx, 10*time.Second)
								defer cancel()
								errs[i] = work(op, i)
								lat[i] = time.Since(start)
							})
						}
						initial := hasher.Stats()
						before, _ := s.PoolStats()
						start := time.Now()
						close(gate)
						wg.Wait()
						elapsed := time.Since(start)
						final := hasher.Stats()
						after, wal := s.PoolStats()
						stats, err := summarizeCapacity(lat, errs)
						must(err)
						if round == 0 {
							continue
						}

						success := capacityPercentiles(stats.success)
						rejected := capacityPercentiles(stats.rejected)
						timed := capacityPercentiles(stats.timed)
						var mem runtime.MemStats
						runtime.ReadMemStats(&mem)
						t.Logf("CAP %s %d %d %s %d completed=%d qps=%.2f success_p50_us=%d success_p95_us=%d success_p99_us=%d rejected=%d rejected_p50_us=%d rejected_p95_us=%d rejected_p99_us=%d timed=%d timed_p50_us=%d timed_p95_us=%d timed_p99_us=%d elapsed_us=%d pool_wait_count=%d pool_wait_us=%d wal_bytes=%d mem_sys_bytes=%d hash_wait_us=%d hash_full=%d hash_timeout=%d",
							d, size, c, kind, round,
							len(stats.success), float64(len(stats.success))/elapsed.Seconds(), success.p50, success.p95, success.p99,
							len(stats.rejected), rejected.p50, rejected.p95, rejected.p99,
							len(stats.timed), timed.p50, timed.p95, timed.p99,
							elapsed.Microseconds(), after.WaitCount-before.WaitCount, (after.WaitDuration - before.WaitDuration).Microseconds(), wal, mem.Sys, (final.WaitTime - initial.WaitTime).Microseconds(), final.Full-initial.Full, final.TimedOut-initial.TimedOut)
					}
				}
			}
		}
	})
}

// 容量采样按结果分类。散列许可超时属于主动拒绝，未知业务错误必须使验收失败。
type capacitySamples struct {
	success, rejected, timed []time.Duration
}

func summarizeCapacity(lat []time.Duration, errs []error) (capacitySamples, error) {
	var stats capacitySamples
	for i, err := range errs {
		switch {
		case err == nil:
			stats.success = append(stats.success, lat[i])
		case errors.Is(err, identity.ErrHasherBusy):
			stats.rejected = append(stats.rejected, lat[i])
		case errors.Is(err, context.DeadlineExceeded):
			stats.timed = append(stats.timed, lat[i])
		default:
			return capacitySamples{}, err
		}
	}
	return stats, nil
}

type capacityLatency struct {
	p50, p95, p99 int64
}

// 使用最近秩法计算百分位；-1 表示该类无样本，与耗时不足一微秒的 0 区分。
func capacityPercentiles(samples []time.Duration) capacityLatency {
	if len(samples) == 0 {
		return capacityLatency{-1, -1, -1}
	}
	slices.Sort(samples)
	at := func(p int) int64 {
		return samples[(p*len(samples)-1)/100].Microseconds()
	}
	return capacityLatency{at(50), at(95), at(99)}
}

func TestCapacityStatistics(t *testing.T) {
	us := time.Microsecond
	stats, err := summarizeCapacity(
		[]time.Duration{100 * us, 3 * us, 20 * us, 10 * us, 1000 * us},
		[]error{nil, fmt.Errorf("wrapped: %w", identity.ErrHasherBusy), nil, nil, context.DeadlineExceeded},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := capacityPercentiles(stats.success); got != (capacityLatency{20, 100, 100}) || len(stats.success) != 3 {
		t.Fatal("拒绝或超时混入成功百分位", got)
	}
	if got := capacityPercentiles(stats.rejected); got != (capacityLatency{3, 3, 3}) || len(stats.rejected) != 1 {
		t.Fatal(got)
	}
	if got := capacityPercentiles(stats.timed); got != (capacityLatency{1000, 1000, 1000}) || len(stats.timed) != 1 {
		t.Fatal(got)
	}
	if got := capacityPercentiles(nil); got != (capacityLatency{-1, -1, -1}) {
		t.Fatal(got)
	}
	if got := capacityPercentiles([]time.Duration{time.Nanosecond}); got != (capacityLatency{0, 0, 0}) {
		t.Fatal(got)
	}
	values := make([]time.Duration, 32)
	for i := range values {
		values[i] = time.Duration(32-i) * us
	}
	if got := capacityPercentiles(values); got != (capacityLatency{16, 31, 32}) {
		t.Fatal(got)
	}
	want := errors.New("unexpected")
	if _, err := summarizeCapacity([]time.Duration{us}, []error{want}); !errors.Is(err, want) {
		t.Fatal(err)
	}
}
