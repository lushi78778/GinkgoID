package authweb

import (
	"strconv"
	"testing"
	"time"
)

func TestProtocolBudgets(t *testing.T) {
	var l protocolLimits
	now := time.Now()
	k := quotaKey{"/token", "source", false}
	for range 60 {
		if !l.allow(k, now) {
			t.Fatal("过早拒绝")
		}
	}
	if l.allow(k, now) || !l.allow(quotaKey{"/revoke", "source", false}, now) || !l.allow(quotaKey{"/token", "source", true}, now) || !l.allow(k, now.Add(time.Second)) {
		t.Fatal("额度混用或未补充")
	}
	for n := range 5000 {
		l.allow(quotaKey{"/token", strconv.Itoa(n), false}, now)
	}
	if len(l.entries) > 4097 || l.allow(quotaKey{"/token", "another", false}, now) {
		t.Fatal("满表未降级")
	}
	if !l.allow(k, now.Add(time.Minute*2)) || len(l.entries) != 1 {
		t.Fatal("过期未清理")
	}
}
