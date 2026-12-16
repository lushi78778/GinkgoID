package mysqltest

import "testing"

func TestRejectUnsafeTargets(t *testing.T) {
	for _, raw := range []string{"ginkgo:p@tcp(127.0.0.1)/production?tls=true", "root:p@tcp(localhost)/ginkgoid_test?tls=true", "ginkgo:p@tcp(db.example)/ginkgoid_test?tls=true", "ginkgo:p@tcp(localhost)/ginkgoid_test?tls=skip-verify"} {
		if _, err := parse(raw); err == nil {
			t.Error("误接受非隔离目标")
		}
	}
}
