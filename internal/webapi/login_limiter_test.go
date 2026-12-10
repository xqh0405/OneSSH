package webapi

import (
	"fmt"
	"testing"
	"time"
)

// clock 返回可推进的假时钟，避免测试里 sleep。
func fakeClock(t *testing.T) (*time.Time, func() time.Time) {
	t.Helper()
	now := time.Unix(1700000000, 0)
	return &now, func() time.Time { return now }
}

func TestLoginLimiterBackoff(t *testing.T) {
	limiter := newLoginLimiter()
	now, clock := fakeClock(t)
	limiter.now = clock

	// 前 loginMaxFailures-1 次手滑不惩罚
	for i := 1; i < loginMaxFailures; i++ {
		limiter.fail("1.1.1.1")
		if wait := limiter.retryAfter("1.1.1.1"); wait != 0 {
			t.Fatalf("第 %d 次失败不该被限速，wait = %v", i, wait)
		}
	}

	// 第 loginMaxFailures 次失败开始退避
	limiter.fail("1.1.1.1")
	if wait := limiter.retryAfter("1.1.1.1"); wait != loginBaseDelay {
		t.Fatalf("首次退避 = %v，期望 %v", wait, loginBaseDelay)
	}
	// 其它来源不受影响：否则一个人就能把所有人挡在门外
	if wait := limiter.retryAfter("2.2.2.2"); wait != 0 {
		t.Fatalf("其它来源被误限速，wait = %v", wait)
	}

	// 时间走过解禁点后可以再试
	*now = now.Add(loginBaseDelay)
	if wait := limiter.retryAfter("1.1.1.1"); wait != 0 {
		t.Fatalf("解禁后仍被限速，wait = %v", wait)
	}

	// 解禁后再失败一次，退避翻倍
	limiter.fail("1.1.1.1")
	if wait := limiter.retryAfter("1.1.1.1"); wait != 2*loginBaseDelay {
		t.Fatalf("第二次退避 = %v，期望 %v", wait, 2*loginBaseDelay)
	}

	// 失败很多次后封顶，不会因为移位溢出变成负数或永远
	for i := 0; i < 40; i++ {
		limiter.fail("3.3.3.3")
	}
	if wait := limiter.retryAfter("3.3.3.3"); wait != loginMaxDelay {
		t.Fatalf("退避上限 = %v，期望 %v", wait, loginMaxDelay)
	}

	// 成功后清零
	limiter.success("1.1.1.1")
	if wait := limiter.retryAfter("1.1.1.1"); wait != 0 {
		t.Fatalf("成功登录后仍被限速，wait = %v", wait)
	}
}

func TestLoginLimiterPrunesIdleEntries(t *testing.T) {
	limiter := newLoginLimiter()
	now, clock := fakeClock(t)
	limiter.now = clock

	for i := 0; i < loginPruneThreshold; i++ {
		limiter.fail(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	if len(limiter.attempts) < loginPruneThreshold {
		t.Fatalf("预期记录数达到阈值，实际 %d", len(limiter.attempts))
	}
	// 放久到超过空闲期，再触发一次清理
	*now = now.Add(loginIdleTTL + time.Hour)
	limiter.fail("9.9.9.9")
	if len(limiter.attempts) > 2 {
		t.Fatalf("过期记录未被清理，剩余 %d 条", len(limiter.attempts))
	}
}
