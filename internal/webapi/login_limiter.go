package webapi

import (
	"sync"
	"time"
)

// 管理登录的失败退避参数。
//
// 允许连续失败到第 5 次（含），之后按 15 秒起步翻倍，上限 15 分钟。
// 前几次不惩罚是因为值班的人手滑输错两次是常态，立刻锁死只会让人以为服务坏了；
// 退避上限 15 分钟则保证忘了口令的管理员不至于等到下班。
const (
	loginMaxFailures = 5
	loginBaseDelay   = 15 * time.Second
	loginMaxDelay    = 15 * time.Minute
	// loginIdleTTL 之后清掉记录：限速表是内存里的 map，不清理会随来源地址无界增长。
	loginIdleTTL = 6 * time.Hour
	// loginPruneThreshold 到达后触发一次全表清理，避免每次失败都扫一遍。
	loginPruneThreshold = 4096
)

type loginAttempt struct {
	failures int
	blocked  time.Time
	lastSeen time.Time
}

// loginLimiter 按来源地址记录管理登录的失败次数。状态只放内存：
// 网关是单实例 SQLite 部署，进程重启清零可以接受（爆破者无法重启进程）。
type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string]*loginAttempt
	now      func() time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{attempts: make(map[string]*loginAttempt), now: time.Now}
}

// retryAfter 返回该来源还需要等待多久；0 表示现在可以尝试。
func (l *loginLimiter) retryAfter(key string) time.Duration {
	if key == "" {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	attempt, ok := l.attempts[key]
	if !ok {
		return 0
	}
	if wait := attempt.blocked.Sub(l.now()); wait > 0 {
		return wait
	}
	return 0
}

// fail 记一次失败并重算解禁时间。解禁时长按失败次数指数增长，上限 loginMaxDelay。
func (l *loginLimiter) fail(key string) {
	if key == "" {
		return
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.attempts) >= loginPruneThreshold {
		l.pruneLocked(now)
	}
	attempt, ok := l.attempts[key]
	if !ok {
		attempt = &loginAttempt{}
		l.attempts[key] = attempt
	}
	attempt.failures++
	attempt.lastSeen = now
	if attempt.failures < loginMaxFailures {
		return
	}
	// 第 5 次失败锁 15 秒，第 6 次 30 秒，以此类推。
	delay := loginBaseDelay
	// 用循环翻倍而不是移位：失败的次数由外部输入决定，移位过头会溢出成负数。
	for i := loginMaxFailures; i < attempt.failures && delay < loginMaxDelay; i++ {
		delay *= 2
	}
	if delay > loginMaxDelay {
		delay = loginMaxDelay
	}
	attempt.blocked = now.Add(delay)
}

// success 清掉该来源的失败记录：登录成功说明口令是对的，没有继续惩罚的理由。
func (l *loginLimiter) success(key string) {
	if key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

// pruneLocked 删除长时间没有活动的记录，调用方必须持锁。
func (l *loginLimiter) pruneLocked(now time.Time) {
	for key, attempt := range l.attempts {
		if now.Sub(attempt.lastSeen) > loginIdleTTL && now.After(attempt.blocked) {
			delete(l.attempts, key)
		}
	}
}
