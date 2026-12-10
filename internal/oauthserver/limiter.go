package oauthserver

import (
	"sync"
	"time"
)

// 动态客户端注册是无认证的公开端点，不限速就等于给了一个免费的表写入口。
const (
	registerWindow = time.Minute
	registerLimit  = 20
)

// windowLimiter 是固定窗口计数器：同一来源每分钟最多注册 N 个客户端。
// 只挡批量刷注册，不需要像登录那样做指数退避。
type windowLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	limit   int
	hits    map[string]int
	resetAt time.Time
	now     func() time.Time
}

func newWindowLimiter(limit int, window time.Duration) *windowLimiter {
	return &windowLimiter{window: window, limit: limit, hits: make(map[string]int), now: time.Now}
}

// allow 记一次请求并返回是否放行，以及被限速时还要等多久。
func (l *windowLimiter) allow(key string) (bool, time.Duration) {
	if key == "" {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.After(l.resetAt) {
		// 窗口翻页：整表清空即可，固定窗口不需要滑动精度
		l.hits = make(map[string]int)
		l.resetAt = now.Add(l.window)
	}
	l.hits[key]++
	if l.hits[key] > l.limit {
		return false, l.resetAt.Sub(now)
	}
	return true, 0
}
