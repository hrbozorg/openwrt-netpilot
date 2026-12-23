package portal

import (
	"sync"
	"time"
)

const (
	loginRateMaxFails = 10
	loginRateWindow   = 5 * time.Minute
	loginRateMaxKeys  = 512
)

type failBucket struct {
	count int
	reset time.Time
}

// loginLimiter implements a bounded, per-IP sliding/fixed-window failed-login throttle.
type loginLimiter struct {
	mu      sync.Mutex
	buckets map[string]failBucket
}

func (l *loginLimiter) allow(ip string) (bool, time.Duration) {
	if ip == "" {
		return true, 0
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		return true, 0
	}
	b, ok := l.buckets[ip]
	if !ok {
		return true, 0
	}
	if now.After(b.reset) {
		delete(l.buckets, ip)
		return true, 0
	}
	if b.count >= loginRateMaxFails {
		return false, time.Until(b.reset)
	}
	return true, 0
}

func (l *loginLimiter) recordFail(ip string) {
	if ip == "" {
		return
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]failBucket{}
	}
	if len(l.buckets) >= loginRateMaxKeys {
		for k, v := range l.buckets {
			if now.After(v.reset) {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= loginRateMaxKeys {
			return
		}
	}
	b, ok := l.buckets[ip]
	if !ok || now.After(b.reset) {
		l.buckets[ip] = failBucket{count: 1, reset: now.Add(loginRateWindow)}
		return
	}
	b.count++
	l.buckets[ip] = b
}

func (l *loginLimiter) reset(ip string) {
	if ip == "" {
		return
	}
	l.mu.Lock()
	delete(l.buckets, ip)
	l.mu.Unlock()
}
