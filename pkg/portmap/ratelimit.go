// Token bucket rate limiter: limits packets per second for the sender goroutine.
// Designed for high-throughput use: take() blocks only when the bucket is empty.

package portmap

import (
	"time"
)

// RateLimiter is a simple token-bucket limiter.
type RateLimiter struct {
	rate      int64         // tokens (packets) per second; 0 = unlimited
	tokens    int64         // current token count (× tokenScale)
	maxTokens int64         // bucket capacity (burst = 1 s worth)
	last      time.Time
}

const tokenScale = 1000 // sub-millisecond precision without float arithmetic

func newRateLimiter(pps int) *RateLimiter {
	if pps <= 0 {
		return &RateLimiter{} // unlimited
	}
	return &RateLimiter{
		rate:      int64(pps),
		tokens:    int64(pps) * tokenScale,
		maxTokens: int64(pps) * tokenScale,
		last:      time.Now(),
	}
}

// Take blocks until one token is available.
func (r *RateLimiter) Take() {
	if r.rate <= 0 {
		return
	}
	for {
		now := time.Now()
		elapsed := now.Sub(r.last).Seconds()
		r.last = now
		r.tokens += int64(elapsed * float64(r.rate) * tokenScale)
		if r.tokens > r.maxTokens {
			r.tokens = r.maxTokens
		}
		if r.tokens >= tokenScale {
			r.tokens -= tokenScale
			return
		}
		// sleep for roughly the time until one token is available
		wait := time.Duration(float64(tokenScale-r.tokens) / float64(r.rate*tokenScale) * float64(time.Second))
		if wait < time.Microsecond {
			wait = time.Microsecond
		}
		time.Sleep(wait)
	}
}
