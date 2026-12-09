package server

import (
	"net/netip"
	"sync"
	"time"
)

// maxTrackedClients bounds the limiter's memory. When full, an arbitrary
// entry is evicted.
const maxTrackedClients = 100_000

// The budgets of failed password checks of clients (see newClientLimiter),
// in times a client's: of the IPv6 clients of a /56 and of a /48 together,
// and of all clients.
const (
	per56Failures  = 4
	per48Failures  = 8
	globalFailures = 50
)

// rateLimiter caps counted events, such as failed password checks, per key
// within a fixed window. Checking and counting happen under one lock, so
// concurrent guesses cannot slip past the budget.
type rateLimiter struct {
	max    int
	window time.Duration
	// clients is set for the failed password checks of clients, whose keys
	// are clientKey's.
	clients bool

	mu     sync.Mutex
	hits   map[string]*failures
	global failures // of all keys, for clients
	sweep  time.Time
}

type failures struct {
	count int
	reset time.Time
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{max: max, window: window, hits: make(map[string]*failures)}
}

// newClientLimiter caps failed password checks per client, max a window.
// An IPv6 client's /56 and /48 have budgets of their own too, of
// per56Failures and per48Failures times max: whoever has one has 2^8 or
// 2^16 /64s, which clientKey takes for as many clients. Past
// globalFailures times max failures of all clients, clients that failed in
// the window wait for the next, so that guesses from many networks cannot
// keep the hashing busy, while people who have not failed still sign in.
func newClientLimiter(max int, window time.Duration) *rateLimiter {
	l := newRateLimiter(max, window)
	l.clients = true
	return l
}

// budget is one that an attempt counts against.
type budget struct {
	key string
	max int
}

// budgets are those that an attempt of key counts against.
func (l *rateLimiter) budgets(key string) []budget {
	b := []budget{{key, l.max}}
	p, err := netip.ParsePrefix(key)
	if !l.clients || err != nil || !p.Addr().Is6() {
		return b
	}
	wider := func(bits, times int) budget {
		q, _ := p.Addr().Prefix(bits) // fails only for more bits than an address has
		return budget{q.String(), times * l.max}
	}
	return append(b, wider(56, per56Failures), wider(48, per48Failures))
}

// attempt returns how long key is still blocked, or 0 if the attempt may
// proceed, in which case it is counted if count is set.
func (l *rateLimiter) attempt(key string, count bool, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()

	budgets := l.budgets(key)
	for _, b := range budgets {
		if f := l.live(b.key, now); f != nil && f.count >= b.max {
			return f.reset.Sub(now)
		}
	}
	if l.clients {
		if !now.Before(l.global.reset) {
			l.global = failures{reset: now.Add(l.window)}
		}
		if f := l.live(key, now); f != nil && f.count > 0 && l.global.count >= globalFailures*l.max {
			return l.global.reset.Sub(now)
		}
	}
	if !count {
		return 0
	}
	for _, b := range budgets {
		f := l.live(b.key, now)
		if f == nil {
			l.evict(now)
			f = &failures{reset: now.Add(l.window)}
			l.hits[b.key] = f
		}
		f.count++
	}
	if l.clients {
		l.global.count++
	}
	return 0
}

// live returns the failures of key in the current window, nil if none.
func (l *rateLimiter) live(key string, now time.Time) *failures {
	if f := l.hits[key]; f != nil && now.Before(f.reset) {
		return f
	}
	return nil
}

// evict drops expired entries once per window and makes room when full.
func (l *rateLimiter) evict(now time.Time) {
	if !now.Before(l.sweep) || len(l.hits) >= maxTrackedClients {
		for k, f := range l.hits {
			if !now.Before(f.reset) {
				delete(l.hits, k)
			}
		}
		l.sweep = now.Add(l.window)
	}
	for k := range l.hits {
		if len(l.hits) < maxTrackedClients {
			break
		}
		delete(l.hits, k)
	}
}

// refund takes back one counted failure, for an attempt that was counted
// before it ran and then succeeded.
func (l *rateLimiter) refund(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, b := range l.budgets(key) {
		if f := l.hits[b.key]; f != nil && f.count > 0 {
			f.count--
		}
	}
	if l.clients && l.global.count > 0 {
		l.global.count--
	}
}
