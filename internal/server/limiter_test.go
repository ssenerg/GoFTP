package server

import (
	"fmt"
	"testing"
	"time"
)

// Whoever has an IPv6 /48 has 2^16 /64s, which clientKey takes for as many
// clients: guesses spread over them still meet the budgets of the /56 and
// the /48.
func TestClientLimiterWiderPrefixes(t *testing.T) {
	l := newClientLimiter(2, time.Minute)
	now := time.Unix(1000, 0)
	// key is that of a client in the /64 number n of 2001:db8::/48, whose
	// /56s hold 256 each.
	key := func(n int) string { return clientKey(fmt.Sprintf("2001:db8:0:%x::1", n)) }
	tried := func(k string) bool { return l.attempt(k, true, now) == 0 }

	for n := range 2 * per56Failures {
		if !tried(key(n)) {
			t.Fatalf("/64 %d blocked", n)
		}
	}
	if tried(key(200)) {
		t.Error("a /56 went past its budget")
	}
	for n := 256; n < 256+2*(per48Failures-per56Failures); n++ {
		if !tried(key(n)) {
			t.Fatalf("/64 %d, of another /56, blocked", n)
		}
	}
	if got := l.attempt(key(512), false, now); got != time.Minute {
		t.Errorf("a /48 past its budget: blocked for %v", got)
	}
	for _, other := range []string{clientKey("2001:db8:1::1"), clientKey("192.0.2.1")} {
		if !tried(other) {
			t.Errorf("%s blocked", other)
		}
	}
	if l.attempt(key(512), false, now.Add(time.Minute)) != 0 {
		t.Error("the block outlived the window")
	}
}

// Past the budget of all clients, guesses from many networks, which would
// keep the hashing busy, wait for the next window; clients that have not
// failed are still checked.
func TestClientLimiterGlobalBudget(t *testing.T) {
	l := newClientLimiter(2, time.Minute)
	now := time.Unix(1000, 0)
	ip := func(i int) string { return clientKey(fmt.Sprintf("10.0.%d.%d", i>>8, i&255)) }
	for i := range globalFailures * 2 {
		if l.attempt(ip(i), true, now) != 0 {
			t.Fatalf("client %d blocked", i)
		}
	}
	if got := l.attempt(ip(0), true, now.Add(time.Second)); got != 59*time.Second {
		t.Errorf("a client that failed: blocked for %v", got)
	}
	fresh := ip(1000)
	if l.attempt(fresh, true, now.Add(time.Second)) != 0 {
		t.Error("a client that had not failed was blocked")
	}
	l.refund(fresh) // its password was right
	if l.attempt(fresh, false, now.Add(time.Second)) != 0 {
		t.Error("a client that signed in was blocked")
	}
	if l.attempt(ip(0), false, now.Add(time.Minute)) != 0 {
		t.Error("the block outlived the window")
	}
	// Other limiters, as of users' successful checks, have none.
	plain := newRateLimiter(2, time.Minute)
	for i := range globalFailures * 2 {
		plain.attempt(ip(i), true, now)
	}
	if plain.attempt(ip(0), false, now) != 0 {
		t.Error("a plain limiter has a global budget")
	}
}
