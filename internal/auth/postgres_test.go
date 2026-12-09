package auth_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/casbin/casbin/v3"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"goftp/internal/auth"
	"goftp/internal/db/dbtest"
)

func tokenHash() []byte {
	sum := sha256.Sum256([]byte(rand.Text()))
	return sum[:]
}

func TestPgSessions(t *testing.T) {
	pool, _ := dbtest.Open(t)
	st := auth.NewPgStore(pool)
	ctx := context.Background()
	id, err := st.CreateUser(ctx, "dave", "hash")
	if err != nil {
		t.Fatal(err)
	}
	dave, err := st.UserByName(ctx, "dave")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, "dave", "hash"); !errors.Is(err, auth.ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := st.UserByName(ctx, "nobody"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("missing user: %v", err)
	}
	if err := st.SetPassword(ctx, id+1, "x", false); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("SetPassword of a missing user: %v", err)
	}

	expired := tokenHash()
	if err := st.CreateSession(ctx, expired, dave, time.Now().Add(-time.Minute), auth.Client{}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionUser(ctx, expired, auth.Client{}); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("expired session: %v", err)
	}
	// A user's sessions are capped; the newest survive.
	var hashes [][]byte
	for range 105 {
		h := tokenHash()
		hashes = append(hashes, h)
		if err := st.CreateSession(ctx, h, dave, time.Now().Add(time.Hour), auth.Client{}, 0); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&n); err != nil || n != 100 {
		t.Errorf("%d sessions kept: %v", n, err)
	}
	if u, err := st.SessionUser(ctx, hashes[104], auth.Client{}); err != nil || u.Username != "dave" {
		t.Errorf("newest session: %v %v", u, err)
	}
	if _, err := st.SessionUser(ctx, hashes[0], auth.Client{}); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("oldest session kept: %v", err)
	}

	if err := st.CreateSession(ctx, expired, dave, time.Now().Add(-time.Minute), auth.Client{}, 0); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteExpiredSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE expires_at <= now()").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d expired sessions left: %v", n, err)
	}

	// Sessions note where they were last used from, at most once a minute.
	mine, other := hashes[104], hashes[103]
	phone := auth.Client{IP: "192.0.2.7", Agent: "phone"}
	if err := st.DeleteOtherSessions(ctx, dave.ID, mine); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, other, dave, time.Now().Add(time.Hour), phone, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE sessions SET last_seen_at = now() - interval '2 minutes' WHERE token_hash = $1", mine); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionUser(ctx, mine, auth.Client{IP: "198.51.100.1", Agent: "laptop"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionUser(ctx, other, auth.Client{IP: "203.0.113.9", Agent: "thief"}); err != nil {
		t.Fatal(err)
	}
	list, err := st.UserSessions(ctx, dave.ID, mine)
	if err != nil || len(list) != 2 || !list[0].Current || list[0].Agent != "laptop" || list[0].IP != "198.51.100.1" ||
		list[1].Current || list[1].Agent != "phone" || list[1].IP != "192.0.2.7" || time.Since(list[0].LastSeenAt) > time.Minute {
		t.Fatalf("sessions: %+v %v", list, err)
	}
	if err := st.DeleteUserSession(ctx, id+1, list[1].ID); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("deleting another user's session: %v", err)
	}
	if err := st.DeleteUserSession(ctx, dave.ID, list[1].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionUser(ctx, other, auth.Client{}); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("ended session: %v", err)
	}
	if list, err := st.UserSessions(ctx, dave.ID, nil); err != nil || len(list) != 1 || list[0].Current {
		t.Errorf("sessions left: %+v %v", list, err)
	}
}

// Policy changes made elsewhere, e.g. by the CLI, reach running servers.
func TestWatchPolicies(t *testing.T) {
	pool, _ := dbtest.Open(t)
	server, err := auth.NewPgEnforcer(pool)
	if err != nil {
		t.Fatal(err)
	}
	watch(t, pool, server)

	cli, err := auth.NewPgEnforcer(pool)
	if err != nil {
		t.Fatal(err)
	}
	waitFor := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			ok, err := server.Enforce(auth.Anonymous, "/pub/x", auth.ActRead)
			if err != nil {
				t.Fatal(err)
			}
			if ok == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("policy not reloaded, still %v", ok)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if _, err := cli.AddPolicy(auth.Anonymous, "/pub/*", auth.ActRead); err != nil {
		t.Fatal(err)
	}
	waitFor(true)
	if _, err := cli.RemovePolicy(auth.Anonymous, "/pub/*", auth.ActRead); err != nil {
		t.Fatal(err)
	}
	waitFor(false)
	if _, err := cli.AddRoleForUser(auth.Subject("erin"), "user"); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.DeleteUser(auth.Subject("erin")); err != nil {
		t.Fatal(err)
	}
	if err := cli.SavePolicy(); err != nil {
		t.Fatal(err)
	}
	fresh, err := auth.NewPgEnforcer(pool)
	if err != nil {
		t.Fatal(err)
	}
	perms := 0
	for _, rule := range auth.DefaultPolicies {
		if rule[0] == "p" {
			perms++
		}
	}
	if got, _ := fresh.GetPolicy(); len(got) != perms {
		t.Errorf("policies after SavePolicy: %v", got)
	}
}

// watch runs WatchPolicies for e until the test ends.
func watch(t *testing.T, pool *pgxpool.Pool, e *casbin.SyncedEnforcer) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		auth.WatchPolicies(ctx, pool, e, zap.NewNop())
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// Running servers never see a user without a role while it changes.
func TestSetRoleKeepsARole(t *testing.T) {
	pool, _ := dbtest.Open(t)
	server, err := auth.NewPgEnforcer(pool)
	if err != nil {
		t.Fatal(err)
	}
	watch(t, pool, server)
	e, err := auth.NewPgEnforcer(pool)
	if err != nil {
		t.Fatal(err)
	}
	svc := auth.NewService(auth.NewPgStore(pool), e, time.Hour)
	if _, err := svc.CreateUser(context.Background(), "bob", "user"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for ok := false; !ok; ok, _ = server.Enforce(auth.Subject("bob"), "/x", auth.ActRead) {
		if time.Now().After(deadline) {
			t.Fatal("new user never allowed")
		}
		time.Sleep(10 * time.Millisecond)
	}

	var denied atomic.Int64
	stop := make(chan struct{})
	polled := make(chan struct{})
	go func() {
		defer close(polled)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if ok, _ := server.Enforce(auth.Subject("bob"), "/x", auth.ActRead); !ok {
				denied.Add(1)
			}
		}
	}()
	for i := range 20 {
		if err := svc.SetRole(context.Background(), "bob", []string{"operator", "user"}[i%2]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	close(stop)
	<-polled
	if n := denied.Load(); n > 0 {
		t.Errorf("bob was denied %d times while changing roles", n)
	}
	if svc.Role("bob") != "user" {
		t.Errorf("roles %q", svc.Role("bob"))
	}
}

// The listener's connection never returns to the pool, and does not
// starve a pool of one.
func TestWatchPoliciesLeavesPoolUsable(t *testing.T) {
	_, raw := dbtest.Open(t)
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("pool_max_conns", "1")
	u.RawQuery = q.Encode()
	pool, err := pgxpool.New(context.Background(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	e, err := auth.NewPgEnforcer(pool)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		auth.WatchPolicies(ctx, pool, e, zap.NewNop())
		close(done)
	}()
	query := func(when string) {
		qctx, qcancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer qcancel()
		if _, err := pool.Exec(qctx, "SELECT 1"); err != nil {
			t.Errorf("query %s: %v", when, err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	query("while listening")
	cancel()
	<-done
	for range 3 {
		query("after listening")
	}
}

// Casbin calls the batch and update methods of adapters without checking
// that they exist.
func TestAdapterBatchAndUpdate(t *testing.T) {
	pool, _ := dbtest.Open(t)
	e, err := auth.NewPgEnforcer(pool)
	if err != nil {
		t.Fatal(err)
	}
	steps := []func() (bool, error){
		func() (bool, error) { return e.AddRolesForUser("user:a", []string{"user", "operator"}) },
		func() (bool, error) {
			return e.AddPolicies([][]string{{"user:a", "/a/*", "read"}, {"user:a", "/b/*", "read"}})
		},
		func() (bool, error) {
			return e.UpdatePolicy([]string{"user:a", "/a/*", "read"}, []string{"user:a", "/a/*", "write"})
		},
		func() (bool, error) {
			return e.UpdatePolicies([][]string{{"user:a", "/b/*", "read"}}, [][]string{{"user:a", "/c/*", "read"}})
		},
		func() (bool, error) {
			return e.UpdateFilteredPolicies([][]string{{"user:a", "/d/*", "read"}}, 1, "/c/*")
		},
		func() (bool, error) { return e.RemovePolicies([][]string{{"user:a", "/a/*", "write"}}) },
	}
	for i, step := range steps {
		if ok, err := step(); !ok || err != nil {
			t.Fatalf("step %d: %v, %v", i, ok, err)
		}
	}
	stored, err := auth.NewPgEnforcer(pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []*casbin.SyncedEnforcer{e, stored} {
		perms, _ := e.GetFilteredPolicy(0, "user:a")
		roles, _ := e.GetRolesForUser("user:a")
		slices.Sort(roles)
		if len(perms) != 1 || strings.Join(perms[0], " ") != "user:a /d/* read" || strings.Join(roles, " ") != "operator user" {
			t.Errorf("policies %v, roles %v", perms, roles)
		}
	}
}

// The limit on a user's links counts unexpired ones only.
func TestPgShareLimit(t *testing.T) {
	pool, _ := dbtest.Open(t)
	st := auth.NewPgStore(pool)
	ctx := context.Background()
	id, err := st.CreateUser(ctx, "ann", "hash")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO shares (token_hash, path, is_dir, created_by, expires_at)
		SELECT sha256(i::text::bytea), '/f', false, $1, now() + CASE WHEN i < $2 THEN interval '1 hour' ELSE interval '-1 hour' END
		FROM generate_series(1, $2 + 5) AS i`, id, auth.MaxShares); err != nil {
		t.Fatal(err)
	}
	sh := &auth.Share{Path: "/f", CreatedBy: id, ExpiresAt: time.Now().Add(time.Hour)}
	if err := st.CreateShare(ctx, tokenHash(), sh, "hash"); err != nil || sh.ID == 0 || sh.CreatedAt.IsZero() {
		t.Fatalf("last link: %+v %v", sh, err)
	}
	if err := st.CreateShare(ctx, tokenHash(), &auth.Share{Path: "/f", CreatedBy: id, ExpiresAt: time.Now().Add(time.Hour)}, "hash"); !errors.Is(err, auth.ErrTooMany) {
		t.Errorf("one link too many: %v", err)
	}
	if err := st.DeleteExpiredShares(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM shares").Scan(&n); err != nil || n != auth.MaxShares {
		t.Errorf("%d links after purging, want %d: %v", n, auth.MaxShares, err)
	}
}

// A link keeps the addresses it works from, or none.
func TestPgShareIPs(t *testing.T) {
	pool, _ := dbtest.Open(t)
	st := auth.NewPgStore(pool)
	ctx := context.Background()
	id, err := st.CreateUser(ctx, "ann", "hash")
	if err != nil {
		t.Fatal(err)
	}
	for _, ips := range [][]netip.Prefix{nil, {netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::1/128")}} {
		h := tokenHash()
		if err := st.CreateShare(ctx, h, &auth.Share{Path: "/f", CreatedBy: id, ExpiresAt: time.Now().Add(time.Hour), AllowedIPs: ips}, "hash"); err != nil {
			t.Fatal(err)
		}
		if sh, err := st.ShareByToken(ctx, h); err != nil || !slices.Equal(sh.AllowedIPs, ips) {
			t.Errorf("stored %v, read %+v: %v", ips, sh, err)
		}
	}
}

func TestPgPushSubscriptions(t *testing.T) {
	pool, _ := dbtest.Open(t)
	st := auth.NewPgStore(pool)
	ctx := context.Background()
	var users []*auth.User
	var sessions [][]byte
	for _, name := range []string{"dave", "erin"} {
		if _, err := st.CreateUser(ctx, name, "hash"); err != nil {
			t.Fatal(err)
		}
		u, err := st.UserByName(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		h := tokenHash()
		if err := st.CreateSession(ctx, h, u, time.Now().Add(time.Hour), auth.Client{}, 0); err != nil {
			t.Fatal(err)
		}
		users, sessions = append(users, u), append(sessions, h)
	}
	sub := func(i int) *auth.PushSubscription {
		return &auth.PushSubscription{Endpoint: "https://fcm.googleapis.com/fcm/send/" + strconv.Itoa(i), P256dh: "key", Auth: "secret"}
	}
	if err := st.SavePushSubscription(ctx, tokenHash(), sub(0)); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("without a session: %v", err)
	}
	// A user's subscriptions are capped; the newest survive.
	for i := range auth.MaxPushSubscriptions + 1 {
		if err := st.SavePushSubscription(ctx, sessions[0], sub(i)); err != nil {
			t.Fatal(err)
		}
	}
	list, err := st.PushSubscriptions(ctx, users[0].ID)
	if err != nil || len(list) != auth.MaxPushSubscriptions || list[0].Endpoint != sub(1).Endpoint || list[0].UserID != users[0].ID {
		t.Fatalf("subscriptions: %d %v", len(list), err)
	}
	// One browser, one user: the endpoint moves to whoever subscribed last.
	if err := st.SavePushSubscription(ctx, sessions[1], sub(1)); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.PushSubscriptions(ctx, users[1].ID); len(list) != 1 || list[0].Endpoint != sub(1).Endpoint {
		t.Errorf("erin's: %v", list)
	}
	if err := st.DeletePushSubscription(ctx, users[0].ID, sub(1).Endpoint); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.PushSubscriptions(ctx, users[1].ID); len(list) != 1 {
		t.Error("dave deleted erin's subscription")
	}
	// They end with their session.
	if err := st.DeleteSession(ctx, sessions[0]); err != nil {
		t.Fatal(err)
	}
	if list, _ := st.PushSubscriptions(ctx, users[0].ID); len(list) != 0 {
		t.Errorf("after signing out: %d", len(list))
	}

	// The VAPID key pair is made once.
	if pub, priv, err := st.VAPIDKeys(ctx, "pub1", "priv1"); err != nil || pub != "pub1" || priv != "priv1" {
		t.Fatalf("VAPID keys: %s %s %v", pub, priv, err)
	}
	if pub, priv, err := st.VAPIDKeys(ctx, "pub2", "priv2"); err != nil || pub != "pub1" || priv != "priv1" {
		t.Errorf("VAPID keys replaced: %s %s %v", pub, priv, err)
	}
}

func TestPgFavorites(t *testing.T) {
	pool, _ := dbtest.Open(t)
	st := auth.NewPgStore(pool)
	ctx := context.Background()
	var ids []int64
	for _, name := range []string{"dave", "erin"} {
		id, err := st.CreateUser(ctx, name, "hash")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	add := func(user int64, p string) error {
		return st.AddFavorite(ctx, &auth.Favorite{UserID: user, Path: p})
	}
	for i := range auth.MaxFavorites {
		if err := add(ids[0], "/f/"+strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := add(ids[0], "/one-too-many"); !errors.Is(err, auth.ErrTooMany) {
		t.Errorf("past the cap: %v", err)
	}
	if err := add(ids[0], "/f/0"); err != nil {
		t.Errorf("starred again: %v", err)
	}
	if err := add(ids[1], "/f/1"); err != nil {
		t.Fatal(err)
	}
	// A move onto another of their favorites keeps one.
	if err := st.MoveFavorite(ctx, ids[0], "/f/0", "/f/1"); err != nil {
		t.Fatal(err)
	}
	if err := st.MoveFavorite(ctx, ids[0], "/f/2", "/f/2"); err != nil {
		t.Fatal(err)
	}
	mine, err := st.Favorites(ctx, ids[0])
	if err != nil || len(mine) != auth.MaxFavorites-1 || slices.ContainsFunc(mine, func(f auth.Favorite) bool { return f.Path == "/f/0" }) ||
		!slices.ContainsFunc(mine, func(f auth.Favorite) bool { return f.Path == "/f/2" }) {
		t.Errorf("dave's: %d %v", len(mine), err)
	}
	if all, _ := st.Favorites(ctx, 0); len(all) != auth.MaxFavorites {
		t.Errorf("everyone's: %d", len(all))
	}
	if err := st.DeleteFavorite(ctx, ids[1], "/f/1"); err != nil {
		t.Fatal(err)
	}
	if theirs, _ := st.Favorites(ctx, ids[1]); len(theirs) != 0 {
		t.Errorf("erin's: %v", theirs)
	}
	if mine, _ := st.Favorites(ctx, ids[0]); len(mine) != auth.MaxFavorites-1 {
		t.Error("erin deleted dave's favorite")
	}
}
