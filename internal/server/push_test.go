package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// pushStub stands in for the push services.
type pushStub struct {
	reqs   chan *http.Request
	status int
}

func (p *pushStub) Do(r *http.Request) (*http.Response, error) {
	status := p.status // read before the test hears of the request
	p.reqs <- r
	return &http.Response{StatusCode: status, Body: http.NoBody}, nil
}

// pushKeys returns the keys of a browser's subscription.
func pushKeys(t *testing.T) map[string]string {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 16)
	_, _ = rand.Read(secret)
	return map[string]string{"p256dh": base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), "auth": base64.RawURLEncoding.EncodeToString(secret)}
}

func TestPushNotifications(t *testing.T) {
	ta := newTestAuth(t)
	f := newFixtureWith(t, ta)
	stub := &pushStub{reqs: make(chan *http.Request, 10), status: http.StatusCreated}
	f.srv.pushClient = stub
	f.write(t, "inbox/old.txt", "x")
	admin := f.as("admin")

	// The Shared page offers them, with the server's key.
	_, body := admin.do(t, "GET", sharesPath, "Accept", "text/html")
	key := regexp.MustCompile(`id="push" data-key="([A-Za-z0-9_-]{87})"`).FindStringSubmatch(body)
	if key == nil {
		t.Fatalf("no toggle: %s", body)
	}
	keys := pushKeys(t)
	subscribe := func(f *fixture, action, endpoint string) int {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"action": action, "endpoint": endpoint, "expirationTime": nil, "keys": keys})
		resp, _ := f.send(t, "POST", pushPath, bytes.NewReader(b), "Content-Type", "application/json")
		return resp.StatusCode
	}
	// The server posts to endpoints of push services only.
	for _, bad := range []string{"https://evil.example/fcm.googleapis.com", "http://fcm.googleapis.com/x", "https://fcm.googleapis.com:8443/x",
		"https://me@fcm.googleapis.com/x", "https://fcm.googleapis.com.evil.example/x", "https://localhost/x"} {
		if got := subscribe(admin, "subscribe", bad); got != http.StatusBadRequest {
			t.Errorf("subscribing %s: %d", bad, got)
		}
	}
	endpoint := "https://fcm.googleapis.com/fcm/send/abc"
	good := keys
	keys = map[string]string{"p256dh": base64.RawURLEncoding.EncodeToString(append([]byte{4}, make([]byte, 64)...)), "auth": good["auth"]}
	if got := subscribe(admin, "subscribe", endpoint); got != http.StatusBadRequest {
		t.Errorf("a key off the curve: %d", got)
	}
	keys = good
	if got := subscribe(f.as(""), "subscribe", endpoint); got != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", got)
	}
	if got := subscribe(admin, "subscribe", endpoint); got != http.StatusNoContent {
		t.Fatalf("subscribing: %d", got)
	}

	// Files sent through the admin's upload link are pushed to them, at
	// most once a minute.
	link, info := createLink(t, admin, url.Values{"path": {"/inbox"}, "kind": {"upload"}})
	id := int64(info["id"].(float64))
	send := func(name string) {
		t.Helper()
		form, ctype := multipartForm(t, formPart{field: "file", filename: name, content: "x"})
		resp, _ := f.as("").send(t, "POST", link+"/", form, "Content-Type", ctype)
		expectStatus(t, resp, http.StatusCreated)
	}
	pushed := func() *http.Request {
		t.Helper()
		select {
		case r := <-stub.reqs:
			return r
		case <-time.After(5 * time.Second):
			t.Fatal("nothing pushed")
			return nil
		}
	}
	send("report.pdf")
	r := pushed()
	if r.URL.String() != endpoint || r.Header.Get("Topic") != "link-"+strconv.FormatInt(id, 10) || r.Header.Get("TTL") != "86400" ||
		r.Header.Get("Content-Encoding") != "aes128gcm" || !strings.HasSuffix(r.Header.Get("Authorization"), ", k="+key[1]) {
		t.Errorf("pushed %s %v", r.URL, r.Header)
	}
	send("second.pdf")
	select {
	case <-stub.reqs:
		t.Error("pushed twice in a minute")
	case <-time.After(200 * time.Millisecond):
	}

	// A subscription its push service no longer knows is dropped.
	stub.status = http.StatusGone
	f.srv.notified.Delete(id)
	send("third.pdf")
	pushed()
	ctx := context.Background()
	u, err := ta.store.UserByName(ctx, userOfRole("admin"))
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if subs, _ := ta.svc.PushSubscriptions(ctx, u.ID); len(subs) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a gone subscription was kept")
		}
	}

	// Turning them off, or signing out, stops them.
	if subscribe(admin, "subscribe", endpoint) != http.StatusNoContent || subscribe(admin, "unsubscribe", endpoint) != http.StatusNoContent {
		t.Fatal("subscribing and unsubscribing")
	}
	if subs, _ := ta.svc.PushSubscriptions(ctx, u.ID); len(subs) != 0 {
		t.Errorf("unsubscribed: %v", subs)
	}
	if subscribe(admin, "subscribe", endpoint) != http.StatusNoContent {
		t.Fatal("subscribing again")
	}
	if err := ta.svc.Logout(ctx, admin.token); err != nil {
		t.Fatal(err)
	}
	if subs, _ := ta.svc.PushSubscriptions(ctx, u.ID); len(subs) != 0 {
		t.Errorf("signed out: %v", subs)
	}

	// The worker that shows them.
	resp, body := f.do(t, "GET", pushPath+"worker.js")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/javascript; charset=utf-8" || !strings.Contains(body, "showNotification") {
		t.Errorf("worker: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}

// Links are noted at most once a minute, and their notes go when older.
func TestFirstInMinute(t *testing.T) {
	var m sync.Map
	now := time.Now()
	if !firstInMinute(&m, 1, now) || firstInMinute(&m, 1, now.Add(30*time.Second)) || !firstInMinute(&m, 1, now.Add(time.Minute)) {
		t.Error("not once a minute")
	}
	firstInMinute(&m, 2, now.Add(3*time.Minute))
	n := 0
	m.Range(func(any, any) bool { n++; return true })
	if _, ok := m.Load(int64(1)); ok || n != 2 {
		t.Errorf("%d notes kept, the old one too: %v", n, ok)
	}
}
