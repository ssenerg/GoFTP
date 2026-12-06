package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"goftp/internal/auth"
)

const iPhoneAgent = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"

func TestDevices(t *testing.T) {
	ta := newTestAuth(t)
	f := newFixtureWith(t, ta)
	me, name := f.as("user"), userOfRole("user")
	signIn := func() *auth.Session {
		t.Helper()
		ctx := auth.WithClient(context.Background(), auth.Client{IP: "192.0.2.7", Agent: iPhoneAgent})
		sess, err := ta.svc.Login(ctx, name, testPassword(name))
		if err != nil {
			t.Fatal(err)
		}
		return sess
	}
	phone := signIn()

	_, body := me.do(t, "GET", devicesPath, "Accept", "text/html")
	ids := regexp.MustCompile(`name="id" value="(\d+)"`).FindAllStringSubmatch(body, -1)
	if len(ids) != 1 || !strings.Contains(body, "<span>Safari on iPhone</span>") || !strings.Contains(body, "192.0.2.7") ||
		!strings.Contains(body, `<span class="badge">This device</span>`) || !strings.Contains(body, "Sign out all others") {
		t.Fatalf("devices: %s", body)
	}
	end := func(f *fixture, form string, headers ...string) *http.Response {
		t.Helper()
		resp, _ := f.send(t, "POST", devicesPath, strings.NewReader(form), append([]string{"Content-Type", formType}, headers...)...)
		return resp
	}
	// Only its user may sign a device out.
	if resp := end(f.as("admin"), "action=end&id="+ids[0][1]); resp.StatusCode != http.StatusNotFound {
		t.Errorf("another user signing it out: %d", resp.StatusCode)
	}
	resp := end(me, "action=end&id="+ids[0][1], "Accept", "text/html")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != devicesPath+"?done=ended" {
		t.Errorf("sign out: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, err := ta.svc.Authenticate(context.Background(), phone.Token); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("signed out device: %v", err)
	}
	if got := f.logs.entries("session ended"); len(got) != 1 || got[0]["user"] != name {
		t.Errorf("logged %v", got)
	}

	// All others at once, but not the visitor's own.
	phone = signIn()
	if resp := end(me, "action=end-others"); resp.StatusCode != http.StatusNoContent {
		t.Errorf("sign out others: %d", resp.StatusCode)
	}
	if _, err := ta.svc.Authenticate(context.Background(), phone.Token); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("other device: %v", err)
	}
	if _, body := me.do(t, "GET", devicesPath, "Accept", "text/html"); strings.Contains(body, `name="id"`) || strings.Contains(body, "Sign out all others") {
		t.Errorf("devices left: %s", body)
	}
	if resp, _ := f.as("").do(t, "GET", devicesPath); resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusSeeOther {
		t.Errorf("anonymous: %d", resp.StatusCode)
	}
}

func TestDeviceName(t *testing.T) {
	for agent, want := range map[string]string{
		iPhoneAgent: "Safari on iPhone",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0":                                          "Firefox on macOS",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0": "Edge on Windows",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36":         "Chrome on Android",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36":                         "Chrome on Linux",
		"rclone/v1.68.2": "rclone",
		"curl/8.7.1":     "curl",
		"":               "Unknown device",
	} {
		if got := deviceName(agent); got != want {
			t.Errorf("deviceName(%q) = %q, want %q", agent, got, want)
		}
	}
}
