package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestFavorites(t *testing.T) {
	f := newFixture(t)
	f.write(t, "docs/a.txt", "a")
	f.write(t, "docs/b.bin", "b")
	f.write(t, "docs/sub/c.txt", "c")
	user, admin := f.as("user"), f.as("admin")
	star := func(f *fixture, action, p string, headers ...string) *http.Response {
		t.Helper()
		resp, _ := post(t, f, favoritesPath, "action="+action+"&path="+p, headers...)
		return resp
	}
	favorites := func() string {
		t.Helper()
		resp, body := user.do(t, "GET", favoritesPath, "Accept", "text/html")
		expectStatus(t, resp, http.StatusOK)
		return body
	}

	// Read-only users star too, from the ⋯ menu, and get back to the folder.
	_, body := user.do(t, "GET", "/docs/", "Accept", "text/html")
	if !strings.Contains(body, `data-item="a.txt" data-path="/docs/a.txt" data-dir="false" data-favorite="false"`) || !strings.Contains(body, `data-kind="favorite"`) {
		t.Fatalf("no menu to star from: %s", body)
	}
	resp := star(user, "add", "/docs/a.txt", "Accept", "text/html")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/docs/" {
		t.Errorf("starring: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	for _, p := range []string{"/docs/sub", "/docs/b.bin", "/docs/a.txt"} {
		if resp := star(user, "add", p); resp.StatusCode != http.StatusNoContent {
			t.Errorf("starring %s: %d", p, resp.StatusCode)
		}
	}
	for p, want := range map[string]int{"/docs/nope.txt": http.StatusNotFound, "/": http.StatusBadRequest, "docs": http.StatusBadRequest} {
		if resp := star(user, "add", p); resp.StatusCode != want {
			t.Errorf("starring %s: %d, want %d", p, resp.StatusCode, want)
		}
	}
	if resp := star(f.as(""), "add", "/docs/a.txt"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", resp.StatusCode)
	}
	_, body = user.do(t, "GET", "/docs/", "Accept", "text/html")
	if !strings.Contains(body, `<span>a.txt</span><svg class="i fav-mark"`) || !strings.Contains(body, `data-path="/docs/a.txt" data-dir="false" data-favorite="true"`) {
		t.Errorf("a.txt not marked: %s", body)
	}
	if _, body := admin.do(t, "GET", "/docs/", "Accept", "text/html"); strings.Contains(body, `class="i fav-mark"`) {
		t.Error("starred for someone else")
	}
	body = favorites()
	for _, want := range []string{`<a href="/docs/a.txt?view">`, `<a href="/docs/b.bin">`, `<a href="/docs/sub/"><svg class="i kind k-folder"`, `in <a href="/docs/">/docs/</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("favorites lack %s", want)
		}
	}

	// They follow renames and moves, go with deletion, and show what is
	// gone otherwise.
	if resp, _ := post(t, admin, "/docs/", "rename=a.txt&to=z.txt"); resp.StatusCode >= 300 {
		t.Fatalf("rename: %d", resp.StatusCode)
	}
	if resp, _ := post(t, admin, "/", "rename=docs&to=papers"); resp.StatusCode >= 300 {
		t.Fatalf("rename: %d", resp.StatusCode)
	}
	if resp, _ := post(t, admin, "/papers/", "delete=b.bin"); resp.StatusCode >= 300 {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if err := os.Remove(filepath.Join(f.dir, "papers", "sub", "c.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.dir, "papers", "sub")); err != nil {
		t.Fatal(err)
	}
	body = favorites()
	if !strings.Contains(body, `<a href="/papers/z.txt?view">`) || strings.Contains(body, "b.bin") || strings.Contains(body, "/docs/") ||
		!strings.Contains(body, `<span>sub</span><span class="chip">gone</span>`) {
		t.Errorf("favorites after moves: %s", body)
	}

	// Removing one.
	resp = star(user, "remove", "/papers/z.txt", "Accept", "text/html")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/papers/" {
		t.Errorf("unstarring: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = post(t, user, favoritesPath, "action=remove&path=/papers/sub&back=favorites", "Accept", "text/html")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != favoritesPath {
		t.Errorf("unstarring from favorites: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if body := favorites(); !strings.Contains(body, "You have no favorites.") {
		t.Errorf("favorites left: %s", body)
	}
}

// Favorites do not follow what moves where their user may not open it, as
// they would show them where.
func TestFavoritesStayOut(t *testing.T) {
	ta := newTestAuth(t)
	f := newFixtureWith(t, ta, withHomes)
	dora := f.signedIn(ta.addUser(t, "dora", "user"))
	erin := f.signedIn(ta.addUser(t, "erin", "user"))
	f.write(t, "home/dora/docs/a.txt", "a")
	id := grant(t, dora, "/home/dora/docs", "erin", "read")
	expectStatus(t, respOf(post(t, erin, favoritesPath, "action=add&path=/home/dora/docs/a.txt")), http.StatusNoContent)
	if resp, _ := post(t, dora, sharesPath, "action=ungrant&id="+strconv.FormatInt(id, 10)); resp.StatusCode >= 400 {
		t.Fatalf("ungrant: %d", resp.StatusCode)
	}
	if resp, _ := post(t, dora, "/home/dora/", "rename=docs&to=secret"); resp.StatusCode >= 300 {
		t.Fatalf("rename: %d", resp.StatusCode)
	}
	if _, body := erin.do(t, "GET", favoritesPath, "Accept", "text/html"); strings.Contains(body, "secret") || !strings.Contains(body, "You have no favorites.") {
		t.Errorf("erin's favorites: %s", body)
	}
}
