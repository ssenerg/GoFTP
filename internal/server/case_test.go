package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goftp/internal/auth"
)

// Where the file system folds case fully, as APFS does, rules do too:
// "ſalaries" is "salaries" there, and "straße" is "strasse".
func TestFullCaseFolding(t *testing.T) {
	ta := newTestAuth(t)
	f := newFixtureWith(t, ta)
	f.write(t, "hr/salaries/pay.txt", "secret")
	f.write(t, "docs/rules.txt", "rules")
	f.write(t, "strasse/a.txt", "a")
	if !f.srv.sameEntry("hr/salaries", "hr/ſalaries") || !f.srv.sameEntry("strasse", "straße") {
		t.Skip("names are not found in other cases here")
	}
	for _, p := range [][2]string{{"!/hr/salaries/*", "*"}, {"!/docs/rules.txt", auth.ActOverwrite}, {"!/strasse/*", auth.ActRead}} {
		if _, err := ta.svc.AddPolicy("admin", p[0], p[1]); err != nil {
			t.Fatal(err)
		}
	}
	admin := f.as("admin")
	if resp, _ := post(t, admin, "/hr/", "rename=%C5%BFalaries&to=open"); resp.StatusCode < 400 {
		t.Errorf("rename: %d", resp.StatusCode)
	}
	for _, uri := range []string{"/hr/%C5%BFalaries/pay.txt", "/stra%C3%9Fe/a.txt"} {
		if resp, _ := admin.do(t, "GET", uri); resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s: %d", uri, resp.StatusCode)
		}
	}
	if resp, _ := admin.send(t, "PUT", "/docs/rule%C5%BF.txt", strings.NewReader("x")); resp.StatusCode != http.StatusForbidden {
		t.Errorf("PUT: %d", resp.StatusCode)
	}
	if readFile(t, f.dir, "hr/salaries/pay.txt") != "secret" || readFile(t, f.dir, "docs/rules.txt") != "rules" {
		t.Error("changed anyway")
	}

	// The kernel tells how a name is stored, a symlink's own too.
	if err := os.Symlink("rules.txt", filepath.Join(f.dir, "docs", "Link")); err != nil {
		t.Fatal(err)
	}
	dir, err := f.srv.root.OpenRoot("docs")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if _, ok := storedName(dir, "rules.txt"); !ok {
		return // not where the kernel does not tell
	}
	for name, want := range map[string]string{"RULEſ.TXT": "/docs/rules.txt", "link": "/docs/Link", "new.txt": "/docs/new.txt"} {
		if got := f.srv.realEntry(dir, "/docs", name); got != want {
			t.Errorf("realEntry %s: %s, want %s", name, got, want)
		}
	}
}

// Where rules compare names as spelled, entries on a file system that
// finds them in other spellings too are not served.
func TestOtherSpellingsRefused(t *testing.T) {
	f := newFixture(t)
	f.write(t, "a.txt", "a")
	if !f.srv.sameEntry("a.txt", "A.TXT") {
		t.Skip("names are found only as spelled here")
	}
	if resp, _ := f.do(t, "GET", "/a.txt"); resp.StatusCode != http.StatusOK {
		t.Fatalf("with folded rules: %d", resp.StatusCode)
	}
	file, err := f.srv.root.Open("a.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if !otherSpellings(f.srv.root, "a.txt", file, false) {
		t.Skip("this platform cannot tell")
	}
	f.srv.fold = nil
	if resp, _ := f.do(t, "GET", "/a.txt"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("with rules as spelled: %d", resp.StatusCode)
	}
	if e := f.logs.entries("not served: on a file system that finds names in other spellings too"); len(e) == 0 || e[0]["path"] != "/a.txt" {
		t.Errorf("not logged: %v", e)
	}
}
