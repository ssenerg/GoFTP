package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"goftp/internal/auth"
	"goftp/internal/config"
)

// createLink makes a link as f's user with the fields of form, and returns
// its path and what the server said of it.
func createLink(t *testing.T, f *fixture, form url.Values) (string, map[string]any) {
	t.Helper()
	form.Set("action", "create")
	if !form.Has("expires") {
		form.Set("expires", "1h")
	}
	resp, body := f.send(t, "POST", sharesPath, strings.NewReader(form.Encode()), "Content-Type", formType)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("creating %v: %d %s", form, resp.StatusCode, body)
	}
	var link map[string]any
	if err := json.Unmarshal([]byte(body), &link); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(link["url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(u.Path, "/"), link
}

func TestUploadLink(t *testing.T) {
	ta := newTestAuth(t)
	f := newFixtureWith(t, ta)
	f.write(t, "inbox/secret.txt", "mine")
	f.write(t, "inbox/sub/deep.txt", "deep")
	f.write(t, "file.txt", "f")
	admin := f.as("admin")
	link, info := createLink(t, admin, url.Values{"path": {"/inbox"}, "kind": {"upload"}})
	if info["upload"] != true || info["max_uses"] != 0.0 {
		t.Errorf("created %v", info)
	}
	anon := f.as("")

	// The page takes files, and shows nothing of what is there.
	resp, body := anon.do(t, "GET", link+"/", "Accept", "text/html")
	expectStatus(t, resp, http.StatusOK)
	if !strings.Contains(body, "Send files to inbox") || !strings.Contains(body, `<form id="upload" class="upload" method="post" enctype="multipart/form-data" action="`+link+`/" data-dropbox="true">`) ||
		strings.Contains(body, "secret") || strings.Contains(body, "sub/") || strings.Contains(body, "deep") {
		t.Errorf("drop box page: %s", body)
	}
	for _, p := range []string{"/secret.txt", "/sub/", "/sub/deep.txt", "/?zip"} {
		resp, body := anon.do(t, "GET", link+p)
		if strings.Contains(body, "mine") || strings.Contains(body, "deep") || (p != "/?zip" && resp.StatusCode != http.StatusNotFound) {
			t.Errorf("GET %s through an upload link: %d %q", p, resp.StatusCode, body)
		}
	}

	// Resumable uploads, under a free name when it is taken.
	loc := startResumable(t, anon, link+"/", "secret.txt", 5)
	expectStatus(t, patchAt(t, anon, loc, 0, "yours"), http.StatusNoContent)
	if readFile(t, f.dir, "inbox/secret.txt") != "mine" || readFile(t, f.dir, "inbox/secret (2).txt") != "yours" {
		t.Error("a taken name was not kept, or the upload not stored")
	}
	loc = startResumable(t, anon, link+"/", "new.txt", 3, "replace=1")
	expectStatus(t, patchAt(t, anon, loc, 0, "new"), http.StatusNoContent)
	if readFile(t, f.dir, "inbox/new.txt") != "new" {
		t.Error("not stored")
	}
	// Forms, for browsers without the page's script.
	form, ctype := multipartForm(t, formPart{field: "file", filename: "secret.txt", content: "form"}, formPart{field: "file", filename: "b.txt", content: "b"})
	resp, _ = anon.send(t, "POST", link+"/", form, "Content-Type", ctype, "Accept", "text/html")
	expectStatus(t, resp, http.StatusSeeOther)
	if got := resp.Header.Get("Location"); got != link+"/?uploaded=2" {
		t.Errorf("Location %q", got)
	}
	if readFile(t, f.dir, "inbox/secret (3).txt") != "form" || readFile(t, f.dir, "inbox/b.txt") != "b" {
		t.Error("form upload not stored")
	}
	if _, body := anon.do(t, "GET", link+"/?uploaded=2", "Accept", "text/html"); !strings.Contains(body, "Sent 2 files.") {
		t.Error("not thanked")
	}
	if e := f.logs.entries("upload"); len(e) != 4 || e[0]["path"] != "/inbox/secret (2).txt" || e[0]["user"] != auth.Anonymous {
		t.Errorf("logged %v", e)
	}

	for _, tc := range []struct {
		name string
		form url.Values
		want int
	}{
		{"file", url.Values{"path": {"/file.txt"}, "kind": {"upload"}}, 400},
		{"bad kind", url.Values{"path": {"/inbox"}, "kind": {"write"}}, 400},
		{"bad limit", url.Values{"path": {"/inbox"}, "max_uses": {"many"}}, 400},
		{"negative limit", url.Values{"path": {"/inbox"}, "max_uses": {"-1"}}, 400},
	} {
		tc.form.Set("action", "create")
		tc.form.Set("expires", "1h")
		if resp, _ := admin.send(t, "POST", sharesPath, strings.NewReader(tc.form.Encode()), "Content-Type", formType); resp.StatusCode != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}
	// Files go through upload links only, and with their password.
	readLink, _ := createLink(t, admin, url.Values{"path": {"/inbox"}})
	locked, _ := createLink(t, admin, url.Values{"path": {"/inbox"}, "kind": {"upload"}, "password": {"correct horse"}})
	for _, l := range []string{readLink, locked} {
		resp, body := tus(t, anon, "POST", l+"/", "", "Upload-Length", "1", "Upload-Metadata", metadata("x.txt"))
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("POST to %s: %d %q", l, resp.StatusCode, body)
		}
	}
	if resp, _ := tus(t, anon, "POST", link+"/sub/", "", "Upload-Length", "1", "Upload-Metadata", metadata("x.txt")); resp.StatusCode != http.StatusForbidden {
		t.Errorf("POST into a folder below: %d", resp.StatusCode)
	}

	// A link works while its creator may add files there.
	erin := ta.addUser(t, "erin", "user")
	for _, act := range []string{auth.ActShare, auth.ActWrite} {
		if _, err := ta.svc.AddPolicy(auth.Subject("erin"), "/inbox/*", act); err != nil {
			t.Fatal(err)
		}
	}
	e := &fixture{srv: f.srv, dir: f.dir, logs: f.logs, auth: ta, token: erin}
	erinLink, _ := createLink(t, e, url.Values{"path": {"/inbox"}, "kind": {"upload"}})
	loc = startResumable(t, anon, erinLink+"/", "late.txt", 4)
	if _, err := ta.svc.RemovePolicy(auth.Subject("erin"), "/inbox/*", auth.ActWrite); err != nil {
		t.Fatal(err)
	}
	if resp := patchAt(t, anon, loc, 0, "late"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("upload after the creator lost the right: %d", resp.StatusCode)
	}
	// The sender may still cancel it.
	if resp, _ := tus(t, anon, "DELETE", loc, ""); resp.StatusCode != http.StatusNoContent {
		t.Errorf("cancelling: %d", resp.StatusCode)
	}
	if resp, _ := anon.do(t, "GET", erinLink+"/"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("page after the creator lost the right: %d", resp.StatusCode)
	}
	if resp, _ := e.send(t, "POST", sharesPath, strings.NewReader("action=create&expires=1h&kind=upload&path=/inbox"), "Content-Type", formType); resp.StatusCode != http.StatusForbidden {
		t.Errorf("creating an upload link without the right to add files: %d", resp.StatusCode)
	}
	// Revoked links take no more data.
	loc = startResumable(t, anon, link+"/", "cut.txt", 4)
	var id int64
	shares, _ := ta.svc.Shares(t.Context(), nil, true)
	for _, sh := range shares {
		if sh.Upload && sh.Path == "/inbox" && sh.PasswordHash == "" && sh.Creator == userOfRole("admin") {
			id = sh.ID
		}
	}
	if err := ta.svc.RevokeShare(t.Context(), nil, id, true); err != nil {
		t.Fatal(err)
	}
	if resp := patchAt(t, anon, loc, 0, "cut!"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("upload through a revoked link: %d", resp.StatusCode)
	}
	if exists(filepath.Join(f.dir, "inbox", "cut.txt")) || len(partials(f.dir)) != 0 {
		t.Errorf("left %v", partials(f.dir))
	}
}

func TestLinkLimits(t *testing.T) {
	f := newFixture(t)
	f.write(t, "a.txt", "0123456789")
	f.write(t, "docs/b.txt", "b")
	admin := f.as("admin")
	anon := f.as("")

	// A file link that allows two downloads.
	link, info := createLink(t, admin, url.Values{"path": {"/a.txt"}, "max_uses": {"2"}})
	if info["max_uses"] != 2.0 {
		t.Errorf("created %v", info)
	}
	_, body := admin.do(t, "GET", sharesPath, "Accept", "text/html")
	if !strings.Contains(body, "0 of 2 downloads<span class=\"faint\">, never opened") {
		t.Errorf("fresh link: %s", body)
	}
	// Its page and HEAD requests do not count, and it shows nothing of
	// the file that would not.
	if _, body := anon.do(t, "GET", link+"/", "Accept", "text/html"); strings.Contains(body, "0123456789") {
		t.Error("the page shows the file")
	}
	if resp, _ := anon.do(t, "GET", link+"/a.txt?inline"); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("shown in the browser: %d", resp.StatusCode)
	}
	expectStatus(t, respOf(anon.do(t, "HEAD", link+"/a.txt")), http.StatusOK)
	// Each download is the whole file, a part asked for too, and counts.
	for i, want := range []int{200, 200, 410} {
		resp, body := anon.do(t, "GET", link+"/a.txt", "Range", "bytes=5-")
		if resp.StatusCode != want || want == 200 && body != "0123456789" {
			t.Errorf("download %d: %d %q, want %d", i+1, resp.StatusCode, body, want)
		}
	}
	// Used up, nothing of it works, and it says why.
	resp, body := anon.do(t, "GET", link+"/", "Accept", "text/html")
	if resp.StatusCode != http.StatusGone || !strings.Contains(body, "used as often as it may be") {
		t.Errorf("used up: %d %s", resp.StatusCode, body)
	}
	if resp, _ := anon.do(t, "GET", link+"/a.txt", "Range", "bytes=5-"); resp.StatusCode != http.StatusGone {
		t.Errorf("part of a used-up link: %d", resp.StatusCode)
	}
	_, body = admin.do(t, "GET", sharesPath, "Accept", "text/html")
	if !strings.Contains(body, "2 of 2 downloads") || !strings.Contains(body, ">used up</span>") || !strings.Contains(body, ", last <time datetime=") {
		t.Errorf("Shared tab: %s", body)
	}

	// A zip is one download.
	folder, _ := createLink(t, admin, url.Values{"path": {"/docs"}, "max_uses": {"1"}})
	if resp, _ := anon.do(t, "GET", folder+"/?zip"); resp.StatusCode != http.StatusOK {
		t.Errorf("zip: %d", resp.StatusCode)
	}
	if resp, _ := anon.do(t, "GET", folder+"/b.txt"); resp.StatusCode != http.StatusGone {
		t.Errorf("after the zip: %d", resp.StatusCode)
	}

	// Upload links count files.
	f.write(t, "inbox/.keep", "")
	drop, _ := createLink(t, admin, url.Values{"path": {"/inbox"}, "kind": {"upload"}, "max_uses": {"1"}})
	if _, body := anon.do(t, "GET", drop+"/", "Accept", "text/html"); !strings.Contains(body, "1 more file may be sent") {
		t.Error("the drop box does not say how many files it takes")
	}
	loc := startResumable(t, anon, drop+"/", "one.txt", 1)
	expectStatus(t, patchAt(t, anon, loc, 0, "1"), http.StatusNoContent)
	if resp, _ := tus(t, anon, "POST", drop+"/", "", "Upload-Length", "1", "Upload-Metadata", metadata("two.txt")); resp.StatusCode != http.StatusGone {
		t.Errorf("a second file: %d", resp.StatusCode)
	}
	_, body = admin.do(t, "GET", sharesPath, "Accept", "text/html")
	if !strings.Contains(body, "1 of 1 file") || !strings.Contains(body, ">upload</span>") {
		t.Errorf("Shared tab: %s", body)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "inbox", "two.txt")); err == nil {
		t.Error("stored past the limit")
	}

	// Browsers are told of the limit when the link is made.
	resp, body = admin.send(t, "POST", sharesPath, strings.NewReader("action=create&expires=1d&path=/inbox&kind=upload&max_uses=5"),
		"Content-Type", formType, "Accept", "text/html")
	expectStatus(t, resp, http.StatusCreated)
	if !strings.Contains(body, "can upload files to <strong>inbox</strong> until") || !strings.Contains(body, ", 5 files at most:") {
		t.Errorf("created page: %s", body)
	}
}

// Whatever the Range header says, a download that sends the start of the
// file counts, and only that does.
func TestLinkCountsWhatIsSent(t *testing.T) {
	f := newFixture(t)
	f.write(t, "a.txt", "0123456789")
	f.write(t, "docs/pic.png", "\x89PNG\r\n\x1a\n")
	f.write(t, "docs/b.txt", "b")
	admin := f.as("admin")
	anon := f.as("")

	for _, headers := range [][]string{
		{"Range", "bytes=-100"},
		{"Range", "bytes=00-"},
		{"Range", "Bytes=0-"},
		{"Range", "junk"},
		{"Range", "bytes=1-,0-0"},
		{"Range", "bytes=5-", "If-Range", `"nope"`},
	} {
		link, _ := createLink(t, admin, url.Values{"path": {"/a.txt"}, "max_uses": {"1"}})
		if resp, _ := anon.do(t, "GET", link+"/a.txt", headers...); resp.StatusCode >= 300 {
			t.Fatalf("%v: %d", headers, resp.StatusCode)
		}
		if resp, _ := anon.do(t, "GET", link+"/a.txt"); resp.StatusCode != http.StatusGone {
			t.Errorf("%v did not count: %d", headers, resp.StatusCode)
		}
	}

	// In a shared folder, a file's page and preview do not count; a zip
	// always does.
	folder, _ := createLink(t, admin, url.Values{"path": {"/docs"}, "max_uses": {"1"}})
	for _, uri := range []string{"/pic.png?view", "/pic.png?inline", "/pic.png?thumb"} {
		if resp, _ := anon.do(t, "GET", folder+uri); resp.StatusCode == http.StatusGone {
			t.Errorf("%s: %d", uri, resp.StatusCode)
		}
	}
	if resp, _ := anon.do(t, "GET", folder+"/?zip&inline"); resp.StatusCode != http.StatusOK {
		t.Errorf("zip: %d", resp.StatusCode)
	}
	if resp, _ := anon.do(t, "GET", folder+"/b.txt"); resp.StatusCode != http.StatusGone {
		t.Errorf("?zip&inline did not count: %d", resp.StatusCode)
	}
}

// A file that is not stored gives its use of the link back.
func TestLinkUploadsGiveUsesBack(t *testing.T) {
	f := newFixture(t, func(cfg *config.Config) { cfg.Upload.MaxSize = 4 })
	f.write(t, "inbox/.keep", "")
	anon := f.as("")
	drop, _ := createLink(t, f.as("admin"), url.Values{"path": {"/inbox"}, "kind": {"upload"}, "max_uses": {"1"}})

	body, ctype := multipartForm(t, formPart{field: "file", filename: "big.txt", content: "too large"})
	if resp, _ := anon.send(t, "POST", drop+"/", body, "Content-Type", ctype); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", resp.StatusCode)
	}
	// A resumable upload that is cancelled gives it back too.
	loc := startResumable(t, anon, drop+"/", "half.txt", 4)
	expectStatus(t, patchAt(t, anon, loc, 0, "ha"), http.StatusNoContent)
	if resp, _ := tus(t, anon, "DELETE", loc, ""); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("cancel: %d", resp.StatusCode)
	}
	body, ctype = multipartForm(t, formPart{field: "file", filename: "ok.txt", content: "ok"})
	if resp, body := anon.send(t, "POST", drop+"/", body, "Content-Type", ctype); resp.StatusCode != http.StatusCreated {
		t.Errorf("after failures: %d %s", resp.StatusCode, body)
	}
	if readFile(t, f.dir, "inbox/ok.txt") != "ok" {
		t.Error("not stored")
	}
}

// Files sent through a link take a free name, also when the name asked for
// is busy.
func TestLinkUploadNames(t *testing.T) {
	f := newFixture(t)
	f.write(t, "inbox/a.txt", "the owner's")
	anon := f.as("")
	drop, _ := createLink(t, f.as("admin"), url.Values{"path": {"/inbox"}, "kind": {"upload"}})

	// An upload, move or deletion of a.txt is under way.
	f.write(t, "inbox/"+lockName("a.txt"), lockMagic+tempPrefix+"X"+tempSuffix+"\n")
	body, ctype := multipartForm(t, formPart{field: "file", filename: "a.txt", content: "a stranger's"})
	if resp, body := anon.send(t, "POST", drop+"/", body, "Content-Type", ctype); resp.StatusCode != http.StatusCreated {
		t.Fatalf("busy name: %d %s", resp.StatusCode, body)
	}
	if readFile(t, f.dir, "inbox/a (2).txt") != "a stranger's" || readFile(t, f.dir, "inbox/a.txt") != "the owner's" {
		t.Error("not stored under a free name")
	}
	if err := os.Remove(filepath.Join(f.dir, "inbox", lockName("a.txt"))); err != nil {
		t.Fatal(err)
	}

	// After a hundred numbered names, a random number.
	for i := 3; i <= 100; i++ {
		f.write(t, "inbox/"+numbered("a.txt", strconv.Itoa(i)), "taken")
	}
	body, ctype = multipartForm(t, formPart{field: "file", filename: "a.txt", content: "the 102nd"})
	if resp, _ := anon.send(t, "POST", drop+"/", body, "Content-Type", ctype); resp.StatusCode != http.StatusCreated {
		t.Fatalf("101 taken names: %d", resp.StatusCode)
	}
	entries, _ := os.ReadDir(filepath.Join(f.dir, "inbox"))
	random := 0
	for _, e := range entries {
		if n, ok := strings.CutPrefix(e.Name(), "a ("); ok && len(n) == len("abcdefgh).txt") && readFile(t, f.dir, "inbox/"+e.Name()) == "the 102nd" {
			random++
		}
	}
	if len(entries) != 101 || random != 1 {
		t.Errorf("%d entries, %d with a random number", len(entries), random)
	}
}

// A link follows what it leads to when that is renamed or moved, and ends
// when it is deleted: it must not lead to what takes its place.
func TestLinkFollowsItsEntry(t *testing.T) {
	f := newFixture(t)
	f.write(t, "docs/a.txt", "alpha")
	f.write(t, "docs/sub/b.txt", "beta")
	f.write(t, "docs/d.txt", "one")
	f.write(t, "archive/.keep", "")
	admin, anon := f.as("admin"), f.as("")
	file, fileInfo := createLink(t, admin, url.Values{"path": {"/docs/a.txt"}})
	folder, folderInfo := createLink(t, admin, url.Values{"path": {"/docs/sub"}})
	other, otherInfo := createLink(t, admin, url.Values{"path": {"/docs/d.txt"}})
	reads := func(p, want string) {
		t.Helper()
		if resp, body := anon.do(t, "GET", p); resp.StatusCode != http.StatusOK || body != want {
			t.Errorf("%s: %d %q, want %q", p, resp.StatusCode, body, want)
		}
	}
	gone := func(p string) {
		t.Helper()
		if resp, body := anon.do(t, "GET", p); resp.StatusCode == http.StatusOK || strings.Contains(body, "secret") {
			t.Errorf("%s: %d %q", p, resp.StatusCode, body)
		}
	}

	// Renamed and moved, with the folder it is in too.
	resp, _ := post(t, admin, "/docs/", "rename=a.txt&to=c.txt")
	expectStatus(t, resp, http.StatusCreated)
	reads(file+"/c.txt", "alpha")
	resp, _ = post(t, admin, "/docs/", "move=sub&into=/archive")
	expectStatus(t, resp, http.StatusCreated)
	reads(folder+"/b.txt", "beta")
	resp, _ = post(t, admin, "/", "rename=docs&to=papers")
	expectStatus(t, resp, http.StatusCreated)
	reads(file+"/c.txt", "alpha")

	// Uploaded again, a file keeps its link: apps save that way.
	resp, _ = admin.send(t, "PUT", "/papers/d.txt", strings.NewReader("two"))
	expectStatus(t, resp, http.StatusNoContent)
	reads(other+"/d.txt", "two")

	// Deleted, it ends, even once something else takes the name.
	resp, _ = admin.do(t, "DELETE", "/papers/c.txt")
	expectStatus(t, resp, http.StatusNoContent)
	f.write(t, "papers/c.txt", "secret")
	gone(file + "/c.txt")
	resp, _ = admin.do(t, "DELETE", "/archive/sub")
	expectStatus(t, resp, http.StatusNoContent)
	f.write(t, "archive/sub/b.txt", "secret")
	gone(folder + "/b.txt")
	// And so do the links to what was in a folder deleted.
	resp, _ = admin.do(t, "DELETE", "/papers")
	expectStatus(t, resp, http.StatusNoContent)
	f.write(t, "papers/d.txt", "secret")
	gone(other + "/d.txt")
	for _, info := range []map[string]any{fileInfo, folderInfo, otherInfo} {
		if sh, err := f.auth.svc.ShareByID(t.Context(), int64(info["id"].(float64))); !errors.Is(err, auth.ErrNotFound) {
			t.Errorf("a link left: %+v, %v", sh, err)
		}
	}
}

// Links can work from some addresses only: IPs and CIDR ranges.
func TestLinkIPs(t *testing.T) {
	f := newFixture(t, func(c *config.Config) {
		c.Server.ProxyHeader = "X-Forwarded-For"
		c.Server.TrustedProxies = []string{"0.0.0.0"}
	})
	f.write(t, "a.txt", "alpha")
	f.write(t, "inbox/old.txt", "old")
	admin := f.as("admin")
	anon := f.as("")

	// Blank fields are skipped, and IPv4 written as IPv6 is IPv4.
	link, info := createLink(t, admin, url.Values{"path": {"/a.txt"}, "password": {"password1"},
		"ip": {" 10.0.0.0/8", "", "::ffff:203.0.113.7", "2001:db8::/32"}})
	if got := fmt.Sprint(info["allowed_ips"]); got != "[10.0.0.0/8 203.0.113.7 2001:db8::/32]" {
		t.Errorf("created %v", info)
	}
	if _, body := admin.do(t, "GET", sharesPath, "Accept", "text/html"); !strings.Contains(body, "Only from 10.0.0.0/8, 203.0.113.7, 2001:db8::/32") {
		t.Errorf("links page: %s", body)
	}
	for ip, want := range map[string]int{"10.1.2.3": 200, "203.0.113.7": 200, "2001:db8::5": 200, "203.0.113.8": 403, "2001:db9::1": 403, "": 403} {
		headers := []string{"Accept", "text/html"}
		if ip != "" {
			headers = append(headers, "X-Forwarded-For", ip)
		}
		resp, body := anon.do(t, "GET", link+"/", headers...)
		if resp.StatusCode != want {
			t.Errorf("from %q: %d", ip, resp.StatusCode)
		}
		// Elsewhere, not even its password is asked for.
		if want == 403 && (!strings.Contains(body, "does not work from your network") || strings.Contains(body, `name="password"`) || strings.Contains(body, "Shared by")) {
			t.Errorf("from %q: %s", ip, body)
		}
	}
	r, k, v := formBody("password", "password1")
	expectStatus(t, respOf(anon.send(t, "POST", link+"/", r, k, v, "X-Forwarded-For", "198.51.100.1")), http.StatusForbidden)
	if e := f.logs.entries("share refused: address not allowed"); len(e) != 4 || e[0]["ip"] == "" {
		t.Errorf("refusals logged: %v", e)
	}
	// API clients may send them as a JSON array.
	resp, body := admin.send(t, "POST", sharesPath, strings.NewReader(`{"action":"create","path":"/a.txt","expires":"1h","ip":["192.0.2.1","192.0.2.0/25"]}`),
		"Content-Type", "application/json")
	if resp.StatusCode != http.StatusCreated || !strings.Contains(body, `"allowed_ips":["192.0.2.1","192.0.2.0/25"]`) {
		t.Errorf("JSON: %d %s", resp.StatusCode, body)
	}

	many := make([]string, auth.MaxShareIPs+1)
	for i := range many {
		many[i] = fmt.Sprintf("10.0.0.%d", i)
	}
	for _, tc := range []struct {
		ips  []string
		want string
	}{
		{[]string{"nope"}, "nope is not an IP address"},
		{[]string{"10.0.0.0/33"}, "is not an IP address"},
		{[]string{"010.0.0.1"}, "is not an IP address"},
		{[]string{"fe80::1%eth0"}, "is not an IP address"},
		{[]string{"10.0.0.0/8/8"}, "is not an IP address"},
		{[]string{"1.2.3.4", " 1.2.3.4"}, "1.2.3.4 is listed twice."},
		{[]string{"10.0.0.0/8", "10.9.9.9/8"}, "10.9.9.9/8 is the same as 10.0.0.0/8"},
		{[]string{"1.2.3.4", "::ffff:1.2.3.4"}, "::ffff:1.2.3.4 is the same as 1.2.3.4"},
		{many, "at most 32 addresses or ranges"},
	} {
		form := url.Values{"action": {"create"}, "path": {"/a.txt"}, "expires": {"1h"}, "ip": tc.ips}
		resp, body := admin.send(t, "POST", sharesPath, strings.NewReader(form.Encode()), "Content-Type", formType)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, tc.want) {
			t.Errorf("%q: %d %s", tc.ips, resp.StatusCode, body)
		}
	}

	// Upload links take files from there only, also when an upload goes on.
	box, _ := createLink(t, admin, url.Values{"path": {"/inbox"}, "kind": {"upload"}, "ip": {"192.0.2.0/24"}})
	start := func(name, ip string) *http.Response {
		resp, _ := tus(t, anon, "POST", box+"/", "", "Upload-Length", "3", "Upload-Metadata", metadata(name), "X-Forwarded-For", ip)
		return resp
	}
	expectStatus(t, start("c.txt", "198.51.100.1"), http.StatusForbidden)
	resp = start("b.txt", "192.0.2.10")
	expectStatus(t, resp, http.StatusCreated)
	loc := strings.TrimPrefix(resp.Header.Get("Location"), "http://example.com")
	patch := func(ip string) *http.Response {
		resp, _ := tus(t, anon, "PATCH", loc, "abc", "Upload-Offset", "0", "Content-Type", "application/offset+octet-stream", "X-Forwarded-For", ip)
		return resp
	}
	expectStatus(t, patch("198.51.100.1"), http.StatusForbidden)
	expectStatus(t, patch("192.0.2.11"), http.StatusNoContent)
	if readFile(t, f.dir, "inbox/b.txt") != "abc" {
		t.Error("upload not stored")
	}
}
