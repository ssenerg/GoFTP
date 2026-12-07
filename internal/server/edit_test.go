package server

import (
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// editorForm reads the editor of rawURI as role: the text and the hidden
// fields, as a browser would send them back.
func editorForm(t *testing.T, f *fixture, role, rawURI string) (text string, fields url.Values) {
	t.Helper()
	resp, body := f.as(role).do(t, "GET", rawURI+"?edit")
	expectStatus(t, resp, http.StatusOK)
	m := regexp.MustCompile(`(?s)<textarea[^>]*>\n(.*)</textarea>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no textarea in %s", body)
	}
	return html.UnescapeString(m[1]), hiddenFields(body)
}

// hiddenFields reads the hidden fields of a page's form.
func hiddenFields(body string) url.Values {
	fields := url.Values{}
	for _, h := range regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`).FindAllStringSubmatch(body, -1) {
		fields.Set(h[1], html.UnescapeString(h[2]))
	}
	return fields
}

func saveText(t *testing.T, f *fixture, role, rawURI, text string, fields url.Values) (*http.Response, string) {
	t.Helper()
	form := url.Values{"text": {text}}
	for k, v := range fields {
		form[k] = v
	}
	return f.as(role).send(t, "POST", rawURI+"?edit", strings.NewReader(form.Encode()),
		"Content-Type", formType, "Accept", "text/html")
}

func TestEditText(t *testing.T) {
	f := newFixture(t)
	f.write(t, "docs/notes.txt", "\nfirst <b>line</b>\nsecond\n")
	f.write(t, "docs/dos.txt", "one\r\ntwo\r\n")
	f.write(t, "docs/data.bin", "\x00\x01\x02")
	f.write(t, "docs/big.txt", strings.Repeat("x", maxTextPreview+1))
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(f.dir, "docs", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// Only those who may replace the file are offered and shown the editor.
	for role, may := range map[string]bool{"admin": true, "operator": false, "user": false} {
		_, body := f.as(role).do(t, "GET", "/docs/notes.txt?view")
		if strings.Contains(body, `href="/docs/notes.txt?edit"`) != may {
			t.Errorf("%s: offered the editor: %v", role, !may)
		}
		if resp, _ := f.as(role).do(t, "GET", "/docs/notes.txt?edit"); (resp.StatusCode == http.StatusOK) != may {
			t.Errorf("%s: editor status %d", role, resp.StatusCode)
		}
	}
	if resp, _ := saveText(t, f, "operator", "/docs/notes.txt", "x", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("operator saved: %d", resp.StatusCode)
	}

	// The text keeps its leading newline, and the browser's CR LF become
	// the file's LF.
	text, fields := editorForm(t, f, "admin", "/docs/notes.txt")
	if text != "\nfirst <b>line</b>\nsecond\n" || fields.Get("crlf") != "" {
		t.Fatalf("editor shows %q, %v", text, fields)
	}
	resp, _ := saveText(t, f, "admin", "/docs/notes.txt", "\r\nfirst <b>line</b>\r\nchanged\r\n", fields)
	expectStatus(t, resp, http.StatusSeeOther)
	if loc := resp.Header.Get("Location"); loc != "/docs/notes.txt?view&saved" {
		t.Errorf("Location %q", loc)
	}
	if got := read("notes.txt"); got != "\nfirst <b>line</b>\nchanged\n" {
		t.Errorf("saved %q", got)
	}
	if _, body := f.do(t, "GET", "/docs/notes.txt?view&saved"); !strings.Contains(body, "Saved.") {
		t.Error("no notice of the save")
	}

	// The old version is refused: the editor comes back with the text.
	resp, body := saveText(t, f, "admin", "/docs/notes.txt", "stale", fields)
	expectStatus(t, resp, http.StatusConflict)
	if !strings.Contains(body, "changed since you opened it") || !strings.Contains(body, ">\nstale</textarea>") {
		t.Errorf("conflict page %s", body)
	}
	if got := read("notes.txt"); got != "\nfirst <b>line</b>\nchanged\n" {
		t.Errorf("stale save wrote %q", got)
	}
	// Saving again from there replaces it.
	expectStatus(t, respOf(saveText(t, f, "admin", "/docs/notes.txt", "stale", hiddenFields(body))), http.StatusSeeOther)
	if got := read("notes.txt"); got != "stale" {
		t.Errorf("second save wrote %q", got)
	}

	// Files with CR LF keep them.
	text, fields = editorForm(t, f, "admin", "/docs/dos.txt")
	if fields.Get("crlf") != "1" {
		t.Fatalf("dos.txt fields %v", fields)
	}
	if text != "one\r\ntwo\r\n" {
		t.Fatalf("editor shows %q", text)
	}
	// As a browser sends it: every line break CR LF.
	expectStatus(t, respOf(saveText(t, f, "admin", "/docs/dos.txt", "one\r\ntwo\r\nthree\r\n", fields)), http.StatusSeeOther)
	if got := read("dos.txt"); got != "one\r\ntwo\r\nthree\r\n" {
		t.Errorf("dos.txt saved %q", got)
	}

	// Too long a text is refused, and kept in the editor.
	_, fields = editorForm(t, f, "admin", "/docs/dos.txt")
	resp, body = saveText(t, f, "admin", "/docs/dos.txt", strings.Repeat("y", maxTextPreview+1), fields)
	expectStatus(t, resp, http.StatusRequestEntityTooLarge)
	if !strings.Contains(body, "can be up to 256 KiB") || !strings.Contains(body, strings.Repeat("y", 64)) {
		t.Error("too long a text is not kept")
	}

	// The longest text fits in the form even as line breaks, which
	// browsers send as CR LF.
	_, fields = editorForm(t, f, "admin", "/docs/notes.txt")
	expectStatus(t, respOf(saveText(t, f, "admin", "/docs/notes.txt", strings.Repeat("\r\n", maxTextPreview), fields)), http.StatusSeeOther)
	if got := read("notes.txt"); got != strings.Repeat("\n", maxTextPreview) {
		t.Errorf("saved %d bytes of line breaks", len(got))
	}

	// Other files have no editor.
	for _, name := range []string{"data.bin", "big.txt"} {
		if resp, _ := f.do(t, "GET", "/docs/"+name+"?edit"); resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Errorf("%s: editor status %d", name, resp.StatusCode)
		}
		if _, body := f.do(t, "GET", "/docs/"+name+"?view"); strings.Contains(body, "?edit") {
			t.Errorf("%s: offered the editor", name)
		}
	}
	// Scripts get no page.
	_, fields = editorForm(t, f, "admin", "/docs/dos.txt")
	form := url.Values{"text": {"plain"}, "version": {fields.Get("version")}}
	resp, _ = f.send(t, "POST", "/docs/dos.txt?edit", strings.NewReader(form.Encode()), "Content-Type", formType)
	expectStatus(t, resp, http.StatusNoContent)
}

func respOf(resp *http.Response, _ string) *http.Response { return resp }

// Share links show text as it is.
func TestEditNotThroughLinks(t *testing.T) {
	f := newFixture(t)
	f.write(t, "docs/a.txt", "alpha")
	token := createShare(t, f, "admin", "/docs", "1d", "")
	_, body := f.as("").do(t, "GET", sharePrefix+token+"/a.txt?view")
	if strings.Contains(body, "?edit") {
		t.Error("a link offers the editor")
	}
	f.as("").send(t, "POST", sharePrefix+token+"/a.txt?edit", strings.NewReader("text=x"), "Content-Type", formType)
	if b, err := os.ReadFile(filepath.Join(f.dir, "docs", "a.txt")); err != nil || string(b) != "alpha" {
		t.Errorf("saved through a link: %q, %v", b, err)
	}
}
