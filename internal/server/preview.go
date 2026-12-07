package server

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
)

// Previews show images, audio, video and PDFs in the browser. Files are
// otherwise always downloaded, so that nothing uploaded runs as part of this
// site. Only types that a file's own bytes prove it to have are shown, never
// its name: no SVG, HTML or anything else that could hold a script. Text,
// source code included, is shown as such in the viewer's page, escaped.

// Files shown in the browser may be framed by this site only. PDFs, which
// can hold scripts and forms, are sandboxed like downloads. Images, audio
// and video run nothing; opened on their own, the browser's page for one
// loads it again from this site, which a sandbox would not let it do.
const (
	pdfPolicy   = "default-src 'none'; sandbox; frame-ancestors 'self'"
	mediaPolicy = "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'self'"
)

// previewExts guess from names which files listings offer to view.
var previewExts = map[string]string{
	".jpg": "image", ".jpeg": "image", ".png": "image", ".gif": "image", ".webp": "image", ".bmp": "image", ".avif": "image",
	".mp4": "video", ".m4v": "video", ".webm": "video", ".mov": "video", ".ogv": "video",
	".mp3": "audio", ".m4a": "audio", ".aac": "audio", ".wav": "audio", ".flac": "audio", ".ogg": "audio", ".oga": "audio", ".opus": "audio",
	".pdf": "pdf",
	".txt": "text", ".text": "text", ".md": "text", ".markdown": "text", ".rst": "text", ".log": "text", ".csv": "text", ".tsv": "text",
	".json": "text", ".yaml": "text", ".yml": "text", ".toml": "text", ".ini": "text", ".conf": "text", ".cfg": "text", ".env": "text",
	".xml": "text", ".html": "text", ".htm": "text", ".css": "text", ".scss": "text", ".svg": "text", ".srt": "text", ".vtt": "text",
	".js": "text", ".mjs": "text", ".ts": "text", ".tsx": "text", ".jsx": "text", ".vue": "text", ".go": "text", ".mod": "text",
	".py": "text", ".rb": "text", ".rs": "text", ".java": "text", ".kt": "text", ".swift": "text", ".c": "text", ".h": "text",
	".cc": "text", ".cpp": "text", ".hpp": "text", ".cs": "text", ".php": "text", ".lua": "text", ".pl": "text", ".r": "text",
	".sh": "text", ".bash": "text", ".zsh": "text", ".ps1": "text", ".bat": "text", ".sql": "text", ".tex": "text", ".diff": "text", ".patch": "text",
}

// previewKind says how a file named name would be shown, judging by its
// name: image, video, audio, pdf or text; "" for none.
func previewKind(name string) string {
	return previewExts[strings.ToLower(path.Ext(name))]
}

// thumbExts guess from names which images listings show thumbnails of.
var thumbExts = map[string]bool{".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".bmp": true}

// inlineType sniffs the start of f, named name, and returns the type it
// may be shown as in the browser and its kind (image, video, audio or pdf),
// or "" if it may not.
func inlineType(f io.ReaderAt, name string) (ctype, kind string) {
	var buf [512]byte
	n, _ := f.ReadAt(buf[:], 0)
	head := buf[:n]
	ext := strings.ToLower(path.Ext(name))
	switch ct := http.DetectContentType(head); ct {
	case "image/jpeg", "image/png", "image/gif", "image/webp", "image/bmp":
		return ct, "image"
	case "video/mp4":
		if ext == ".m4a" {
			return "audio/mp4", "audio"
		}
		return ct, "video"
	case "video/webm":
		return ct, "video"
	case "audio/mpeg":
		return ct, "audio"
	case "audio/wave":
		return "audio/wav", "audio"
	case "application/ogg":
		if ext == ".ogv" {
			return "video/ogg", "video"
		}
		return "audio/ogg", "audio"
	case "application/pdf":
		return ct, "pdf"
	}
	// Formats Go does not sniff.
	switch {
	case len(head) >= 12 && string(head[4:8]) == "ftyp":
		switch string(head[8:12]) {
		case "avif", "avis":
			return "image/avif", "image"
		case "qt  ":
			return "video/quicktime", "video"
		case "M4A ", "M4B ":
			return "audio/mp4", "audio"
		case "isom", "iso2", "mp41", "mp42", "M4V ", "dash", "avc1":
			return "video/mp4", "video"
		}
	case bytes.HasPrefix(head, []byte("fLaC")):
		return "audio/flac", "audio"
	case len(head) >= 2 && head[0] == 0xFF && head[1]&0xF6 == 0xF0:
		return "audio/aac", "audio" // ADTS
	case ext == ".mp3" && len(head) >= 2 && head[0] == 0xFF && head[1]&0xE0 == 0xE0 && head[1]&0x06 != 0:
		return "audio/mpeg", "audio" // MPEG audio without ID3
	}
	return "", ""
}

// maxTextPreview bounds how much of a text file is shown.
const maxTextPreview = 256 << 10

// textOf returns the start of f, of size bytes, if it is UTF-8 text, and
// whether there is more of it.
func textOf(f io.ReaderAt, size int64) (text string, more, ok bool) {
	b := make([]byte, min(max(size, 0), maxTextPreview))
	n, err := f.ReadAt(b, 0)
	if err != nil && err != io.EOF {
		return "", false, false
	}
	b, more = b[:n], size > int64(n)
	if more {
		// Drop a character the limit cut in two.
		for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
			if utf8.RuneStart(b[i]) {
				if !utf8.FullRune(b[i:]) {
					b = b[:i]
				}
				break
			}
		}
	}
	if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return "", false, false
	}
	return string(b), more, true
}

// shownAs says how the file f, of size bytes and named name, is shown in a
// page: its kind, or "" if it cannot be, and for text the start of it.
func shownAs(f io.ReaderAt, size int64, name string) (kind, text string, cut bool) {
	if _, kind := inlineType(f, name); kind != "" {
		return kind, "", false
	}
	if t, more, ok := textOf(f, size); ok {
		return "text", t, more
	}
	return "", "", false
}

// fileAt places a file in URLs and pages: on the site, or under a share
// link.
type fileAt struct {
	base  string // "" or the path of the share link
	rel   string // the file's path under base
	page  func(title string) page
	allow allowFunc
	use   func() error // counts a download through a share link, or refuses it
	// limited is set for share links that allow only so many downloads:
	// their files are only downloaded, whole, so that each download counts.
	limited bool
}

var errLimitedLink = explain(fiber.ErrUnsupportedMediaType, "This link allows only so many downloads, so its files are not shown in the browser. Download it instead.")

// serveFileAs serves the file f at urlPath, which really lives at realPath,
// as the query asks: ?view shows it in a page of its own, ?inline in the
// browser if it may be, ?thumb as a thumbnail. Otherwise it is downloaded.
func (s *Server) serveFileAs(c fiber.Ctx, f *os.File, info fs.FileInfo, urlPath, realPath string, at fileAt) error {
	q := c.Request().URI().QueryArgs()
	if at.limited {
		// A part, or the file shown in the browser, would not count.
		c.Request().Header.Del(fiber.HeaderRange)
		if q.Has("inline") {
			_ = f.Close()
			return errLimitedLink
		}
	}
	switch {
	case q.Has("view"):
		return s.serveViewer(c, f, info, urlPath, realPath, at)
	case q.Has("inline"):
		return s.serveInline(c, f, info, path.Base(urlPath))
	case q.Has("thumb"):
		return s.serveThumb(c, f, info, realPath)
	}
	return s.serveFile(c, f, info, path.Base(urlPath), at.use)
}

// serveInline sends f (taking ownership of it) to be shown in the browser,
// if its content may be (415 otherwise).
func (s *Server) serveInline(c fiber.Ctx, f *os.File, info fs.FileInfo, name string) error {
	ctype, kind := inlineType(f, name)
	if ctype == "" {
		_ = f.Close()
		return explain(fiber.ErrUnsupportedMediaType, "This file cannot be shown in the browser. Download it instead.")
	}
	policy := mediaPolicy
	if kind == "pdf" {
		policy = pdfPolicy
	}
	return s.sendContent(c, f, info, name, ctype, policy, nil)
}

type viewerPage struct {
	page
	Home       string
	Crumbs     []crumb
	Name       string
	Kind       string // image, video, audio, pdf or text; "" when it cannot be shown
	Src        string // the file, shown inline
	Text       string // the start of a text file
	TextCut    bool   // set when Text is not all of it
	Download   string
	Folder     string
	Size       string
	ModTime    string
	ModISO     string
	Position   string // e.g. "3 of 12"
	Prev, Next *viewerLink
	Edit       string // the editor, for text the visitor may change
	Saved      bool   // set right after the editor saved it
}

// viewerLink leads to another file of the folder in the viewer; Src is the
// file itself, for pictures, to fetch ahead.
type viewerLink struct{ Name, Href, Src string }

// serveViewer shows the file f at urlPath in a page of its own, with links
// to the previous and next files of its folder that can be shown too, in
// the order the folder was listed in (?sort and ?order).
func (s *Server) serveViewer(c fiber.Ctx, f *os.File, info fs.FileInfo, urlPath, realPath string, at fileAt) error {
	name := path.Base(urlPath)
	kind, text, cut := shownAs(f, info.Size(), name)
	_ = f.Close()
	if at.limited {
		kind, text, cut = "", "", false
	}
	dirRel := path.Dir(at.rel)
	href := escapePath(at.base + at.rel)
	mod := info.ModTime().UTC()
	v := viewerPage{
		page: at.page(name), Home: at.base + "/", Crumbs: crumbs(at.base, dirRel), Name: name, Src: href + "?inline",
		Download: href, Folder: escapePath(at.base + object(dirRel, true)), Size: formatSize(info.Size()),
		ModTime: shownTime(mod), ModISO: isoTime(mod), Kind: kind, Text: text, TextCut: cut,
		Saved: c.Request().URI().QueryArgs().Has("saved"),
	}
	// Not through share links: their visitors see what was shared, as it is.
	if kind == "text" && !cut && at.use == nil {
		if _, replace, err := uploadRightsAtOf(at.allow, urlPath, realPath); err != nil {
			return err
		} else if replace {
			v.Edit = href + "?edit"
		}
	}
	col, desc := sortOrder(c)
	if q := sortQuery(col, desc); q != "" {
		v.Folder += "?" + q
	}
	v.Position, v.Prev, v.Next = s.around(path.Dir(urlPath), name, at, col, desc)
	return s.render(c, fiber.StatusOK, "viewer", v)
}

// around places the file name in its folder dirPath among the files that
// can be shown, as the folder lists them by col: its position, and the
// files before and after it. Folders the visitor may not list place it
// nowhere.
func (s *Server) around(dirPath, name string, at fileAt, col string, desc bool) (string, *viewerLink, *viewerLink) {
	d, _, dirReal, err := s.lookup(dirPath, at.allow)
	if err != nil {
		return "", nil, nil
	}
	items, err := s.folderItems(d, dirPath, dirReal, at.allow)
	_ = d.Close()
	if err != nil {
		return "", nil, nil
	}
	shown := slices.DeleteFunc(items, func(it listItem) bool { return it.IsDir || it.Preview == "" })
	sortItems(shown, col, desc)
	view := "?view"
	if q := sortQuery(col, desc); q != "" {
		view += "&" + q
	}
	i := slices.IndexFunc(shown, func(it listItem) bool { return it.Name == name })
	if i < 0 {
		return "", nil, nil
	}
	link := func(j int) *viewerLink {
		if j < 0 || j >= len(shown) {
			return nil
		}
		href := escapePath(at.base + path.Join(path.Dir(at.rel), shown[j].Name))
		l := &viewerLink{Name: shown[j].Name, Href: href + view}
		if shown[j].Preview == "image" {
			l.Src = href + "?inline"
		}
		return l
	}
	return strconv.Itoa(i+1) + " of " + strconv.Itoa(len(shown)), link(i - 1), link(i + 1)
}
