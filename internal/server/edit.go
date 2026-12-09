package server

import (
	"errors"
	"io/fs"
	"mime"
	"net/url"
	"os"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/gofiber/fiber/v3"
)

// maxEditForm bounds the editor's form: the text, URL-encoded (a line
// break, sent as CR LF, takes six bytes, any other byte at most three), and
// the other fields.
const maxEditForm = 6*maxTextPreview + 4<<10

var errNotEditable = explain(fiber.ErrUnsupportedMediaType, "Only text files of up to 256 KiB can be edited here.")

type editorPage struct {
	page
	Home    string
	Crumbs  []crumb
	Name    string
	Text    string
	Version string // the file's ETag when it was read
	CRLF    bool   // its lines end in CR LF
	Action  string
	View    string
	Error   string
}

// serveEditor shows the text file f at urlPath, which really lives at
// realPath, in a form to change it (?edit), to visitors who may replace it.
func (s *Server) serveEditor(c fiber.Ctx, f *os.File, info fs.FileInfo, urlPath, realPath string, at fileAt) error {
	defer f.Close()
	if _, replace, err := uploadRightsAtOf(at.allow, urlPath, realPath); err != nil {
		return err
	} else if !replace {
		return s.deny(c)
	}
	kind, text, cut := shownAs(f, info.Size(), path.Base(urlPath))
	if kind != "text" || cut {
		return errNotEditable
	}
	return s.renderEditor(c, fiber.StatusOK, urlPath, at, text, etagOf(info.ModTime(), info.Size()), strings.Contains(text, "\r\n"), "")
}

func (s *Server) renderEditor(c fiber.Ctx, status int, urlPath string, at fileAt, text, version string, crlf bool, failure string) error {
	name := path.Base(urlPath)
	href := escapePath(urlPath)
	return s.render(c, status, "editor", editorPage{
		page: at.page("Edit " + name), Home: at.base + "/", Crumbs: crumbs(at.base, path.Dir(at.rel)), Name: name,
		Text: text, Version: version, CRLF: crlf, Action: href + "?edit", View: href + "?view", Error: failure,
	})
}

// saveText replaces the file at urlPath with the editor's text (POST
// ?edit), if it is still the version the editor showed. Otherwise, or if
// it cannot be saved, the editor comes back with the text and why.
func (s *Server) saveText(c fiber.Ctx, urlPath string) error {
	dirPath, name := path.Split(urlPath)
	if !validName(name) {
		return fiber.ErrBadRequest
	}
	// Checked before the body is read.
	if _, replace, err := s.uploadRights(c, urlPath); err != nil {
		return err
	} else if !replace {
		return s.deny(c)
	}
	if mediaType, _, _ := mime.ParseMediaType(c.Get(fiber.HeaderContentType)); mediaType != fiber.MIMEApplicationForm {
		return fiber.ErrUnsupportedMediaType
	}
	data, err := s.readBodyUpTo(c, maxEditForm)
	if err != nil {
		return err
	}
	values, err := url.ParseQuery(string(data))
	if err != nil {
		return fiber.ErrBadRequest
	}
	text, crlf := values.Get("text"), yes(values.Get("crlf"))
	if !utf8.ValidString(text) || strings.IndexByte(text, 0) >= 0 {
		return fiber.ErrBadRequest
	}
	// Browsers send the line breaks of a form as CR LF.
	if !crlf {
		text = strings.ReplaceAll(text, "\r\n", "\n")
	}
	at := s.siteFile(c, urlPath, s.visitorRules(c))
	fail := func(err error) error {
		var fe *fiber.Error
		if !errors.As(err, &fe) {
			return err
		}
		failure := fe.Message
		if ex := (*explained)(nil); errors.As(err, &ex) {
			failure = ex.detail
		}
		return s.renderEditor(c, fe.Code, urlPath, at, text, values.Get("version"), crlf, failure)
	}
	if len(text) > maxTextPreview {
		return fail(explain(fiber.ErrRequestEntityTooLarge, "Text files edited here can be up to 256 KiB. Make it shorter, or upload it instead."))
	}

	dir, realDir, err := s.uploadDir(dirPath)
	if err != nil {
		return fail(err)
	}
	defer dir.Close()
	create, replace, err := s.uploadRightsAt(c, urlPath, s.realEntry(dir, realDir, name))
	if err != nil {
		return err
	} else if !replace {
		return s.deny(c)
	}
	info, err := dir.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return fail(explain(fiber.ErrConflict, "This file is no longer there. Copy your text to keep it."))
	}
	if version := etagOf(info.ModTime(), info.Size()); version != values.Get("version") {
		// Saving again replaces what changed.
		return s.renderEditor(c, fiber.StatusConflict, urlPath, at, text, version, crlf,
			"This file changed since you opened it. Save again to replace those changes with yours, or download it first to compare.")
	}
	// shortcut: the version is checked before the file is locked, as for
	// PUT with If-Match; a write in between is lost. Check it in store if
	// that ever matters.
	size := int64(len(text))
	if !s.roomFor(dir, size) {
		return fail(s.uploadError(nil, errLowSpace))
	}
	if err := s.homeRoom(s.homeAt(dir), size-info.Size()); err != nil {
		return fail(s.uploadError(nil, err))
	}
	if _, _, err := s.receive(dir, name, strings.NewReader(text), true, uploadRights{create: create, replace: replace}); err != nil {
		return fail(s.uploadError(nil, err))
	}
	s.logUpload(c, urlPath, size, false)
	if !strings.Contains(c.Get(fiber.HeaderAccept), fiber.MIMETextHTML) {
		return c.SendStatus(fiber.StatusNoContent)
	}
	return c.Redirect().Status(fiber.StatusSeeOther).To(escapePath(urlPath) + "?view&saved")
}
