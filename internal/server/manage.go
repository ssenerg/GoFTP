package server

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"

	"goftp/internal/auth"
)

const badName = "Names cannot be empty or very long, start with a dot, or contain /, \\ or control characters."

// explained is an error answered with a detail for the visitor.
type explained struct {
	err    *fiber.Error
	detail string
}

func explain(err *fiber.Error, detail string) error { return &explained{err, detail} }
func (e *explained) Error() string                  { return e.err.Error() }
func (e *explained) Unwrap() error                  { return e.err }

// manage handles a folder's small forms, sent URL-encoded or as JSON:
//
//	folder=NAME         creates the folder NAME
//	delete=NAME         moves the entry NAME to the trash, or with
//	                    permanent=1 deletes it for good: a folder with
//	                    everything in it
//	rename=NAME&to=NEW  renames the entry NAME to NEW
//	move=NAME&into=DIR  moves the entry NAME into the folder at the URL
//	                    path DIR
//	copy=NAME&into=DIR  copies it there
//
// delete, move and copy may name several entries, which are handled in
// turn. Forms that pick entries with checkboxes send them as pick=NAME,
// and what to do with them as op=delete, op=move or op=copy.
//
// e.g. curl -d rename=a.txt -d to=b.txt https://host/dir/
func (s *Server) manage(c fiber.Ctx, urlPath string) error {
	// Visitors who may change nothing here are refused before the body is
	// read; copying from here needs the right to add files elsewhere.
	dir := object(urlPath, true)
	ok, err := s.allowed(c, dir, auth.ActWrite)
	if err == nil && !ok {
		ok, err = s.allowed(c, dir, auth.ActDelete)
	}
	if err == nil && !ok && s.auth.MayWrite(visitorName(c)) {
		ok, err = s.allowed(c, dir, auth.ActRead)
	}
	if err != nil {
		return err
	}
	if !ok {
		return s.deny(c)
	}
	values, _, err := s.readFormValues(c)
	if err != nil {
		return err
	}
	if op := values.Get("op"); op != "" {
		if !slices.Contains([]string{"delete", "move", "copy"}, op) {
			return fiber.ErrBadRequest
		}
		if len(values["pick"]) == 0 {
			return explain(fiber.ErrBadRequest, "Pick what to "+op+" first.")
		}
		values[op] = values["pick"]
	}
	if names, ok := values["folder"]; ok {
		return s.mkdir(c, urlPath, names[0])
	}
	if names, ok := values["delete"]; ok {
		return s.removeEntries(c, urlPath, names, yes(values.Get("permanent")))
	}
	if names, ok := values["rename"]; ok {
		return s.rename(c, urlPath, names[0], values.Get("to"))
	}
	if names, ok := values["move"]; ok {
		return s.relocate(c, urlPath, names, values.Get("into"), false)
	}
	if names, ok := values["copy"]; ok {
		return s.relocate(c, urlPath, names, values.Get("into"), true)
	}
	return fiber.ErrBadRequest
}

// yes reports whether a form's checkbox or flag is set.
func yes(v string) bool { return slices.Contains([]string{"1", "on", "true"}, v) }

// removeEntries deletes the entries names of the folder at dirPath in turn
// (see remove), and stops at the first that fails.
func (s *Server) removeEntries(c fiber.Ctx, dirPath string, names []string, permanent bool) error {
	var done, ids []string
	for _, name := range unique(names) {
		id, err := s.remove(c, dirPath, name, permanent)
		if id != "" {
			ids = append(ids, id)
		}
		if len(ids) > 0 {
			c.Set(trashIDsHeader, trashIDs(ids))
		}
		if err != nil {
			return s.partialError(c, "Deleted", done, err)
		}
		done = append(done, name)
	}
	return s.done(c, dirPath, fiber.StatusNoContent, "", deletedQuery(len(done), ids))
}

// unique drops repeated names, keeping the order.
func unique(names []string) []string {
	seen := make(map[string]bool, len(names))
	out := names[:0:0]
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// partialError reports a change of several entries that failed, naming
// those already done before the failure, e.g. "Deleted before the error:
// a.txt, b.txt", after the explanation of err, if it has one.
func (s *Server) partialError(c fiber.Ctx, did string, done []string, err error) error {
	if len(done) == 0 {
		return err
	}
	detail := did + " before the error: " + strings.Join(done, ", ") + "."
	var ex *explained
	if errors.As(err, &ex) {
		detail = ex.detail + " " + detail
	}
	return s.sendError(c, err, detail)
}

// deleteEntry handles DELETE requests, e.g. curl -X DELETE https://host/dir/a.txt
// The entry goes to the trash, or with ?permanent is deleted for good.
func (s *Server) deleteEntry(c fiber.Ctx) error {
	urlPath, _, err := cleanPath(c.Path())
	if err != nil {
		return fiber.ErrBadRequest
	}
	if hidden(urlPath) || urlPath == "/" {
		return fiber.ErrForbidden
	}
	dirPath, name := path.Split(urlPath)
	id, err := s.remove(c, dirPath, name, c.Request().URI().QueryArgs().Has("permanent"))
	if err != nil {
		return err
	}
	if id != "" {
		c.Set(trashIDsHeader, id)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// done answers a change that succeeded: scripts get status and the location
// of a new entry, browsers go back to the folder, where query confirms it.
func (s *Server) done(c fiber.Ctx, dirPath string, status int, location, query string) error {
	if !strings.Contains(c.Get(fiber.HeaderAccept), fiber.MIMETextHTML) {
		if location != "" {
			c.Location(location)
		}
		return c.SendStatus(status)
	}
	return s.redirect(c, escapePath(object(dirPath, true))+"?"+query)
}

var (
	errDenied  = errors.New("not allowed")
	errBusy    = errors.New("being written")
	errMounted = errors.New("another file system is mounted inside")
)

// remove deletes the entry name of the folder at dirPath: a file, a symlink
// (not what it leads to), or a folder with everything in it. It goes to the
// trash, unless that is off or permanent is set; then the ID it got there
// is returned.
func (s *Server) remove(c fiber.Ctx, dirPath, name string, permanent bool) (string, error) {
	dir, realDir, info, err := s.entry(c, dirPath, name, auth.ActDelete)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	// The lock keeps uploads of the name out meanwhile.
	release, err := s.acquireLock(dir, name, tempPrefix+rand.Text()+tempSuffix)
	if err != nil {
		return "", err
	}
	defer release()
	if err := sameEntry(dir, name, info); err != nil {
		return "", err
	}

	target, real := path.Join(dirPath, name), s.realEntry(dir, realDir, name)
	contents := 0
	if info.IsDir() {
		contents, err = s.checkTree(c, dir, name, target, real, auth.ActDelete)
		if err = s.treeError(err, "delete"); err != nil {
			return "", err
		}
	}
	id := ""
	switch {
	case s.cfg.Trash.Keep > 0 && !permanent:
		id, err = s.toTrash(c, dir, name, real, info)
		if errors.Is(err, errOtherDisk) {
			return "", explain(fiber.ErrConflict, "It is on another disk than the trash, so it can only be deleted for good.")
		}
	case info.IsDir():
		err = dir.RemoveAll(name)
	default:
		err = dir.Remove(name)
	}
	if err != nil {
		return "", s.openError(err)
	}
	syncDir(dir)
	// What its home holds moved to the trash, or left.
	s.homeChanged(real)
	s.sharesMoved(real, "", info.IsDir())
	s.dropLocks(target)
	s.log.Info("delete", zap.String("ip", c.IP()), zap.String("user", visitor(c)), zap.String("path", target),
		zap.Bool("folder", info.IsDir()), zap.Int("contents", contents), zap.Bool("trash", id != ""))
	return id, nil
}

// treeError explains why checkTree refused to let a folder be changed by
// verb (delete, move): what the visitor may not do, or what is going on in
// it.
func (s *Server) treeError(err error, verb string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errDenied):
		return explain(fiber.ErrForbidden, "You may not "+verb+" everything in this folder.")
	case errors.Is(err, errBusy):
		return explain(fiber.ErrConflict, "Something in this folder is being uploaded or written right now.")
	case errors.Is(err, errMounted):
		return explain(fiber.ErrConflict, "Another disk is mounted in this folder: "+verb+" it, and that disk would go with it.")
	}
	return s.openError(err)
}

// checkTree checks the folder name of dir before it is deleted, or moved,
// with everything in it: the visitor needs the rights acts on every entry
// (at its real path as well), nothing in it may be being written (or, to
// move it, have a resumable upload that may go on), and no other file
// system may be mounted in it. It returns the number of entries.
func (s *Server) checkTree(c fiber.Ctx, dir *os.Root, name, target, realTarget string, acts ...string) (int, error) {
	return s.checkTreeTo(c, dir, name, target, realTarget, nil, acts...)
}

// treeDest is where a folder moves to: its new URL path, and where that
// really is.
type treeDest struct{ path, real string }

// checkTreeTo is checkTree for a folder that moves to to, where the visitor
// also needs the right to create every entry, if to is not nil.
func (s *Server) checkTreeTo(c fiber.Ctx, dir *os.Root, name, target, realTarget string, to *treeDest, acts ...string) (int, error) {
	sub, err := dir.OpenRoot(name)
	if err != nil {
		return 0, err
	}
	defer sub.Close()
	top, err := sub.Stat(".")
	if err != nil {
		return 0, err
	}
	n := 0
	err = fs.WalkDir(sub.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		n++
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() && !sameDevice(top, info) {
			return errMounted
		}
		// A goftp upload refreshes its lock; other tools' locks always
		// count.
		if _, ok := lockTarget(d.Name()); ok && d.Type().IsRegular() {
			if _, err := readLock(sub, p); err != nil || time.Since(info.ModTime()) < lockExpiry {
				return errBusy
			}
		}
		// A resumable upload goes on into its folder by the folder's path:
		// that may not move while data comes. One that waits is dropped
		// when it goes on, as its folder is gone, and is started again; it
		// must not hold the folder for a day. Deleting the folder ends it.
		if to != nil && validPartial(d.Name()) && d.Type().IsRegular() && time.Since(info.ModTime()) < claimLease {
			return errBusy
		}
		for _, act := range acts {
			if ok, err := s.mayAt(c, act, path.Join(target, p), path.Join(realTarget, p), d.IsDir()); err != nil {
				return err
			} else if !ok {
				return errDenied
			}
		}
		if to != nil {
			if ok, err := s.mayAt(c, auth.ActWrite, path.Join(to.path, p), path.Join(to.real, p), d.IsDir()); err != nil {
				return err
			} else if !ok {
				return errDenied
			}
		}
		return nil
	})
	return n, err
}

// rename renames the entry from of the folder at dirPath to to, which must
// not exist yet. The visitor needs the rights to read and delete the entry,
// and to create one named to.
func (s *Server) rename(c fiber.Ctx, dirPath, from, to string) error {
	to = strings.TrimSpace(to)
	if !validName(to) {
		return explain(fiber.ErrBadRequest, badName)
	}
	dir, realDir, info, err := s.entry(c, dirPath, from, auth.ActDelete)
	if err != nil {
		return err
	}
	defer dir.Close()
	src, dst, real := path.Join(dirPath, from), path.Join(dirPath, to), s.realEntry(dir, realDir, from)
	if ok, err := s.mayAt(c, auth.ActRead, src, real, info.IsDir()); err != nil {
		return err
	} else if !ok {
		return fiber.ErrNotFound
	}
	if ok, err := s.mayAt(c, auth.ActWrite, dst, path.Join(realDir, to), info.IsDir()); err != nil {
		return err
	} else if !ok {
		return s.deny(c)
	}

	if from != to {
		// The locks keep uploads of either name out meanwhile; a name spelled
		// anew, where the file system finds names in any case, has one.
		names := []string{from}
		if s.folded(from) != s.folded(to) {
			names = append(names, to)
		}
		for _, name := range names {
			release, err := s.acquireLock(dir, name, tempPrefix+rand.Text()+tempSuffix)
			if err != nil {
				return err
			}
			defer release()
		}
		if err := sameEntry(dir, from, info); err != nil {
			return err
		}
		// What is in a folder gets new paths, where other rules may apply:
		// it may only move if all of it could be read and deleted here,
		// and created there.
		if info.IsDir() {
			_, err := s.checkTreeTo(c, dir, from, src, real, &treeDest{dst, path.Join(realDir, to)},
				auth.ActRead, auth.ActDelete)
			if err := s.treeError(err, "rename"); err != nil {
				return err
			}
		}
		if err := renameNoReplace(dir, from, to, info); errors.Is(err, errExists) {
			return explain(fiber.ErrConflict, "Something with this name already exists here.")
		} else if err != nil {
			return s.openError(err)
		}
		syncDir(dir)
		s.sharesMoved(real, path.Join(realDir, to), info.IsDir())
		s.dropLocks(src, dst)
		s.log.Info("rename", zap.String("ip", c.IP()), zap.String("user", visitor(c)), zap.String("path", src), zap.String("to", dst))
	}
	return s.done(c, dirPath, fiber.StatusCreated, escapePath(object(dst, info.IsDir())), "renamed="+url.QueryEscape(to))
}

// sameEntry checks that the entry name of dir, now locked, is still the
// one checked before, as info: not something put in its place meanwhile.
func sameEntry(dir *os.Root, name string, info fs.FileInfo) error {
	if now, err := dir.Lstat(name); err != nil || !os.SameFile(info, now) {
		return explain(fiber.ErrConflict, name+" changed meanwhile: try again.")
	}
	return nil
}

// renameNoReplace renames from to to in dir, unless to exists. Files are
// hard-linked first, which makes "only if absent" atomic even against
// writers that ignore lock files.
func renameNoReplace(dir *os.Root, from, to string, info fs.FileInfo) error {
	if existing, err := dir.Lstat(to); err == nil {
		if !os.SameFile(info, existing) {
			return errExists
		}
		// The same entry spelled differently, on a file system that
		// ignores case: renaming changes the spelling.
		return dir.Rename(from, to)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if info.Mode().IsRegular() {
		err := dir.Link(from, to)
		switch {
		case err == nil:
			if err := dir.Remove(from); err != nil {
				_ = dir.Remove(to)
				return err
			}
			return nil
		case errors.Is(err, fs.ErrExist):
			return errExists
		}
		// No hard links here: rename, as checked above.
	}
	return renameExclBetween(dir, from, dir, to)
}

// entry opens the folder at dirPath and looks up its entry name, on which
// the visitor needs the right act, at the path asked for and at the real
// path (see resolve). Only entries that listings show qualify.
func (s *Server) entry(c fiber.Ctx, dirPath, name, act string) (*os.Root, string, fs.FileInfo, error) {
	if !entryName(name) {
		return nil, "", nil, fiber.ErrBadRequest
	}
	target := path.Join(dirPath, name)
	// Checked before the entry is looked up, so that the answer does not
	// reveal what exists.
	if ok, err := s.mayEither(c, act, target); err != nil {
		return nil, "", nil, err
	} else if !ok {
		return nil, "", nil, s.deny(c)
	}
	dir, realDir, err := s.uploadDir(dirPath)
	if err != nil {
		return nil, "", nil, err
	}
	info, err := dir.Lstat(name)
	if err == nil && !s.shown(dirPath, name, info) {
		err = fs.ErrNotExist
	}
	if err == nil {
		// Denials look like missing entries from here on, as for
		// downloads.
		var ok bool
		if ok, err = s.mayAt(c, act, target, s.realEntry(dir, realDir, name), info.IsDir()); err == nil && !ok {
			err = fiber.ErrNotFound
		}
	}
	if err != nil {
		_ = dir.Close()
		return nil, "", nil, s.openError(err)
	}
	return dir, realDir, info, nil
}

// shown reports whether listings show the entry name of the folder at
// dirPath: files, folders, and symlinks to entries that may be shown,
// unless another tool's lock hides them.
func (s *Server) shown(dirPath, name string, info fs.FileInfo) bool {
	if s.locked(rootName(path.Clean(dirPath)), name) {
		return false
	}
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return s.visible(rootName(path.Join(dirPath, name)), nil)
	case info.IsDir(), info.Mode().IsRegular():
		return true
	}
	return false
}

// entryName reports whether name could be an entry that listings show.
func entryName(name string) bool {
	return name != "" && !hidden(name) && !strings.ContainsRune(name, '/') && !strings.ContainsRune(name, 0) &&
		(filepath.Separator == '/' || !strings.ContainsRune(name, filepath.Separator))
}

// mayAt reports whether the visitor may perform act on the entry at urlPath:
// a symlink grants nothing its target's rules do not, so realPath (where
// symlinks lead, see resolve) has to allow it as well.
func (s *Server) mayAt(c fiber.Ctx, act, urlPath, realPath string, dir bool) (bool, error) {
	return mayBoth(s.visitorRules(c), act, urlPath, realPath, dir)
}

// allowFunc reports whether act is allowed on obj.
type allowFunc func(obj, act string) (bool, error)

// visitorRules applies the rules for the visitor of c, gathered once per
// request: listings check every entry.
func (s *Server) visitorRules(c fiber.Ctx) allowFunc {
	type cached struct {
		user  *auth.User
		allow allowFunc
	}
	u := userOf(c)
	if r, ok := c.Locals(rulesKey).(cached); ok && r.user == u {
		return r.allow
	}
	allow := s.rulesOf(c, u)
	// A home someone else left behind must not reach u: u stays out of it
	// until it can be moved away.
	if err := s.claimHome(u); err != nil {
		s.log.Error("claim home", zap.String("user", u.Username), zap.Error(err))
		home, rules := s.homeOf(u), allow
		allow = func(obj, act string) (bool, error) {
			if inHome(s.folded(home), s.folded(strings.TrimSuffix(obj, "/"))) != "" {
				return false, nil
			}
			return rules(obj, act)
		}
	}
	c.Locals(rulesKey, cached{u, allow})
	return allow
}

// rulesOf applies the rules for u, nil for anonymous visitors, as they are
// now: gathered once for the many checks to come.
func (s *Server) rulesOf(c fiber.Ctx, u *auth.User) allowFunc {
	ctx, cancel := dbContext(c)
	defer cancel()
	rules, err := s.auth.RulesFor(ctx, u)
	return func(obj, act string) (bool, error) {
		if err != nil {
			return false, err
		}
		return rules.Allow(obj, act), nil
	}
}

// mayBoth is mayAt for the rules of allow.
func mayBoth(allow allowFunc, act, urlPath, realPath string, dir bool) (bool, error) {
	ok, err := allow(object(urlPath, dir), act)
	if err != nil || !ok || realPath == urlPath {
		return ok, err
	}
	return allow(object(realPath, dir), act)
}

// mayEither reports whether the visitor may perform act on urlPath as a
// file or as a folder: checked before an entry is looked up, so that the
// answer does not reveal what exists.
func (s *Server) mayEither(c fiber.Ctx, act, urlPath string) (bool, error) {
	ok, err := s.allowed(c, object(urlPath, false), act)
	if err == nil && !ok {
		ok, err = s.allowed(c, object(urlPath, true), act)
	}
	return ok, err
}

// visitorName names the signed-in user; "" for anonymous visitors.
func visitorName(c fiber.Ctx) string {
	if u := userOf(c); u != nil {
		return u.Username
	}
	return ""
}

// visitor names the signed-in user, or anonymous, for the logs.
func visitor(c fiber.Ctx) string {
	if u := userOf(c); u != nil {
		return u.Username
	}
	return auth.Anonymous
}
