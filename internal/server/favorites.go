package server

import (
	"errors"
	"path"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"

	"goftp/internal/auth"
)

// Favorites: files and folders a user starred, from the ⋯ menu of an entry,
// listed on a page of their own.
const favoritesPath = "/.favorites/"

type favoritesData struct {
	page
	Items []favoriteItem
	Error string
}

type favoriteItem struct {
	Name, Path, Href    string
	Kind                string
	Folder, FolderHref  string
	Starred, StarredISO string
	Gone                bool // deleted, or no longer the visitor's to read
}

func (s *Server) favoritesPage(c fiber.Ctx) error {
	if userOf(c) == nil {
		return s.deny(c)
	}
	return s.renderFavorites(c, fiber.StatusOK, "")
}

func (s *Server) renderFavorites(c fiber.Ctx, status int, failure string) error {
	ctx, cancel := dbContext(c)
	defer cancel()
	favs, err := s.auth.Favorites(ctx, userOf(c))
	if err != nil {
		return err
	}
	data := favoritesData{page: s.page(c, "Favorites"), Error: failure}
	data.Section = "favorites"
	allow := s.visitorRules(c)
	for _, f := range favs {
		dir := path.Dir(f.Path)
		it := favoriteItem{Name: path.Base(f.Path), Path: f.Path, Kind: kindOf(f.Path), Folder: object(dir, true),
			FolderHref: escapePath(object(dir, true)), Starred: shownTime(f.CreatedAt), StarredISO: isoTime(f.CreatedAt)}
		file, info, _, err := s.lookup(f.Path, allow)
		if file != nil {
			_ = file.Close()
		}
		switch {
		case err != nil || info.IsDir() != f.IsDir:
			it.Gone = true
		case f.IsDir:
			it.Kind, it.Href = "folder", escapePath(object(f.Path, true))
		case previewKind(f.Path) != "":
			it.Href = escapePath(f.Path) + "?view"
		default:
			it.Href = escapePath(f.Path)
		}
		data.Items = append(data.Items, it)
	}
	return s.render(c, status, "favorites", data)
}

// favoritesAction stars the file or folder at form["path"] for the visitor
// (action=add), or unstars it (action=remove). Browsers go back to its
// folder, or to Favorites for back=favorites.
func (s *Server) favoritesAction(c fiber.Ctx) error {
	u := userOf(c)
	if u == nil {
		return s.deny(c)
	}
	form, _, err := s.readForm(c)
	if err != nil {
		return err
	}
	p, ok := formPath(form["path"])
	if !ok || p == "/" {
		return fiber.ErrBadRequest
	}
	html := strings.Contains(c.Get(fiber.HeaderAccept), fiber.MIMETextHTML)
	ctx, cancel := dbContext(c)
	defer cancel()
	switch form["action"] {
	case "add":
		// Only what the visitor may read, as it is now.
		f, info, _, err := s.lookup(p, s.visitorRules(c))
		if f != nil {
			_ = f.Close()
		}
		if err != nil {
			return err
		}
		err = s.auth.AddFavorite(ctx, u, p, info.IsDir())
		if errors.Is(err, auth.ErrTooMany) {
			return explain(fiber.ErrConflict, "You have "+strconv.Itoa(auth.MaxFavorites)+" favorites, the most there may be: remove some first.")
		}
		if err != nil {
			return err
		}
	case "remove":
		if err := s.auth.RemoveFavorite(ctx, u, p); err != nil {
			return err
		}
	default:
		return fiber.ErrBadRequest
	}
	if !html {
		return c.SendStatus(fiber.StatusNoContent)
	}
	if form["back"] == "favorites" {
		return s.redirect(c, favoritesPath)
	}
	return s.redirect(c, escapePath(object(path.Dir(p), true)))
}
