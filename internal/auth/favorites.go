package auth

import (
	"context"
	"errors"
	"time"
)

// Favorite is a file or folder a user starred.
type Favorite struct {
	UserID    int64
	Path      string // URL path
	IsDir     bool
	CreatedAt time.Time
}

// MaxFavorites bounds the favorites of one user.
const MaxFavorites = 200

// AddFavorite stars the file or folder at the URL path p for u; ErrTooMany
// if they have MaxFavorites already.
func (s *Service) AddFavorite(ctx context.Context, u *User, p string, isDir bool) error {
	return s.store.AddFavorite(ctx, &Favorite{UserID: u.ID, Path: p, IsDir: isDir})
}

// RemoveFavorite unstars p for u.
func (s *Service) RemoveFavorite(ctx context.Context, u *User, p string) error {
	return s.store.DeleteFavorite(ctx, u.ID, p)
}

// Favorites lists u's favorites, the newest first.
func (s *Service) Favorites(ctx context.Context, u *User) ([]Favorite, error) {
	return s.store.Favorites(ctx, u.ID)
}

// MoveFavorites has everyone's favorites of the file or folder at the URL
// path from, or of what is in it, follow it to to, where it moved; they go
// with to "", as it was deleted, or where their user may not read it, as
// they would show them where.
func (s *Service) MoveFavorites(ctx context.Context, from, to string) error {
	favs, err := s.store.Favorites(ctx, 0)
	if err != nil {
		return err
	}
	for _, f := range favs {
		if !s.within(f.Path, from) {
			continue
		}
		moved := ""
		if to != "" {
			moved = to + below(f.Path, from)
		}
		if moved != "" && s.mayRead(ctx, f.UserID, moved, f.IsDir) {
			err = s.store.MoveFavorite(ctx, f.UserID, f.Path, moved)
		} else {
			err = s.store.DeleteFavorite(ctx, f.UserID, f.Path)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}

// mayRead reports whether the user userID may read the file or folder
// (dir) at the URL path p, as their rules are now.
func (s *Service) mayRead(ctx context.Context, userID int64, p string, dir bool) bool {
	u, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return false
	}
	rules, err := s.RulesFor(ctx, u)
	if err != nil {
		return false
	}
	if dir && p != "/" {
		p += "/"
	}
	return rules.Allow(p, ActRead)
}
