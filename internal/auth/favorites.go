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
// with to "", as it was deleted.
func (s *Service) MoveFavorites(ctx context.Context, from, to string) error {
	favs, err := s.store.Favorites(ctx, 0)
	if err != nil {
		return err
	}
	for _, f := range favs {
		switch {
		case !s.within(f.Path, from):
			continue
		case to != "":
			err = s.store.MoveFavorite(ctx, f.UserID, f.Path, to+below(f.Path, from))
		default:
			err = s.store.DeleteFavorite(ctx, f.UserID, f.Path)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}
