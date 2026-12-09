package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxShares bounds the unexpired links one user may have.
	MaxShares = 1000
	// MinSharePasswordLength is the shortest password a link may have.
	MinSharePasswordLength = 8
)

// MaxShareUses bounds the uses a link may be limited to.
const MaxShareUses = 1_000_000

// MaxShareIPs bounds the addresses and ranges a link may be limited to.
const MaxShareIPs = 32

// ShareOptions describe a new link.
type ShareOptions struct {
	TTL      time.Duration // how long it works
	Password string        // visitors need it too, if set
	// Upload makes a link to upload into the folder, which does not let
	// people read it.
	Upload  bool
	MaxUses int // downloads, or files uploaded, it allows; 0 for no limit
	// MaxBytes is how much may be sent through an upload link; 0 for no
	// limit.
	MaxBytes int64
	// AllowedIPs are the addresses and ranges it works from, at most
	// MaxShareIPs; none for anywhere.
	AllowedIPs []netip.Prefix
}

// CreateShare creates a link to the file or folder at path for u, and
// returns its token. Upload links lead to folders. ErrNotFound if u was
// deleted or changed password since u was read: a new password ends what
// the old one made, a request under way included.
func (s *Service) CreateShare(ctx context.Context, u *User, path string, isDir bool, opts ShareOptions) (string, *Share, error) {
	if opts.Upload && !isDir {
		return "", nil, fmt.Errorf("%w: upload links lead to folders", ErrInvalid)
	}
	if opts.MaxUses < 0 || opts.MaxUses > MaxShareUses {
		return "", nil, fmt.Errorf("%w: a link may be used at most %d times", ErrInvalid, MaxShareUses)
	}
	if opts.MaxBytes < 0 || opts.MaxBytes > 0 && !opts.Upload {
		return "", nil, fmt.Errorf("%w: only upload links take a size", ErrInvalid)
	}
	if len(opts.AllowedIPs) > MaxShareIPs {
		return "", nil, fmt.Errorf("%w: a link may be limited to at most %d addresses or ranges", ErrInvalid, MaxShareIPs)
	}
	sh := &Share{Path: path, IsDir: isDir, Upload: opts.Upload, MaxUses: opts.MaxUses, MaxBytes: opts.MaxBytes,
		AllowedIPs: opts.AllowedIPs, CreatedBy: u.ID, Creator: u.Username, ExpiresAt: time.Now().Add(opts.TTL)}
	if password := opts.Password; password != "" {
		switch {
		case utf8.RuneCountInString(password) < MinSharePasswordLength:
			return "", nil, fmt.Errorf("%w: use at least %d characters", ErrWeakPassword, MinSharePasswordLength)
		case len(password) > MaxPasswordLength:
			return "", nil, fmt.Errorf("%w: use at most %d bytes", ErrWeakPassword, MaxPasswordLength)
		}
		hash, err := s.hash(ctx, password)
		if err != nil {
			return "", nil, err
		}
		sh.PasswordHash = hash
	}
	token := newToken()
	if err := s.store.CreateShare(ctx, tokenHash(token), sh, u.PasswordHash); err != nil {
		return "", nil, err
	}
	return token, sh, nil
}

// ShareByToken returns the link with token, unless it expired or was
// revoked (ErrNotFound).
func (s *Service) ShareByToken(ctx context.Context, token string) (*Share, error) {
	if !ValidToken(token) {
		return nil, ErrNotFound
	}
	return s.store.ShareByToken(ctx, tokenHash(token))
}

// ShareByID returns the link id, unless it expired or was revoked
// (ErrNotFound).
func (s *Service) ShareByID(ctx context.Context, id int64) (*Share, error) {
	return s.store.ShareByID(ctx, id)
}

// UseShare counts a use of sh: a download, or a file uploaded. It reports
// false if sh was used as often as it may be, or ended.
func (s *Service) UseShare(ctx context.Context, sh *Share) (bool, error) {
	return s.store.UseShare(ctx, sh.ID)
}

// UnuseShare takes back a use of the link id, counted for a file sent
// through it that was not stored after all.
func (s *Service) UnuseShare(ctx context.Context, id int64) error {
	return s.store.UnuseShare(ctx, id)
}

// AddShareBytes counts n more bytes sent through the upload link id. It
// reports false if that would go past what the link takes, or it ended.
func (s *Service) AddShareBytes(ctx context.Context, id, n int64) (bool, error) {
	return s.store.AddShareBytes(ctx, id, n)
}

// SubShareBytes takes back n bytes counted for the link id, for a file
// that was not stored after all.
func (s *Service) SubShareBytes(ctx context.Context, id, n int64) error {
	return s.store.SubShareBytes(ctx, id, n)
}

// TouchShare notes that sh was opened now.
func (s *Service) TouchShare(ctx context.Context, sh *Share) error {
	return s.store.TouchShare(ctx, sh.ID)
}

// ValidToken reports whether token could be a session or link token.
func ValidToken(token string) bool {
	if len(token) != 43 {
		return false
	}
	for _, c := range []byte(token) {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// CheckSharePassword reports whether password opens sh.
func (s *Service) CheckSharePassword(ctx context.Context, sh *Share, password string) (bool, error) {
	if sh.PasswordHash == "" {
		return true, nil
	}
	if password == "" || len(password) > MaxPasswordLength {
		return false, nil
	}
	release, err := s.acquireHashing(ctx)
	if err != nil {
		return false, err
	}
	defer release()
	return verifyPassword(sh.PasswordHash, password), nil
}

// UnlockShare returns proof that a visitor gave the password of the link
// with token, for a cookie. It works until until.
func UnlockShare(sh *Share, token string, until time.Time) string {
	exp := strconv.FormatInt(until.Unix(), 10)
	return exp + "." + base64.RawURLEncoding.EncodeToString(unlockMAC(sh, token, exp))
}

// ShareUnlocked reports whether proof, from UnlockShare, still opens sh.
// Links without a password have nothing to unlock, and anyone could make
// proofs for them.
func ShareUnlocked(sh *Share, token, proof string, now time.Time) bool {
	exp, mac, ok := strings.Cut(proof, ".")
	if !ok || sh.PasswordHash == "" {
		return false
	}
	unix, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || !now.Before(time.Unix(unix, 0)) {
		return false
	}
	got, err := base64.RawURLEncoding.DecodeString(mac)
	return err == nil && hmac.Equal(got, unlockMAC(sh, token, exp))
}

// unlockMAC is keyed with the hash of the link's password, which only the
// server knows.
func unlockMAC(sh *Share, token, exp string) []byte {
	m := hmac.New(sha256.New, []byte(sh.PasswordHash))
	m.Write([]byte("goftp share unlock\x00" + token + "\x00" + exp))
	return m.Sum(nil)
}

// Shares lists the unexpired links u created, or everyone's if all is set.
func (s *Service) Shares(ctx context.Context, u *User, all bool) ([]Share, error) {
	if all {
		return s.store.Shares(ctx, 0)
	}
	return s.store.Shares(ctx, u.ID)
}

// RevokeShare deletes the link id if u created it, or whoever did if all
// is set.
func (s *Service) RevokeShare(ctx context.Context, u *User, id int64, all bool) error {
	if all {
		return s.store.DeleteShare(ctx, id, 0)
	}
	return s.store.DeleteShare(ctx, id, u.ID)
}

// MoveShares has the links to the file or folder at the URL path from, and
// to what is in it, follow it to to, where it moved; they end with to "",
// as it was deleted. Links left at to by what is gone end as well: none
// may reach what takes the place of what it led to.
func (s *Service) MoveShares(ctx context.Context, from, to string) error {
	links, err := s.store.Shares(ctx, 0)
	if err != nil {
		return err
	}
	for _, sh := range links {
		switch {
		case s.within(sh.Path, from) && to != "":
			err = s.store.MoveShare(ctx, sh.ID, to+below(sh.Path, from))
		case s.within(sh.Path, from), to != "" && s.within(sh.Path, to):
			err = s.store.DeleteShare(ctx, sh.ID, 0)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}

// MayShare reports whether username may create links anywhere at all.
func (s *Service) MayShare(username string) bool { return s.mayAnywhere(username, ActShare) }

// MayDelete reports whether username may delete anything anywhere.
func (s *Service) MayDelete(username string) bool { return s.mayAnywhere(username, ActDelete) }

// MayWrite reports whether username may add files anywhere at all.
func (s *Service) MayWrite(username string) bool { return s.mayAnywhere(username, ActWrite) }

// mayAnywhere reports whether some rule, not a denial, lets username
// perform act. Users with a home may do anything there.
func (s *Service) mayAnywhere(username, act string) bool {
	if username != "" && s.Homes() != "" {
		return true
	}
	for _, sub := range []string{Subject(username), Anonymous} {
		perms, err := s.enforcer.GetImplicitPermissionsForUser(sub)
		if err != nil {
			continue
		}
		for _, p := range perms {
			if len(p) > 2 && !strings.HasPrefix(p[1], "!") && (p[2] == act || p[2] == "*") {
				return true
			}
		}
	}
	return false
}
