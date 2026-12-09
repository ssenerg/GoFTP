// Package authtest provides an in-memory auth.Store for tests.
package authtest

import (
	"bytes"
	"cmp"
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"goftp/internal/auth"
)

type Store struct {
	mu       sync.Mutex
	nextID   int64
	users    map[int64]*auth.User
	sessions map[string]session
	shares   map[string]*auth.Share       // by token hash
	uploads  map[string]*upload           // by token hash
	apps     map[string]*auth.AppPassword // by token hash
	folders  map[int64]*auth.FolderShare  // by ID
	factors  map[int64]*twoFactor         // by user ID
	passkeys map[int64]*auth.Passkey      // by ID
	pushes   map[string]*pushSub          // by endpoint
	favs     []auth.Favorite
	vapid    [2]string
}

// pushSub is a push subscription, of the session of a token hash.
type pushSub struct {
	auth.PushSubscription
	session string
}

// twoFactor is what is kept of a user's two-factor sign-in.
type twoFactor struct {
	secret, pending []byte
	pendingSince    time.Time
	step            int64
	codes           map[string]bool // recovery codes, by hash
}

type upload struct {
	auth.Upload
	writer      string
	writerUntil time.Time
}

type session struct {
	userID  int64
	passkey int64 // that signed it in, if any
	expires time.Time
	info    auth.SessionInfo
}

var _ auth.Store = (*Store)(nil)

func NewStore() *Store {
	return &Store{users: make(map[int64]*auth.User), sessions: make(map[string]session), shares: make(map[string]*auth.Share),
		uploads: make(map[string]*upload), apps: make(map[string]*auth.AppPassword), folders: make(map[int64]*auth.FolderShare),
		factors: make(map[int64]*twoFactor), passkeys: make(map[int64]*auth.Passkey), pushes: make(map[string]*pushSub)}
}

// NewService returns a service with an empty store and the default policy.
func NewService(ttl time.Duration) (*auth.Service, *Store) {
	e, err := auth.NewEnforcer(nil)
	if err != nil {
		panic(err)
	}
	st := NewStore()
	return auth.NewService(st, e, ttl), st
}

// Sessions returns the number of stored sessions.
func (s *Store) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

func (s *Store) CreateUser(_ context.Context, username, passwordHash string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.Username == username {
			return 0, auth.ErrExists
		}
	}
	s.nextID++
	s.users[s.nextID] = &auth.User{ID: s.nextID, Username: username, PasswordHash: passwordHash,
		MustChangePassword: true, CreatedAt: time.Now()}
	return s.nextID, nil
}

func (s *Store) UserByName(_ context.Context, username string) (*auth.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.Username == username {
			c := *u
			return &c, nil
		}
	}
	return nil, auth.ErrNotFound
}

func (s *Store) ListUsers(context.Context) ([]auth.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.User
	for _, u := range s.users {
		out = append(out, *u)
	}
	slices.SortFunc(out, func(a, b auth.User) int { return strings.Compare(a.Username, b.Username) })
	return out, nil
}

func (s *Store) SetPassword(_ context.Context, userID int64, passwordHash string, mustChange bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[userID]
	if !ok {
		return auth.ErrNotFound
	}
	u.PasswordHash, u.MustChangePassword = passwordHash, mustChange
	s.deleteSessions(userID)
	s.deleteApps(userID)
	if mustChange {
		s.deleteShares(userID)
		for id, fs := range s.folders {
			if fs.OwnerID == userID {
				delete(s.folders, id)
			}
		}
		s.deletePasskeys(userID)
	}
	return nil
}

func (s *Store) deletePasskeys(userID int64) {
	for id, pk := range s.passkeys {
		if pk.UserID == userID {
			delete(s.passkeys, id)
		}
	}
}

func (s *Store) UserByID(_ context.Context, id int64) (*auth.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return nil, auth.ErrNotFound
	}
	c := *u
	return &c, nil
}

func (s *Store) CreatePasskey(_ context.Context, pk *auth.Passkey, passwordHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.users[pk.UserID]; !ok || u.PasswordHash != passwordHash {
		return auth.ErrNotFound
	}
	n := 0
	for _, other := range s.passkeys {
		if bytes.Equal(other.CredentialID, pk.CredentialID) {
			return auth.ErrExists
		}
		if other.UserID == pk.UserID {
			n++
		}
	}
	if n >= auth.MaxPasskeys {
		return auth.ErrTooMany
	}
	s.nextID++
	pk.ID, pk.CreatedAt = s.nextID, time.Now()
	c := *pk
	s.passkeys[pk.ID] = &c
	return nil
}

func (s *Store) Passkeys(_ context.Context, userID int64) ([]auth.Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.Passkey
	for _, pk := range s.passkeys {
		if pk.UserID == userID {
			out = append(out, *pk)
		}
	}
	slices.SortFunc(out, func(a, b auth.Passkey) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

func (s *Store) UsePasskey(_ context.Context, id int64, credential []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pk, ok := s.passkeys[id]
	if !ok {
		return auth.ErrNotFound
	}
	pk.Credential, pk.LastUsedAt = credential, time.Now()
	return nil
}

func (s *Store) DeletePasskey(_ context.Context, userID, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pk, ok := s.passkeys[id]
	if !ok || pk.UserID != userID {
		return auth.ErrNotFound
	}
	delete(s.passkeys, id)
	for k, v := range s.sessions {
		if v.passkey == id {
			delete(s.sessions, k)
		}
	}
	return nil
}

// factor returns the two-factor sign-in of userID, made if need be.
func (s *Store) factor(userID int64) (*twoFactor, error) {
	if _, ok := s.users[userID]; !ok {
		return nil, auth.ErrNotFound
	}
	tf := s.factors[userID]
	if tf == nil {
		tf = &twoFactor{codes: map[string]bool{}}
		s.factors[userID] = tf
	}
	return tf, nil
}

func (s *Store) TwoFactor(_ context.Context, userID int64) (*auth.TwoFactor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tf, err := s.factor(userID)
	if err != nil {
		return nil, err
	}
	return &auth.TwoFactor{Secret: tf.secret, Pending: tf.pending, PendingSince: tf.pendingSince, Step: tf.step, RecoveryCodes: len(tf.codes)}, nil
}

func (s *Store) SetTwoFactorPending(_ context.Context, userID int64, secret []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tf, err := s.factor(userID)
	if err == nil {
		tf.pending, tf.pendingSince = secret, time.Now()
	}
	return err
}

func (s *Store) EnableTwoFactor(_ context.Context, userID int64, passwordHash string, secret []byte, step int64, hashes [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tf, err := s.factor(userID)
	if err != nil {
		return err
	}
	if tf.secret != nil || !bytes.Equal(tf.pending, secret) || s.users[userID].PasswordHash != passwordHash {
		return auth.ErrNotFound
	}
	tf.secret, tf.pending, tf.step = secret, nil, step
	s.users[userID].TwoFactor = true
	s.deleteSessions(userID)
	s.setCodes(tf, hashes)
	return nil
}

func (s *Store) setCodes(tf *twoFactor, hashes [][]byte) {
	tf.codes = map[string]bool{}
	for _, h := range hashes {
		tf.codes[string(h)] = true
	}
}

func (s *Store) DisableTwoFactor(_ context.Context, userID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.factor(userID); err != nil {
		return err
	}
	delete(s.factors, userID)
	s.users[userID].TwoFactor = false
	return nil
}

func (s *Store) UseTwoFactorStep(_ context.Context, userID, step int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tf, err := s.factor(userID)
	if err != nil || tf.secret == nil || tf.step >= step {
		return false, err
	}
	tf.step = step
	return true, nil
}

func (s *Store) UseRecoveryCode(_ context.Context, userID int64, hash []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tf, err := s.factor(userID)
	if err != nil || !tf.codes[string(hash)] {
		return false, err
	}
	delete(tf.codes, string(hash))
	return true, nil
}

func (s *Store) SetRecoveryCodes(_ context.Context, userID int64, hashes [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tf, err := s.factor(userID)
	if err != nil {
		return err
	}
	if tf.secret == nil {
		return auth.ErrNotFound
	}
	s.setCodes(tf, hashes)
	return nil
}

func (s *Store) SetHomeQuota(_ context.Context, userID int64, quota *int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[userID]
	if !ok {
		return auth.ErrNotFound
	}
	if quota != nil {
		q := *quota
		quota = &q
	}
	u.HomeQuota = quota
	return nil
}

func (s *Store) DeleteUser(_ context.Context, userID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[userID]; !ok {
		return auth.ErrNotFound
	}
	delete(s.users, userID)
	delete(s.factors, userID)
	s.deletePasskeys(userID)
	s.deleteSessions(userID)
	s.deleteShares(userID)
	s.deleteApps(userID)
	for id, fs := range s.folders {
		if fs.OwnerID == userID || fs.UserID == userID {
			delete(s.folders, id)
		}
	}
	return nil
}

func (s *Store) ShareFolder(_ context.Context, fs *auth.FolderShare, passwordHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.users[fs.OwnerID]; !ok || u.PasswordHash != passwordHash {
		return auth.ErrNotFound
	}
	n := 0
	for _, other := range s.folders {
		if other.Path == fs.Path && other.UserID == fs.UserID {
			other.Write, other.ExpiresAt = fs.Write, fs.ExpiresAt
			fs.ID, fs.CreatedAt = other.ID, other.CreatedAt
			return nil
		}
		if other.OwnerID == fs.OwnerID && live(other) {
			n++
		}
	}
	if n >= auth.MaxFolderShares {
		return auth.ErrTooMany
	}
	if s.users[fs.OwnerID] == nil || s.users[fs.UserID] == nil {
		return auth.ErrNotFound
	}
	s.nextID++
	fs.ID, fs.CreatedAt = s.nextID, time.Now()
	c := *fs
	s.folders[fs.ID] = &c
	return nil
}

// live reports whether fs has not expired.
func live(fs *auth.FolderShare) bool { return fs.ExpiresAt.IsZero() || time.Now().Before(fs.ExpiresAt) }

// folderShares lists the unexpired folder shares keep picks, with the
// current names of their users.
func (s *Store) folderShares(keep func(*auth.FolderShare) bool) []auth.FolderShare {
	var out []auth.FolderShare
	for _, fs := range s.folders {
		if live(fs) && keep(fs) {
			c := *fs
			c.Owner, c.User = s.users[fs.OwnerID].Username, s.users[fs.UserID].Username
			out = append(out, c)
		}
	}
	return out
}

func (s *Store) FolderShares(_ context.Context, ownerID int64) ([]auth.FolderShare, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.folderShares(func(fs *auth.FolderShare) bool { return ownerID == 0 || fs.OwnerID == ownerID })
	slices.SortFunc(out, func(a, b auth.FolderShare) int { return cmp.Compare(b.ID, a.ID) })
	return out, nil
}

func (s *Store) SharedWith(_ context.Context, userID int64) ([]auth.FolderShare, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.folderShares(func(fs *auth.FolderShare) bool { return fs.UserID == userID })
	slices.SortFunc(out, func(a, b auth.FolderShare) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}

func (s *Store) DeleteFolderShare(_ context.Context, id, userID int64) (*auth.FolderShare, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, ok := s.folders[id]
	if !ok || !live(fs) || userID != 0 && fs.OwnerID != userID && fs.UserID != userID {
		return nil, auth.ErrNotFound
	}
	delete(s.folders, id)
	c := *fs
	c.Owner, c.User = "", ""
	return &c, nil
}

func (s *Store) MoveFolderShare(_ context.Context, id int64, p string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fs, ok := s.folders[id]
	if !ok {
		return auth.ErrNotFound
	}
	for other, o := range s.folders {
		if other != id && o.Path == p && o.UserID == fs.UserID {
			delete(s.folders, other)
		}
	}
	fs.Path = p
	return nil
}

func (s *Store) deleteApps(userID int64) {
	for k, ap := range s.apps {
		if ap.UserID == userID {
			delete(s.apps, k)
		}
	}
}

func (s *Store) CreateAppPassword(_ context.Context, tokenHash []byte, ap *auth.AppPassword, passwordHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.users[ap.UserID]; !ok || u.PasswordHash != passwordHash {
		return auth.ErrNotFound
	}
	n := 0
	for _, v := range s.apps {
		if v.UserID == ap.UserID {
			n++
		}
	}
	if n >= auth.MaxAppPasswords {
		return auth.ErrTooMany
	}
	s.nextID++
	ap.ID, ap.CreatedAt = s.nextID, time.Now()
	c := *ap
	s.apps[string(tokenHash)] = &c
	return nil
}

func (s *Store) AppPasswords(_ context.Context, userID int64) ([]auth.AppPassword, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.AppPassword
	for _, ap := range s.apps {
		if ap.UserID == userID {
			out = append(out, *ap)
		}
	}
	slices.SortFunc(out, func(a, b auth.AppPassword) int { return cmp.Compare(b.ID, a.ID) })
	return out, nil
}

func (s *Store) DeleteAppPassword(_ context.Context, userID, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, ap := range s.apps {
		if ap.ID == id && ap.UserID == userID {
			delete(s.apps, k)
			return nil
		}
	}
	return auth.ErrNotFound
}

func (s *Store) AppPasswordUser(_ context.Context, username string, tokenHash []byte) (*auth.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ap, ok := s.apps[string(tokenHash)]
	if !ok {
		return nil, auth.ErrNotFound
	}
	u, ok := s.users[ap.UserID]
	if !ok || u.Username != username {
		return nil, auth.ErrNotFound
	}
	if time.Since(ap.LastUsedAt) > time.Minute {
		ap.LastUsedAt = time.Now()
	}
	c := *u
	return &c, nil
}

func (s *Store) CreateSession(_ context.Context, tokenHash []byte, u *auth.User, expires time.Time, from auth.Client, passkeyID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.users[u.ID]; !ok || cur.PasswordHash != u.PasswordHash {
		return auth.ErrNotFound
	}
	if _, ok := s.passkeys[passkeyID]; passkeyID != 0 && !ok {
		return auth.ErrNotFound
	}
	s.nextID++
	now := time.Now()
	s.sessions[string(tokenHash)] = session{userID: u.ID, passkey: passkeyID, expires: expires,
		info: auth.SessionInfo{ID: s.nextID, Agent: from.Agent, IP: from.IP, CreatedAt: now, LastSeenAt: now}}
	return nil
}

func (s *Store) SessionUser(_ context.Context, tokenHash []byte, from auth.Client) (*auth.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[string(tokenHash)]
	if !ok || !time.Now().Before(v.expires) {
		return nil, auth.ErrNotFound
	}
	if time.Since(v.info.LastSeenAt) >= time.Minute {
		v.info.Agent, v.info.IP, v.info.LastSeenAt = from.Agent, from.IP, time.Now()
		s.sessions[string(tokenHash)] = v
	}
	c := *s.users[v.userID]
	return &c, nil
}

func (s *Store) UserSessions(_ context.Context, userID int64, current []byte) ([]auth.SessionInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []auth.SessionInfo
	for k, v := range s.sessions {
		if v.userID == userID && time.Now().Before(v.expires) {
			si := v.info
			si.Current = k == string(current)
			list = append(list, si)
		}
	}
	slices.SortFunc(list, func(a, b auth.SessionInfo) int {
		if a.Current != b.Current {
			if a.Current {
				return -1
			}
			return 1
		}
		return cmp.Or(b.LastSeenAt.Compare(a.LastSeenAt), cmp.Compare(b.ID, a.ID))
	})
	return list, nil
}

func (s *Store) DeleteUserSession(_ context.Context, userID, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if v.userID == userID && v.info.ID == id {
			delete(s.sessions, k)
			return nil
		}
	}
	return auth.ErrNotFound
}

func (s *Store) DeleteOtherSessions(_ context.Context, userID int64, keep []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if v.userID == userID && k != string(keep) {
			delete(s.sessions, k)
		}
	}
	return nil
}

func (s *Store) DeleteSession(_ context.Context, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, string(tokenHash))
	return nil
}

func (s *Store) SavePushSubscription(_ context.Context, tokenHash []byte, sub *auth.PushSubscription) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.sessions[string(tokenHash)]
	if !ok || !time.Now().Before(v.expires) {
		return auth.ErrNotFound
	}
	s.nextID++
	sub.ID, sub.UserID = s.nextID, v.userID
	s.pushes[sub.Endpoint] = &pushSub{PushSubscription: *sub, session: string(tokenHash)}
	var mine []*pushSub
	for _, p := range s.pushes {
		if p.UserID == v.userID {
			mine = append(mine, p)
		}
	}
	slices.SortFunc(mine, func(a, b *pushSub) int { return cmp.Compare(b.ID, a.ID) })
	for _, p := range mine[min(len(mine), auth.MaxPushSubscriptions):] {
		delete(s.pushes, p.Endpoint)
	}
	return nil
}

func (s *Store) PushSubscriptions(_ context.Context, userID int64) ([]auth.PushSubscription, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []auth.PushSubscription
	for _, p := range s.pushes {
		if v, ok := s.sessions[p.session]; p.UserID == userID && ok && time.Now().Before(v.expires) {
			list = append(list, p.PushSubscription)
		}
	}
	slices.SortFunc(list, func(a, b auth.PushSubscription) int { return cmp.Compare(a.ID, b.ID) })
	return list, nil
}

func (s *Store) DeletePushSubscription(_ context.Context, userID int64, endpoint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.pushes[endpoint]; ok && (userID == 0 || p.UserID == userID) {
		delete(s.pushes, endpoint)
	}
	return nil
}

func (s *Store) AddFavorite(_ context.Context, f *auth.Favorite) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, g := range s.favs {
		if g.UserID == f.UserID && g.Path == f.Path {
			return nil
		}
		if g.UserID == f.UserID {
			n++
		}
	}
	if n >= auth.MaxFavorites {
		return auth.ErrTooMany
	}
	f.CreatedAt = time.Now()
	s.favs = append(s.favs, *f)
	return nil
}

func (s *Store) Favorites(_ context.Context, userID int64) ([]auth.Favorite, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var list []auth.Favorite
	for _, f := range slices.Backward(s.favs) {
		if userID == 0 || f.UserID == userID {
			list = append(list, f)
		}
	}
	return list, nil
}

func (s *Store) DeleteFavorite(_ context.Context, userID int64, p string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.favs = slices.DeleteFunc(s.favs, func(f auth.Favorite) bool { return f.UserID == userID && f.Path == p })
	return nil
}

func (s *Store) MoveFavorite(_ context.Context, userID int64, from, to string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if from != to {
		s.favs = slices.DeleteFunc(s.favs, func(f auth.Favorite) bool { return f.UserID == userID && f.Path == to })
	}
	for i := range s.favs {
		if s.favs[i].UserID == userID && s.favs[i].Path == from {
			s.favs[i].Path = to
		}
	}
	return nil
}

func (s *Store) VAPIDKeys(_ context.Context, public, private string) (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vapid[0] == "" {
		s.vapid = [2]string{public, private}
	}
	return s.vapid[0], s.vapid[1], nil
}

func (s *Store) deleteSessions(userID int64) {
	for k, v := range s.sessions {
		if v.userID == userID {
			delete(s.sessions, k)
		}
	}
}

func (s *Store) DeleteExpiredSessions(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.sessions {
		if !time.Now().Before(v.expires) {
			delete(s.sessions, k)
		}
	}
	return nil
}

func (s *Store) CreateShare(_ context.Context, tokenHash []byte, sh *auth.Share, passwordHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.users[sh.CreatedBy]; !ok || u.PasswordHash != passwordHash {
		return auth.ErrNotFound
	}
	n := 0
	for _, v := range s.shares {
		if v.CreatedBy == sh.CreatedBy && time.Now().Before(v.ExpiresAt) {
			n++
		}
	}
	if n >= auth.MaxShares {
		return auth.ErrTooMany
	}
	s.nextID++
	sh.ID, sh.CreatedAt = s.nextID, time.Now()
	c := *sh
	s.shares[string(tokenHash)] = &c
	return nil
}

func (s *Store) ShareByToken(_ context.Context, tokenHash []byte) (*auth.Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sh, ok := s.shares[string(tokenHash)]
	if !ok || !time.Now().Before(sh.ExpiresAt) {
		return nil, auth.ErrNotFound
	}
	c := *sh
	c.Creator = s.users[sh.CreatedBy].Username
	return &c, nil
}

func (s *Store) ShareByID(_ context.Context, id int64) (*auth.Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shares {
		if sh.ID == id && time.Now().Before(sh.ExpiresAt) {
			c := *sh
			c.Creator = s.users[sh.CreatedBy].Username
			return &c, nil
		}
	}
	return nil, auth.ErrNotFound
}

func (s *Store) UseShare(_ context.Context, id int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shares {
		if sh.ID == id && time.Now().Before(sh.ExpiresAt) && !sh.UsedUp() {
			sh.Uses++
			sh.LastUsedAt = time.Now()
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) AddShareBytes(_ context.Context, id, n int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shares {
		if sh.ID == id && time.Now().Before(sh.ExpiresAt) && (sh.MaxBytes == 0 || sh.Bytes+n <= sh.MaxBytes) {
			sh.Bytes += n
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) SubShareBytes(_ context.Context, id, n int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shares {
		if sh.ID == id {
			sh.Bytes = max(sh.Bytes-n, 0)
		}
	}
	return nil
}

func (s *Store) UnuseShare(_ context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shares {
		if sh.ID == id && sh.Uses > 0 {
			sh.Uses--
		}
	}
	return nil
}

func (s *Store) TouchShare(_ context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shares {
		if sh.ID == id {
			sh.LastUsedAt = time.Now()
		}
	}
	return nil
}

func (s *Store) Shares(_ context.Context, userID int64) ([]auth.Share, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []auth.Share
	for _, sh := range s.shares {
		if time.Now().Before(sh.ExpiresAt) && (userID == 0 || sh.CreatedBy == userID) {
			c := *sh
			c.Creator = s.users[sh.CreatedBy].Username
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b auth.Share) int { return cmp.Compare(b.ID, a.ID) })
	return out, nil
}

func (s *Store) DeleteShare(_ context.Context, id, userID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, sh := range s.shares {
		if sh.ID == id && (userID == 0 || sh.CreatedBy == userID) {
			delete(s.shares, k)
			return nil
		}
	}
	return auth.ErrNotFound
}

func (s *Store) MoveShare(_ context.Context, id int64, p string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sh := range s.shares {
		if sh.ID == id {
			sh.Path = p
			return nil
		}
	}
	return auth.ErrNotFound
}

func (s *Store) deleteShares(userID int64) {
	for k, sh := range s.shares {
		if sh.CreatedBy == userID {
			delete(s.shares, k)
		}
	}
}

func (s *Store) DeleteExpiredShares(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, sh := range s.shares {
		if !time.Now().Before(sh.ExpiresAt) {
			delete(s.shares, k)
		}
	}
	for id, fs := range s.folders {
		if !live(fs) {
			delete(s.folders, id)
		}
	}
	return nil
}

func (s *Store) CreateUpload(_ context.Context, tokenHash []byte, up *auth.Upload, keep time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	now := time.Now()
	up.ID, up.CreatedAt, up.ExpiresAt = s.nextID, now, now.Add(keep)
	s.uploads[string(tokenHash)] = &upload{Upload: *up}
	return nil
}

func (s *Store) UploadByToken(_ context.Context, tokenHash []byte) (*auth.Upload, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	up, ok := s.uploads[string(tokenHash)]
	if !ok || !time.Now().Before(up.ExpiresAt) {
		return nil, auth.ErrNotFound
	}
	c := up.Upload
	return &c, nil
}

func (s *Store) uploadByID(id int64) *upload {
	for _, up := range s.uploads {
		if up.ID == id {
			return up
		}
	}
	return nil
}

func (s *Store) ClaimUpload(_ context.Context, id int64, writer string, lease time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	up := s.uploadByID(id)
	if up == nil || !now.Before(up.ExpiresAt) || (up.writer != "" && now.Before(up.writerUntil)) {
		return false, nil
	}
	up.writer, up.writerUntil = writer, now.Add(lease)
	return true, nil
}

func (s *Store) ExtendUpload(_ context.Context, id int64, writer string, lease, keep time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	up := s.uploadByID(id)
	if up == nil || up.writer != writer {
		return false, nil
	}
	now := time.Now()
	up.writerUntil, up.ExpiresAt = now.Add(lease), now.Add(keep)
	return true, nil
}

func (s *Store) ReleaseUpload(_ context.Context, id int64, writer string, keep time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if up := s.uploadByID(id); up != nil && up.writer == writer {
		up.writer, up.writerUntil, up.ExpiresAt = "", time.Time{}, time.Now().Add(keep)
	}
	return nil
}

func (s *Store) DeleteUpload(_ context.Context, id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, up := range s.uploads {
		if up.ID == id {
			delete(s.uploads, k)
			return nil
		}
	}
	return auth.ErrNotFound
}

func (s *Store) TakeExpiredUploads(_ context.Context, limit int) ([]auth.Upload, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var out []auth.Upload
	for k, up := range s.uploads {
		if len(out) < limit && !now.Before(up.ExpiresAt) && !now.Before(up.writerUntil) {
			out = append(out, up.Upload)
			delete(s.uploads, k)
		}
	}
	return out, nil
}

// ExpireUpload makes the upload id expire now, for tests.
func (s *Store) ExpireUpload(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if up := s.uploadByID(id); up != nil {
		up.ExpiresAt = time.Now()
	}
}

// SetUploadWriter makes writer hold the claim on upload id, for tests.
func (s *Store) SetUploadWriter(id int64, writer string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if up := s.uploadByID(id); up != nil {
		up.writer, up.writerUntil = writer, time.Now().Add(time.Hour)
	}
}
