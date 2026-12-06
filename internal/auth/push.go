package auth

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// PushSubscription is a browser that asked to be told of uploads through
// its user's links, by Web Push: where to send, and the keys to encrypt
// with, in base64url.
type PushSubscription struct {
	ID       int64
	UserID   int64
	Endpoint string
	P256dh   string
	Auth     string
}

// MaxPushSubscriptions bounds the subscriptions of one user.
const MaxPushSubscriptions = 20

// pushHosts are the push services this server sends to: it sends to the
// endpoint a browser gives, which must not lead it anywhere else.
// shortcut: the push services of Chrome, Firefox, Safari and Edge only; add
// the host of a browser that is refused.
var pushHosts = []string{"fcm.googleapis.com", "push.services.mozilla.com", "push.apple.com", "notify.windows.com"}

// checkPushSubscription checks that sub is fit to send to.
func checkPushSubscription(sub *PushSubscription) error {
	u, err := url.Parse(sub.Endpoint)
	if err != nil || len(sub.Endpoint) > 1024 || u.Scheme != "https" || u.User != nil || u.Port() != "" ||
		!slices.ContainsFunc(pushHosts, func(h string) bool { return u.Host == h || strings.HasSuffix(u.Host, "."+h) }) {
		return fmt.Errorf("%w: not a push service this server sends to", ErrInvalid)
	}
	decode := func(s string) []byte {
		b, _ := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
		return b
	}
	// The key must be a point of the curve: Web Push libraries take it as
	// one, and may panic on others.
	if _, err := ecdh.P256().NewPublicKey(decode(sub.P256dh)); err != nil || len(decode(sub.Auth)) != 16 {
		return fmt.Errorf("%w: bad subscription keys", ErrInvalid)
	}
	return nil
}

// Subscribe keeps sub for the user of the session token, for as long as
// the session lasts, in place of a subscription of the same endpoint.
func (s *Service) Subscribe(ctx context.Context, token string, sub *PushSubscription) error {
	if err := checkPushSubscription(sub); err != nil {
		return err
	}
	return s.store.SavePushSubscription(ctx, tokenHash(token), sub)
}

// Unsubscribe forgets u's subscription of endpoint, if they have one.
func (s *Service) Unsubscribe(ctx context.Context, u *User, endpoint string) error {
	return s.store.DeletePushSubscription(ctx, u.ID, endpoint)
}

// PushSubscriptions lists userID's subscriptions.
func (s *Service) PushSubscriptions(ctx context.Context, userID int64) ([]PushSubscription, error) {
	return s.store.PushSubscriptions(ctx, userID)
}

// DropPushSubscription forgets the subscription of endpoint, which its push
// service no longer knows.
func (s *Service) DropPushSubscription(ctx context.Context, endpoint string) error {
	return s.store.DeletePushSubscription(ctx, 0, endpoint)
}

// VAPIDKeys returns the server's VAPID key pair, storing public and private
// as it if there is none yet.
func (s *Service) VAPIDKeys(ctx context.Context, public, private string) (string, string, error) {
	return s.store.VAPIDKeys(ctx, public, private)
}
