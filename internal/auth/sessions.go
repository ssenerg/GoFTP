package auth

import (
	"context"
	"strings"
	"unicode"
)

// Client is where a request came from, as sessions note it.
type Client struct {
	IP    string
	Agent string // its User-Agent
}

type clientKey struct{}

// WithClient notes in ctx where its request came from, for the sessions it
// starts or uses.
func WithClient(ctx context.Context, from Client) context.Context {
	return context.WithValue(ctx, clientKey{}, from)
}

// maxClientField bounds what is stored of a client's address and agent.
const maxClientField = 256

// clientOf returns what WithClient noted in ctx, cut to fit and without
// control characters or invalid UTF-8, which Postgres refuses.
func clientOf(ctx context.Context) Client {
	from, _ := ctx.Value(clientKey{}).(Client)
	clean := func(s string) string {
		s = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, s)
		if len(s) > maxClientField {
			s = strings.ToValidUTF8(s[:maxClientField], "")
		}
		return s
	}
	return Client{IP: clean(from.IP), Agent: clean(from.Agent)}
}

// Sessions lists u's sessions, the one of token, theirs, first.
func (s *Service) Sessions(ctx context.Context, u *User, token string) ([]SessionInfo, error) {
	return s.store.UserSessions(ctx, u.ID, tokenHash(token))
}

// EndSession ends u's session id (ErrNotFound if u has none of that ID).
func (s *Service) EndSession(ctx context.Context, u *User, id int64) error {
	return s.store.DeleteUserSession(ctx, u.ID, id)
}

// EndOtherSessions ends all of u's sessions but the one of token.
func (s *Service) EndOtherSessions(ctx context.Context, u *User, token string) error {
	return s.store.DeleteOtherSessions(ctx, u.ID, tokenHash(token))
}
