package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/SherClockHolmes/webpush-go"
	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"

	"goftp/internal/auth"
)

// Upload notifications: users turn them on, per device, on the Shared page,
// whose script subscribes the browser to Web Push with the service worker
// below. Files that arrive through a link are then pushed to its creator's
// subscriptions, at most once a minute per link.
const pushPath = "/.push/"

// pushWorker shows what is pushed, and opens its folder when clicked. Its
// scope is pushPath, which has no pages: it handles pushes only.
const pushWorker = `"use strict";
self.addEventListener("push", e => {
  const m = e.data ? e.data.json() : {};
  e.waitUntil(self.registration.showNotification(m.title || "goftp", { body: m.body, tag: m.tag, data: m.url }));
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  e.waitUntil(clients.openWindow(e.notification.data || "/"));
});
`

// newPushClient sends pushes. It follows no redirects, so that it posts to
// the push services only (see auth.PushSubscription).
func newPushClient() webpush.HTTPClient {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (s *Server) servePushWorker(c fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, "text/javascript; charset=utf-8")
	c.Set(fiber.HeaderCacheControl, "no-cache")
	return c.SendString(pushWorker)
}

// pushAction subscribes the visitor's browser to upload notifications, or
// unsubscribes it, in JSON (as PushSubscription.toJSON gives it):
//
//	{"action": "subscribe", "endpoint": ..., "keys": {"p256dh": ..., "auth": ...}}
//	{"action": "unsubscribe", "endpoint": ...}
func (s *Server) pushAction(c fiber.Ctx) error {
	sess := sessionOf(c)
	if sess == nil {
		return s.deny(c)
	}
	var req struct {
		Action   string `json:"action"`
		Endpoint string `json:"endpoint"`
		Keys     struct {
			P256dh string `json:"p256dh"`
			Auth   string `json:"auth"`
		} `json:"keys"`
	}
	if err := s.readJSON(c, &req); err != nil {
		return err
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	switch req.Action {
	case "subscribe":
		err := s.auth.Subscribe(ctx, sess.token, &auth.PushSubscription{Endpoint: req.Endpoint, P256dh: req.Keys.P256dh, Auth: req.Keys.Auth})
		switch {
		case errors.Is(err, auth.ErrInvalid):
			return explain(fiber.ErrBadRequest, "This browser's push service is not one this server sends to.")
		case errors.Is(err, auth.ErrNotFound):
			return s.deny(c)
		case err != nil:
			return err
		}
		s.log.Info("push subscribed", zap.String("ip", c.IP()), zap.String("user", sess.user.Username))
	case "unsubscribe":
		if err := s.auth.Unsubscribe(ctx, sess.user, req.Endpoint); err != nil {
			return err
		}
		s.log.Info("push unsubscribed", zap.String("ip", c.IP()), zap.String("user", sess.user.Username))
	default:
		return fiber.ErrBadRequest
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// vapidKeys returns the server's VAPID key pair, made the first time.
func (s *Server) vapidKeys(ctx context.Context) (public, private string, err error) {
	s.vapidMu.Lock()
	defer s.vapidMu.Unlock()
	if s.vapid[0] == "" {
		priv, pub, err := webpush.GenerateVAPIDKeys()
		if err != nil {
			return "", "", err
		}
		if pub, priv, err = s.auth.VAPIDKeys(ctx, pub, priv); err != nil {
			return "", "", err
		}
		s.vapid = [2]string{pub, priv}
	}
	return s.vapid[0], s.vapid[1], nil
}

// notifyUpload tells the creator of the link shareID that the file at
// urlPath arrived through it, at most once a minute per link, in the
// background.
func (s *Server) notifyUpload(c fiber.Ctx, shareID int64, urlPath string) {
	now := time.Now()
	if last, ok := s.notified.Load(shareID); ok && now.Sub(last.(time.Time)) < time.Minute {
		return
	}
	s.notified.Store(shareID, now)
	// The push services ask for a contact: this site.
	go s.pushUpload(shareID, urlPath, c.BaseURL())
}

func (s *Server) pushUpload(shareID int64, urlPath, site string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sh, err := s.auth.ShareByID(ctx, shareID)
	if err != nil {
		if !errors.Is(err, auth.ErrNotFound) {
			s.log.Warn("push upload", zap.Int64("share", shareID), zap.Error(err))
		}
		return
	}
	subs, err := s.auth.PushSubscriptions(ctx, sh.CreatedBy)
	if err != nil || len(subs) == 0 {
		if err != nil {
			s.log.Warn("push upload", zap.Int64("share", shareID), zap.Error(err))
		}
		return
	}
	public, private, err := s.vapidKeys(ctx)
	if err != nil {
		s.log.Warn("push upload", zap.Int64("share", shareID), zap.Error(err))
		return
	}
	name, dir := path.Base(urlPath), path.Dir(urlPath)
	if utf8.RuneCountInString(name) > 80 {
		name = string([]rune(name)[:79]) + "…"
	}
	topic := "link-" + strconv.FormatInt(shareID, 10)
	msg, _ := json.Marshal(map[string]string{
		"title": "Files arrived", "body": name + " arrived in " + path.Base(dir) + " through your link",
		"url": escapePath(object(dir, true)), "tag": topic,
	})
	sent := 0
	for _, sub := range subs {
		resp, err := webpush.SendNotificationWithContext(ctx, msg,
			&webpush.Subscription{Endpoint: sub.Endpoint, Keys: webpush.Keys{P256dh: sub.P256dh, Auth: sub.Auth}},
			&webpush.Options{HTTPClient: s.pushClient, Subscriber: site, VAPIDPublicKey: public, VAPIDPrivateKey: private,
				TTL: 24 * 60 * 60, Topic: topic, Urgency: webpush.UrgencyNormal})
		if err != nil {
			s.log.Warn("push upload", zap.Int64("share", shareID), zap.Error(err))
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
			// The browser unsubscribed, or its subscription expired.
			if err := s.auth.DropPushSubscription(ctx, sub.Endpoint); err != nil {
				s.log.Warn("drop push subscription", zap.Error(err))
			}
		case resp.StatusCode >= 300:
			s.log.Warn("push upload", zap.Int64("share", shareID), zap.Int("status", resp.StatusCode))
		default:
			sent++
		}
	}
	s.log.Info("upload pushed", zap.Int64("share", shareID), zap.Int("devices", sent))
}
