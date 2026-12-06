package server

import (
	"errors"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"

	"goftp/internal/auth"
)

// The Signed-in devices page lists the visitor's sessions, where they were
// last used from, and signs devices out.
const devicesPath = authPrefix + "devices"

var devicesNotices = map[string]string{
	"ended":  "The device was signed out.",
	"others": "All your other devices were signed out.",
}

type devicesPage struct {
	page
	Devices []deviceView
	Notice  string
	Error   string
}

type deviceView struct {
	ID                    int64
	Name                  string // e.g. "Firefox on macOS"
	Agent                 string
	IP                    string
	Current               bool
	LastSeen, LastSeenISO string
	Created, CreatedISO   string
}

func (s *Server) devicesPage(c fiber.Ctx) error {
	if userOf(c) == nil {
		return s.deny(c)
	}
	return s.renderDevices(c, fiber.StatusOK, devicesNotices[c.Query("done")], "")
}

func (s *Server) renderDevices(c fiber.Ctx, status int, notice, failure string) error {
	sess := sessionOf(c)
	ctx, cancel := dbContext(c)
	defer cancel()
	list, err := s.auth.Sessions(ctx, sess.user, sess.token)
	if err != nil {
		return err
	}
	data := devicesPage{page: s.page(c, "Signed-in devices"), Notice: notice, Error: failure}
	for _, si := range list {
		data.Devices = append(data.Devices, deviceView{
			ID: si.ID, Name: deviceName(si.Agent), Agent: si.Agent, IP: si.IP, Current: si.Current,
			LastSeen: shownTime(si.LastSeenAt), LastSeenISO: isoTime(si.LastSeenAt),
			Created: shownTime(si.CreatedAt), CreatedISO: isoTime(si.CreatedAt),
		})
	}
	return s.render(c, status, "devices", data)
}

// devicesAction signs devices out, sent URL-encoded or as JSON:
//
//	action=end&id=ID    the session ID
//	action=end-others   all but the visitor's own
func (s *Server) devicesAction(c fiber.Ctx) error {
	sess := sessionOf(c)
	if sess == nil {
		return s.deny(c)
	}
	form, _, err := s.readForm(c)
	if err != nil {
		return err
	}
	html := strings.Contains(c.Get(fiber.HeaderAccept), fiber.MIMETextHTML)
	ctx, cancel := dbContext(c)
	defer cancel()
	var done string
	switch form["action"] {
	case "end":
		id, err := strconv.ParseInt(form["id"], 10, 64)
		if err != nil {
			return fiber.ErrBadRequest
		}
		err = s.auth.EndSession(ctx, sess.user, id)
		switch {
		case errors.Is(err, auth.ErrNotFound) && html:
			return s.renderDevices(c, fiber.StatusNotFound, "", "There is no such device: it may have been signed out already.")
		case errors.Is(err, auth.ErrNotFound):
			return fiber.ErrNotFound
		case err != nil:
			return err
		}
		s.log.Info("session ended", zap.String("ip", c.IP()), zap.String("user", sess.user.Username), zap.Int64("session", id))
		done = "ended"
	case "end-others":
		if err := s.auth.EndOtherSessions(ctx, sess.user, sess.token); err != nil {
			return err
		}
		s.log.Info("other sessions ended", zap.String("ip", c.IP()), zap.String("user", sess.user.Username))
		done = "others"
	default:
		return fiber.ErrBadRequest
	}
	if html {
		return s.redirect(c, devicesPath+"?done="+done)
	}
	return c.SendStatus(fiber.StatusNoContent)
}

// deviceName names the browser or app of a User-Agent, and its system: e.g.
// "Firefox on macOS", or "rclone" for an app.
func deviceName(agent string) string {
	find := func(names [][2]string) string {
		for _, n := range names {
			if strings.Contains(agent, n[0]) {
				return n[1]
			}
		}
		return ""
	}
	// Order matters: Edge says it is Chrome and Safari too, iPhones that
	// they are like Mac OS X, Android that it is Linux.
	app := find([][2]string{{"Edg", "Edge"}, {"OPR/", "Opera"}, {"SamsungBrowser/", "Samsung Internet"}, {"Firefox/", "Firefox"},
		{"FxiOS/", "Firefox"}, {"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}})
	system := find([][2]string{{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"CrOS", "ChromeOS"},
		{"Windows", "Windows"}, {"Macintosh", "macOS"}, {"Linux", "Linux"}})
	if app == "" {
		// Apps and scripts, e.g. "rclone/v1.68.0": their name.
		app, _, _ = strings.Cut(agent, "/")
		app, _, _ = strings.Cut(app, " ")
	}
	switch {
	case app == "":
		return "Unknown device"
	case system == "":
		return app
	}
	return app + " on " + system
}
