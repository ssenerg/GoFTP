-- When two-factor sign-in started being set up: a secret left pending
-- expires, so that a stolen session cannot finish the setup later.
ALTER TABLE users ADD COLUMN totp_pending_at TIMESTAMPTZ;
