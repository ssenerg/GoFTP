-- Sessions note the browser or app and the address they were last used
-- from, and when, so that their users can see where they are signed in and
-- end a session.
ALTER TABLE sessions
    ADD COLUMN id           BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
    ADD COLUMN user_agent   TEXT NOT NULL DEFAULT '',
    ADD COLUMN ip           TEXT NOT NULL DEFAULT '',
    ADD COLUMN last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now();
