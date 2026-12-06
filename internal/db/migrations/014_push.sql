-- Browsers that asked to be told of uploads through their user's links, by
-- Web Push. A subscription lasts as long as the session it was made in, so
-- that signing out, or a new password, stops it.
CREATE TABLE push_subscriptions (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id BIGINT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    endpoint   TEXT NOT NULL UNIQUE,
    p256dh     TEXT NOT NULL,
    auth       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX push_subscriptions_user_id_idx ON push_subscriptions (user_id);
CREATE INDEX push_subscriptions_session_id_idx ON push_subscriptions (session_id);

-- The server's VAPID key pair, which signs what it pushes: made once, by
-- the first server that needs it.
CREATE TABLE vapid_keys (
    id          BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    public_key  TEXT NOT NULL,
    private_key TEXT NOT NULL
);
