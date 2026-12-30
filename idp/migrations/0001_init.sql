-- Schéma du serveur d'identité. Horodatages : secondes Unix (UTC).
-- Tous les secrets (sessions, codes, jetons) sont stockés hachés (SHA-256), jamais en clair.

CREATE TABLE users (
    id               INTEGER PRIMARY KEY,
    discord_id       TEXT    NOT NULL UNIQUE,
    username         TEXT    NOT NULL UNIQUE,
    name             TEXT    NOT NULL,
    email            TEXT,
    avatar           TEXT,
    discord_username TEXT,
    is_active        INTEGER NOT NULL DEFAULT 1,
    attributes       TEXT    NOT NULL DEFAULT '{}',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    last_login       INTEGER
);

CREATE TABLE groups (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);

CREATE TABLE user_groups (
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
) WITHOUT ROWID;
CREATE INDEX user_groups_group ON user_groups(group_id);

-- Une app = un service. Accès : groupe `admins`, groupe `app:<slug>`, ou open_to_all (tout compte existant).
CREATE TABLE apps (
    id          INTEGER PRIMARY KEY,
    slug        TEXT    NOT NULL UNIQUE,
    name        TEXT    NOT NULL,
    launch_url  TEXT    NOT NULL DEFAULT '',
    description TEXT    NOT NULL DEFAULT '',
    open_to_all INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL
);

-- Forward-auth : (hôte, préfixe de chemin) → app. Le préfixe le plus long gagne.
CREATE TABLE forward_rules (
    id          INTEGER PRIMARY KEY,
    app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    host        TEXT    NOT NULL,
    path_prefix TEXT    NOT NULL DEFAULT '/',
    UNIQUE (host, path_prefix)
);

CREATE TABLE oidc_clients (
    client_id          TEXT    PRIMARY KEY,
    app_id             INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    secret_hash        BLOB,                      -- NULL = client public (PKCE S256 obligatoire)
    redirect_uris      TEXT    NOT NULL DEFAULT '[]',
    redirect_regex     TEXT,                      -- uniquement pour les clients listés (ex. stalwart-webui)
    post_logout_uris   TEXT    NOT NULL DEFAULT '[]',
    cors_origins       TEXT    NOT NULL DEFAULT '[]',
    require_pkce       INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL
);

-- Session principale sur l'émetteur (cookie __Host-idp_session).
CREATE TABLE sessions (
    id_hash    BLOB    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    auth_time  INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ip         TEXT
) WITHOUT ROWID;
CREATE INDEX sessions_user ON sessions(user_id);

-- Session forward-auth d'un hôte protégé (cookie __Host-idp_fa posé sur cet hôte).
CREATE TABLE fa_sessions (
    id_hash      BLOB    PRIMARY KEY,
    session_hash BLOB    NOT NULL REFERENCES sessions(id_hash) ON DELETE CASCADE,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    host         TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX fa_sessions_session ON fa_sessions(session_hash);

-- Ticket à usage unique (60 s) : émetteur → https://<hôte>/_id/callback, valable seulement dans le navigateur
-- qui porte le cookie d'état dont state_hash est l'empreinte (base64url du SHA-256).
CREATE TABLE fa_tickets (
    hash         BLOB    PRIMARY KEY,
    session_hash BLOB    NOT NULL REFERENCES sessions(id_hash) ON DELETE CASCADE,
    state_hash   TEXT    NOT NULL,
    host         TEXT    NOT NULL,
    rd           TEXT    NOT NULL,
    expires_at   INTEGER NOT NULL
) WITHOUT ROWID;

-- Connexion Discord en cours (state CSRF + vérificateur PKCE amont).
CREATE TABLE login_states (
    state_hash    BLOB    PRIMARY KEY,
    pkce_verifier TEXT    NOT NULL,
    next          TEXT    NOT NULL,
    expires_at    INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE auth_codes (
    code_hash      BLOB    PRIMARY KEY,
    client_id      TEXT    NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_hash   BLOB,
    redirect_uri   TEXT    NOT NULL,
    scope          TEXT    NOT NULL,
    nonce          TEXT,
    code_challenge TEXT,
    auth_time      INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL,
    used_at        INTEGER
) WITHOUT ROWID;

-- Jetons de rafraîchissement : rotation à chaque usage ; réutilisation d'un jeton déjà tourné = famille révoquée.
CREATE TABLE refresh_tokens (
    hash         BLOB    PRIMARY KEY,
    family_id    BLOB    NOT NULL,
    client_id    TEXT    NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_hash BLOB,
    code_hash    BLOB,
    scope        TEXT    NOT NULL,
    auth_time    INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    used_at      INTEGER,
    revoked_at   INTEGER
) WITHOUT ROWID;
CREATE INDEX refresh_tokens_family ON refresh_tokens(family_id);
CREATE INDEX refresh_tokens_user ON refresh_tokens(user_id);
CREATE INDEX refresh_tokens_session ON refresh_tokens(session_hash);
CREATE INDEX refresh_tokens_code ON refresh_tokens(code_hash);

-- Clés de signature RS256 : clé privée chiffrée (AES-256-GCM, clé dérivée de IDP_SECRET_KEY).
CREATE TABLE signing_keys (
    kid           TEXT    PRIMARY KEY,
    private_enc   BLOB    NOT NULL,
    public_jwk    TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    retired_at    INTEGER,          -- n'est plus utilisée pour signer
    unpublish_at  INTEGER           -- retirée du JWKS à partir de cette date
);

CREATE TABLE api_tokens (
    name       TEXT    PRIMARY KEY,
    hash       BLOB    NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    last_used  INTEGER
);

CREATE TABLE events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         INTEGER NOT NULL,
    action     TEXT    NOT NULL,
    discord_id TEXT,
    app        TEXT,
    ip         TEXT,
    detail     TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX events_at ON events(at);
CREATE INDEX events_action_at ON events(action, at);
