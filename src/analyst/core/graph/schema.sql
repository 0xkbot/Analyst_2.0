CREATE TABLE IF NOT EXISTS sequences (
    id_type TEXT PRIMARY KEY,
    last INTEGER NOT NULL
);
INSERT OR IGNORE INTO sequences(id_type, last) VALUES ('analysis', 0);
INSERT OR IGNORE INTO sequences(id_type, last) VALUES ('user', 0);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    session_generation INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id TEXT PRIMARY KEY,
    sample_file_name TEXT NOT NULL,
    root_sha256 TEXT NOT NULL,
    root_md5 TEXT NOT NULL,
    root_size INTEGER NOT NULL,
    owner_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    custom_parameters_json TEXT NOT NULL,
    status TEXT NOT NULL,
    finished_at TEXT,
    root_type TEXT,
    verdict_label TEXT
);
CREATE INDEX IF NOT EXISTS analyses_of_owner ON analyses(owner_id, created_at, analysis_id);
CREATE INDEX IF NOT EXISTS analyses_of_status ON analyses(status);
CREATE INDEX IF NOT EXISTS analyses_of_owner_sample ON analyses(owner_id, root_sha256, created_at, analysis_id);

CREATE TABLE IF NOT EXISTS settings_user (
    username TEXT PRIMARY KEY NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    overrides_json TEXT NOT NULL
);
