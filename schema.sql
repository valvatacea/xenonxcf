CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT UNIQUE NOT NULL,
    trojan_hash TEXT NOT NULL,
    label TEXT NOT NULL,
    protocol TEXT NOT NULL,
    country TEXT DEFAULT '',
    isp TEXT DEFAULT 'Unknown',
    domain TEXT NOT NULL,
    bug TEXT NOT NULL,
    proxy_ip TEXT DEFAULT '',
    proxy_port TEXT DEFAULT '',
    created_by INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expired_at INTEGER,
    quota_limit_bytes INTEGER NOT NULL DEFAULT 0,
    quota_used_bytes INTEGER NOT NULL DEFAULT 0,
    ip_limit INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active'
);

CREATE TABLE IF NOT EXISTS account_ips (
    account_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (account_id, ip)
);

CREATE TABLE IF NOT EXISTS bot_state (
    user_id INTEGER PRIMARY KEY,
    action TEXT NOT NULL,
    payload TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_accounts_uuid ON accounts(uuid);
CREATE INDEX IF NOT EXISTS idx_accounts_trojan_hash ON accounts(trojan_hash);
CREATE INDEX IF NOT EXISTS idx_accounts_status ON accounts(status);
CREATE INDEX IF NOT EXISTS idx_account_ips_last_seen ON account_ips(last_seen);
