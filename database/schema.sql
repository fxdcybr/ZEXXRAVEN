CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT DEFAULT 'Info',
    source TEXT,
    description TEXT,
    details TEXT,
    alert_id INTEGER,
    rule_id TEXT,
    category TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,
    source TEXT,
    status TEXT DEFAULT 'New',
    rule_id TEXT,
    category TEXT,
    acknowledged_at TEXT,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS monitored_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filepath TEXT NOT NULL UNIQUE,
    hash_value TEXT,
    last_modified TEXT,
    status TEXT DEFAULT 'Monitored'
);

CREATE TABLE IF NOT EXISTS response_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    result TEXT,
    details TEXT
);
