# -*- coding: utf-8 -*-
"""FileGuardian - data layer (SQLite + config)."""
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = APP_DIR / "data"
DB_PATH = DATA_DIR / "guardian.db"
CONFIG_PATH = DATA_DIR / "config.json"
WEB_DIR = APP_DIR / "web"

# Directories/patterns that generate endless noise. Paths matched here are
# never recorded by the watcher and never stored in the inventory file list.
DEFAULT_IGNORE = [
    r"\\appdata\\local\\microsoft\\windows\\inetcache\\",
    r"\\appdata\\local\\microsoft\\windows\\webcache\\",
    r"\\appdata\\local\\microsoft\\windows\\explorer\\thumbcache",
    r"\\appdata\\local\\microsoft\\windows\\explorer\\iconcache",
    r"\\appdata\\local\\(google\\chrome|microsoft\\edge|brave-browser|chromium)\\.*?\\(cache|code cache|gpucache|service worker|dawncache|dawnwebgpucache|graphitecache|shadercache|grshadercache|blob_storage)\\",
    r"\\appdata\\local\\mozilla\\firefox\\profiles\\.*?\\cache2\\",
    r"\\appdata\\local\\temp\\",
    r"\\appdata\\local\\packages\\.*?\\ac\\",
    r"\\windows\\softwaredistribution\\",
    r"\\windows\\winsxs\\",
    r"\\windows\\temp\\",
    r"\\$recycle\.bin\\",
    r"\\node_modules\\",
    r"\\\.git\\objects\\",
    r"\\file-guardian\\data\\",
]

DEFAULT_CONFIG = {
    "scan_roots": [],          # [] = every fixed drive
    "watch_roots": [],         # [] = user profile + other fixed drives (not C:\ root)
    "ignore_patterns": DEFAULT_IGNORE,
    "min_unknown_mb": 20,      # dirs bigger than this and not in the knowledge base -> "needs your call"
    "min_regen_mb": 5,         # regenerable dirs bigger than this -> "cleanup candidate"
    "special_file_limit": 20000,
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);

CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, started REAL, finished REAL, roots TEXT,
  files INTEGER, dirs INTEGER, bytes INTEGER, duration REAL
);

CREATE TABLE IF NOT EXISTS dirs(
  scan_id INTEGER, path TEXT, path_l TEXT, parent_l TEXT, depth INTEGER,
  direct_bytes INTEGER, direct_files INTEGER,
  total_bytes INTEGER, total_files INTEGER,
  newest_mtime REAL, oldest_ctime REAL
);
CREATE INDEX IF NOT EXISTS idx_dirs_scan_parent ON dirs(scan_id, parent_l);
CREATE INDEX IF NOT EXISTS idx_dirs_scan_bytes ON dirs(scan_id, total_bytes);

CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY, scan_id INTEGER, path TEXT, path_l TEXT, dir_l TEXT,
  size INTEGER, ctime REAL, mtime REAL,
  zone_host TEXT, zone_ref TEXT, origin TEXT, ext TEXT
);
CREATE INDEX IF NOT EXISTS idx_files_scan ON files(scan_id);

CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts REAL, action TEXT, path TEXT, path_l TEXT,
  old_path TEXT, size INTEGER, confidence TEXT, source TEXT,
  candidates TEXT, foreground TEXT, zone_host TEXT, zone_ref TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_path ON events(path_l);

CREATE TABLE IF NOT EXISTS decisions(
  path_l TEXT PRIMARY KEY, path TEXT, verdict TEXT, note TEXT, ts REAL
);

CREATE TABLE IF NOT EXISTS apps(
  id INTEGER PRIMARY KEY, scan_id INTEGER, kind TEXT, name TEXT, publisher TEXT,
  version TEXT, install_location TEXT, data_path TEXT,
  install_bytes INTEGER, data_bytes INTEGER, install_date TEXT
);
CREATE INDEX IF NOT EXISTS idx_apps_scan ON apps(scan_id);

CREATE TABLE IF NOT EXISTS dup_runs(
  id INTEGER PRIMARY KEY, started REAL, finished REAL, duration REAL,
  min_size INTEGER, roots TEXT, files_scanned INTEGER, candidates INTEGER,
  groups INTEGER, total_wasted INTEGER
);

CREATE TABLE IF NOT EXISTS dup_groups(
  id INTEGER PRIMARY KEY, run_id INTEGER, hash TEXT, size INTEGER,
  count INTEGER, unique_count INTEGER, wasted INTEGER, name_l TEXT, paths TEXT,
  paths_l TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_dup_groups_run ON dup_groups(run_id, wasted);

CREATE TABLE IF NOT EXISTS watch_gaps(
  id INTEGER PRIMARY KEY, root TEXT, root_l TEXT, kind TEXT,
  started REAL, ended REAL, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_watch_gaps_started ON watch_gaps(started);
"""


def setup_stdout():
    # 在 git-bash / MSYS / 带 TERM 的终端里强制 UTF-8；
    # Windows 原生 shell 保留系统代码页，避免管道捕获时中文乱码。
    if not os.environ.get("TERM"):
        return
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except Exception:
            pass


def now():
    return time.time()


def ensure_data_dir():
    DATA_DIR.mkdir(parents=True, exist_ok=True)


def load_config():
    ensure_data_dir()
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_PATH.exists():
        try:
            user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(user, dict):
                cfg.update(user)
        except Exception:
            pass
    else:
        CONFIG_PATH.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    return cfg


def connect():
    ensure_data_dir()
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db():
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(dup_groups)")]
        if "unique_count" not in cols:
            conn.execute("ALTER TABLE dup_groups ADD COLUMN unique_count INTEGER DEFAULT 0")
        if "paths_l" not in cols:
            conn.execute("ALTER TABLE dup_groups ADD COLUMN paths_l TEXT DEFAULT ''")
        conn.commit()
    finally:
        conn.close()


def meta_get(conn, key, default=None):
    row = conn.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
    return row["v"] if row else default


def meta_set(conn, key, value):
    conn.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                 (key, str(value)))


def latest_scan_id(conn):
    row = conn.execute("SELECT id FROM scans WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone()
    return row["id"] if row else None


def path_l(p):
    return os.path.normpath(p).replace("/", "\\").lower()
