# =============================================================================
# VAPT Toolkit - Vulnerability Assessment and Penetration Testing Toolkit
# =============================================================================
#
# Author: Keith Pachulski
# Company: Red Cell Security, LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License: This software is licensed under the MIT License.
#          You are free to use, modify, and distribute this software
#          in accordance with the terms of the license.
#
# Purpose: SQLite persistence layer for the darkweb recon subsystem. Creates and
#          migrates the schema in WAL mode with owner-only file permissions,
#          seeds sources from the plugin registry, and provides data access for
#          users, workspaces, terms, sources, jobs and per-job results,
#          schedules, findings with intel fields, matches, evidence, analyses and
#          settings.
#
# DISCLAIMER: This software is provided "as-is," without warranty of any kind,
#             express or implied, including but not limited to the warranties
#             of merchantability, fitness for a particular purpose, and non-infringement.
#             In no event shall the authors or copyright holders be liable for any claim,
#             damages, or other liability, whether in an action of contract, tort, or otherwise,
#             arising from, out of, or in connection with the software or the use or other dealings
#             in the software.
#
# NOTICE: This toolkit is intended for authorized security testing only.
#         Users are responsible for ensuring compliance with all applicable laws
#         and regulations. Unauthorized use of these tools may violate local,
#         state, federal, and international laws.
#
# =============================================================================

"""SQLite schema and data-access layer for the darkweb recon service."""

import os
import json
import hashlib
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from config import Config

_config = Config()


def _now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connection():
    conn = sqlite3.connect(_config.db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _rows(cursor):
    return [dict(row) for row in cursor.fetchall()]


def _row(cursor):
    row = cursor.fetchone()
    return dict(row) if row is not None else None


SCHEMA = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS workspaces (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        client TEXT,
        created_at TEXT NOT NULL,
        created_by INTEGER
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_workspaces (
        user_id INTEGER NOT NULL,
        workspace_id INTEGER NOT NULL,
        PRIMARY KEY (user_id, workspace_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sources (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE NOT NULL,
        kind TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        config_json TEXT,
        auth_blob TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS watch_terms (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id INTEGER NOT NULL,
        term TEXT NOT NULL,
        term_type TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id INTEGER NOT NULL,
        status TEXT NOT NULL,
        trigger TEXT NOT NULL,
        source_subset TEXT,
        created_at TEXT NOT NULL,
        started_at TEXT,
        finished_at TEXT,
        error TEXT,
        stats_json TEXT,
        created_by INTEGER,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS schedules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id INTEGER NOT NULL,
        name TEXT,
        kind TEXT NOT NULL,
        interval_seconds INTEGER,
        cron TEXT,
        source_subset TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        created_by INTEGER,
        last_run_at TEXT,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id INTEGER NOT NULL,
        job_id INTEGER,
        source TEXT NOT NULL,
        url TEXT NOT NULL,
        title TEXT,
        snippet TEXT,
        content_hash TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'new',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        UNIQUE (workspace_id, content_hash),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_matches (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL,
        term_id INTEGER,
        term_type TEXT,
        matched_value TEXT,
        created_at TEXT NOT NULL,
        UNIQUE (finding_id, term_id, matched_value),
        FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS finding_sources (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL,
        source TEXT NOT NULL,
        query TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        UNIQUE (finding_id, source),
        FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_findings_ws_status ON findings(workspace_id, status)",
    "CREATE INDEX IF NOT EXISTS idx_terms_ws ON watch_terms(workspace_id)",
    "CREATE INDEX IF NOT EXISTS idx_jobs_ws ON jobs(workspace_id)",
    """
    CREATE TABLE IF NOT EXISTS analyses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL,
        workspace_id INTEGER NOT NULL,
        status TEXT NOT NULL,
        root_url TEXT NOT NULL,
        created_at TEXT NOT NULL,
        started_at TEXT,
        finished_at TEXT,
        error TEXT,
        stats_json TEXT,
        created_by INTEGER,
        FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS analysis_pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        analysis_id INTEGER NOT NULL,
        url TEXT NOT NULL,
        title TEXT,
        text TEXT,
        links_json TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (analysis_id) REFERENCES analyses(id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_analyses_finding ON analyses(finding_id)",
    "CREATE INDEX IF NOT EXISTS idx_analysis_pages_analysis ON analysis_pages(analysis_id)",
    """
    CREATE TABLE IF NOT EXISTS job_findings (
        job_id INTEGER NOT NULL,
        finding_id INTEGER NOT NULL,
        source TEXT NOT NULL,
        query TEXT,
        is_new INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        PRIMARY KEY (job_id, finding_id, source),
        FOREIGN KEY (job_id) REFERENCES jobs(id) ON DELETE CASCADE,
        FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_job_findings_finding ON job_findings(finding_id)",
    """
    CREATE TABLE IF NOT EXISTS evidence (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id INTEGER NOT NULL,
        workspace_id INTEGER NOT NULL,
        captured_at TEXT NOT NULL,
        trigger TEXT,
        url TEXT NOT NULL,
        http_status INTEGER,
        dir TEXT,
        raw_sha256 TEXT,
        text_sha256 TEXT,
        png_sha256 TEXT,
        has_screenshot INTEGER NOT NULL DEFAULT 0,
        screenshot_note TEXT,
        presence_json TEXT,
        error TEXT,
        FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id)",
    """
    CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
]


# Columns added after the first release. init_db adds any that are missing so an
# existing recon.db upgrades in place; new databases get them the same way.
MIGRATIONS = [
    ("findings", "category", "TEXT NOT NULL DEFAULT 'other'"),
    ("findings", "score", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "severity", "TEXT NOT NULL DEFAULT 'info'"),
    ("findings", "category_hint", "TEXT"),
    ("findings", "meta_json", "TEXT"),
    ("findings", "notes", "TEXT"),
    ("findings", "alerted_at", "TEXT"),
    ("jobs", "adhoc_json", "TEXT"),
    ("jobs", "label", "TEXT"),
    ("sources", "last_probe_json", "TEXT"),
]

POST_MIGRATION_INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_findings_ws_score ON findings(workspace_id, score)",
]


def _columns(conn, table):
    return {row["name"] for row in conn.execute("PRAGMA table_info(%s)" % table).fetchall()}


def init_db():
    _config.ensure_dirs()
    with connection() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        for statement in SCHEMA:
            conn.execute(statement)
        for table, column, decl in MIGRATIONS:
            if column not in _columns(conn, table):
                conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, decl))
        for statement in POST_MIGRATION_INDEXES:
            conn.execute(statement)
    seed_sources()
    for path in (_config.db_path, _config.db_path + "-wal", _config.db_path + "-shm"):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def seed_sources():
    """Insert any built-in or preset source row that does not exist yet. Existing
    rows (and the operator's enable/disable and config choices) are never touched."""
    from sources.registry import seed_rows
    with connection() as conn:
        for name, kind, enabled, cfg in seed_rows():
            if conn.execute("SELECT 1 FROM sources WHERE name = ?", (name,)).fetchone():
                continue
            conn.execute(
                "INSERT INTO sources (name, kind, enabled, config_json, auth_blob, created_at) "
                "VALUES (?, ?, ?, ?, NULL, ?)",
                (name, kind, 1 if enabled else 0, json.dumps(cfg), _now()))


# users

def create_user(username, password_hash, role):
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, active, created_at) "
            "VALUES (?, ?, ?, 1, ?)",
            (username, password_hash, role, _now()),
        )
        return cur.lastrowid


def get_user_by_username(username):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM users WHERE username = ?", (username,)))


def get_user(user_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)))


def list_users():
    with connection() as conn:
        return _rows(conn.execute("SELECT * FROM users ORDER BY username"))


def count_users():
    with connection() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]


def set_user_password(user_id, password_hash):
    with connection() as conn:
        conn.execute("UPDATE users SET password_hash = ?, active = 1 WHERE id = ?",
                     (password_hash, user_id))


def delete_user(user_id):
    # memberships cascade; workspaces, jobs and findings keep their history
    with connection() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


def delete_all_users():
    with connection() as conn:
        return conn.execute("DELETE FROM users").rowcount


def set_user_active(user_id, active):
    with connection() as conn:
        conn.execute("UPDATE users SET active = ? WHERE id = ?", (1 if active else 0, user_id))


# workspaces

def create_workspace(name, client, created_by):
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO workspaces (name, client, created_at, created_by) VALUES (?, ?, ?, ?)",
            (name, client, _now(), created_by),
        )
        return cur.lastrowid


def get_workspace(workspace_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM workspaces WHERE id = ?", (workspace_id,)))


def delete_findings_for_workspace(workspace_id):
    with connection() as conn:
        cur = conn.execute("DELETE FROM findings WHERE workspace_id = ?", (workspace_id,))
        return cur.rowcount


def delete_workspace(workspace_id):
    # ON DELETE CASCADE removes the workspace's watch terms, schedules, jobs, and
    # findings (and, in turn, finding_matches, finding_sources, and analyses).
    with connection() as conn:
        conn.execute("DELETE FROM workspaces WHERE id = ?", (workspace_id,))


def get_workspace_by_name(name):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM workspaces WHERE name = ?", (name,)))


def list_workspaces():
    with connection() as conn:
        return _rows(conn.execute("SELECT * FROM workspaces ORDER BY name"))


def list_workspaces_for_user(user_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT w.* FROM workspaces w "
            "JOIN user_workspaces uw ON uw.workspace_id = w.id "
            "WHERE uw.user_id = ? ORDER BY w.name",
            (user_id,),
        ))


def add_membership(user_id, workspace_id):
    with connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO user_workspaces (user_id, workspace_id) VALUES (?, ?)",
            (user_id, workspace_id),
        )


def remove_membership(user_id, workspace_id):
    with connection() as conn:
        conn.execute(
            "DELETE FROM user_workspaces WHERE user_id = ? AND workspace_id = ?",
            (user_id, workspace_id),
        )


def user_has_workspace(user_id, workspace_id):
    with connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM user_workspaces WHERE user_id = ? AND workspace_id = ?",
            (user_id, workspace_id),
        ).fetchone()
        return row is not None


def list_memberships(workspace_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT u.id, u.username, u.role FROM users u "
            "JOIN user_workspaces uw ON uw.user_id = u.id "
            "WHERE uw.workspace_id = ? ORDER BY u.username",
            (workspace_id,),
        ))


# sources

def list_sources():
    with connection() as conn:
        return _rows(conn.execute("SELECT * FROM sources ORDER BY name"))


def list_enabled_sources():
    with connection() as conn:
        return _rows(conn.execute("SELECT * FROM sources WHERE enabled = 1 ORDER BY name"))


def get_source(source_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,)))


def set_source_enabled(source_id, enabled):
    with connection() as conn:
        conn.execute("UPDATE sources SET enabled = ? WHERE id = ?", (1 if enabled else 0, source_id))


def update_source_config(source_id, config_dict):
    with connection() as conn:
        conn.execute(
            "UPDATE sources SET config_json = ? WHERE id = ?",
            (json.dumps(config_dict), source_id),
        )


# watch terms

def create_watch_term(workspace_id, term, term_type):
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO watch_terms (workspace_id, term, term_type, enabled, created_at) "
            "VALUES (?, ?, ?, 1, ?)",
            (workspace_id, term, term_type, _now()),
        )
        return cur.lastrowid


def list_watch_terms(workspace_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT * FROM watch_terms WHERE workspace_id = ? ORDER BY id", (workspace_id,)))


def get_watch_term(term_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM watch_terms WHERE id = ?", (term_id,)))


def update_watch_term(term_id, term, term_type):
    with connection() as conn:
        conn.execute(
            "UPDATE watch_terms SET term = ?, term_type = ? WHERE id = ?",
            (term, term_type, term_id),
        )


def list_enabled_watch_terms(workspace_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT * FROM watch_terms WHERE workspace_id = ? AND enabled = 1 ORDER BY id",
            (workspace_id,)))


def set_watch_term_enabled(term_id, enabled):
    with connection() as conn:
        conn.execute(
            "UPDATE watch_terms SET enabled = ? WHERE id = ?", (1 if enabled else 0, term_id))


def delete_watch_term(term_id):
    with connection() as conn:
        conn.execute("DELETE FROM watch_terms WHERE id = ?", (term_id,))


# jobs

def create_job(workspace_id, trigger, source_subset, created_by, adhoc=None, label=None):
    subset = json.dumps(source_subset) if source_subset else None
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO jobs (workspace_id, status, trigger, source_subset, created_at, "
            "created_by, adhoc_json, label) VALUES (?, 'queued', ?, ?, ?, ?, ?, ?)",
            (workspace_id, trigger, subset, _now(), created_by,
             json.dumps(adhoc) if adhoc else None, label),
        )
        return cur.lastrowid


def set_job_progress(job_id, stats):
    with connection() as conn:
        conn.execute("UPDATE jobs SET stats_json = ? WHERE id = ?", (json.dumps(stats), job_id))


def fail_stale_jobs():
    """Jobs left queued/running by a previous process can never finish; close them."""
    with connection() as conn:
        for table in ("jobs", "analyses"):
            conn.execute(
                "UPDATE %s SET status = 'failed', finished_at = ?, "
                "error = 'interrupted by service restart' "
                "WHERE status IN ('queued', 'running')" % table, (_now(),))


def mark_job_running(job_id):
    with connection() as conn:
        conn.execute(
            "UPDATE jobs SET status = 'running', started_at = ? WHERE id = ?", (_now(), job_id))


def mark_job_finished(job_id, status, stats, error):
    with connection() as conn:
        conn.execute(
            "UPDATE jobs SET status = ?, finished_at = ?, stats_json = ?, error = ? WHERE id = ?",
            (status, _now(), json.dumps(stats) if stats else None, error, job_id),
        )


def get_job(job_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)))


def list_jobs(workspace_id, limit=25):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT * FROM jobs WHERE workspace_id = ? ORDER BY id DESC LIMIT ?",
            (workspace_id, limit)))


def list_recent_jobs(limit=25):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT j.*, w.name AS workspace_name FROM jobs j "
            "JOIN workspaces w ON w.id = j.workspace_id ORDER BY j.id DESC LIMIT ?", (limit,)))


def _placeholders(values):
    return ",".join("?" * len(values))


def count_running():
    with connection() as conn:
        jobs = conn.execute("SELECT COUNT(*) AS c FROM jobs WHERE status = 'running'").fetchone()["c"]
        analyses = conn.execute(
            "SELECT COUNT(*) AS c FROM analyses WHERE status = 'running'").fetchone()["c"]
        return jobs + analyses


def list_recent_jobs_for_workspaces(workspace_ids, limit=15):
    if not workspace_ids:
        return []
    query = (
        "SELECT j.*, w.name AS workspace_name FROM jobs j "
        "JOIN workspaces w ON w.id = j.workspace_id "
        "WHERE j.workspace_id IN (%s) ORDER BY j.id DESC LIMIT ?" % _placeholders(workspace_ids))
    with connection() as conn:
        return _rows(conn.execute(query, list(workspace_ids) + [limit]))


def findings_status_counts(workspace_ids):
    if not workspace_ids:
        return {}
    query = ("SELECT status, COUNT(*) AS c FROM findings WHERE workspace_id IN (%s) "
             "GROUP BY status" % _placeholders(workspace_ids))
    with connection() as conn:
        return {r["status"]: r["c"] for r in _rows(conn.execute(query, list(workspace_ids)))}


def findings_source_counts(workspace_ids):
    if not workspace_ids:
        return []
    query = ("SELECT source, COUNT(*) AS c FROM findings WHERE workspace_id IN (%s) "
             "GROUP BY source ORDER BY c DESC" % _placeholders(workspace_ids))
    with connection() as conn:
        return _rows(conn.execute(query, list(workspace_ids)))


def jobs_per_day(workspace_ids, days=7):
    if not workspace_ids:
        return []
    query = ("SELECT substr(created_at, 1, 10) AS day, COUNT(*) AS c FROM jobs "
             "WHERE workspace_id IN (%s) GROUP BY day ORDER BY day DESC LIMIT ?"
             % _placeholders(workspace_ids))
    with connection() as conn:
        return _rows(conn.execute(query, list(workspace_ids) + [days]))


# schedules

def create_schedule(workspace_id, name, kind, interval_seconds, cron, source_subset, created_by):
    subset = json.dumps(source_subset) if source_subset else None
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO schedules (workspace_id, name, kind, interval_seconds, cron, "
            "source_subset, enabled, created_at, created_by) "
            "VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
            (workspace_id, name, kind, interval_seconds, cron, subset, _now(), created_by),
        )
        return cur.lastrowid


def get_schedule(schedule_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)))


def list_schedules(workspace_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT * FROM schedules WHERE workspace_id = ? ORDER BY id", (workspace_id,)))


def list_enabled_schedules():
    with connection() as conn:
        return _rows(conn.execute("SELECT * FROM schedules WHERE enabled = 1 ORDER BY id"))


def set_schedule_enabled(schedule_id, enabled):
    with connection() as conn:
        conn.execute(
            "UPDATE schedules SET enabled = ? WHERE id = ?", (1 if enabled else 0, schedule_id))


def delete_schedule(schedule_id):
    with connection() as conn:
        conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))


def mark_schedule_run(schedule_id):
    with connection() as conn:
        conn.execute(
            "UPDATE schedules SET last_run_at = ? WHERE id = ?", (_now(), schedule_id))


# findings

def _normalize_url(url):
    # Collapse cosmetic differences so the same onion result dedups across engines:
    # drop scheme, lowercase, strip a trailing slash. Distinct paths stay distinct.
    u = (url or "").strip().lower()
    for scheme in ("http://", "https://"):
        if u.startswith(scheme):
            u = u[len(scheme):]
            break
    return u.rstrip("/")


def _finding_key(url):
    return hashlib.sha256(_normalize_url(url).encode("utf-8", "replace")).hexdigest()


def upsert_finding(workspace_id, job_id, hit, snippet_max):
    # Sources run in parallel, so two engines can return the same URL at the same
    # moment: insert-or-ignore on the (workspace, url key) constraint decides who
    # created it, atomically, instead of a racy select-then-insert.
    snippet = (hit["snippet"] or "")[:snippet_max]
    key = _finding_key(hit["url"])
    now = _now()
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO findings (workspace_id, job_id, source, url, title, snippet, "
            "content_hash, status, first_seen, last_seen, category_hint, meta_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?) "
            "ON CONFLICT(workspace_id, content_hash) DO NOTHING",
            (workspace_id, job_id, hit["source"], hit["url"], hit["title"], snippet,
             key, now, now, hit.get("category_hint") or None,
             json.dumps(hit.get("meta") or {}) if hit.get("meta") else None),
        )
        if cur.rowcount == 1:
            return cur.lastrowid, True
        finding_id = conn.execute(
            "SELECT id FROM findings WHERE workspace_id = ? AND content_hash = ?",
            (workspace_id, key)).fetchone()["id"]
        conn.execute(
            "UPDATE findings SET last_seen = ?, job_id = ?, "
            "category_hint = COALESCE(category_hint, ?) WHERE id = ?",
            (now, job_id, hit.get("category_hint") or None, finding_id),
        )
        return finding_id, False


def record_finding_source(finding_id, source, query):
    # Provenance: which engine surfaced this finding, and via which query. One row
    # per engine; repeat sightings refresh last_seen. This is not a content match.
    now = _now()
    with connection() as conn:
        conn.execute(
            "INSERT INTO finding_sources (finding_id, source, query, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(finding_id, source) DO UPDATE SET last_seen = excluded.last_seen",
            (finding_id, source, (query or "")[:200], now, now),
        )


def list_finding_sources(finding_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT source, query, first_seen, last_seen FROM finding_sources "
            "WHERE finding_id = ? ORDER BY first_seen", (finding_id,)))


def finding_sources_map(finding_ids):
    # {finding_id: [source, ...]} for a set of findings, for the list-view badge.
    ids = list(finding_ids)
    if not ids:
        return {}
    placeholders = ",".join("?" * len(ids))
    out = {}
    with connection() as conn:
        rows = conn.execute(
            "SELECT finding_id, source FROM finding_sources "
            "WHERE finding_id IN (%s) ORDER BY source" % placeholders, ids).fetchall()
    for r in rows:
        out.setdefault(r["finding_id"], []).append(r["source"])
    return out


def add_finding_match(finding_id, term_id, term_type, matched_value):
    """Record a match; returns True when it is new for this finding."""
    with connection() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO finding_matches (finding_id, term_id, term_type, "
            "matched_value, created_at) VALUES (?, ?, ?, ?, ?)",
            (finding_id, term_id, term_type, matched_value, _now()),
        )
        return cur.rowcount == 1


SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _finding_filters(workspace_id, status=None, matched=False, severity=None,
                     category=None, text=None):
    where = ["workspace_id = ?"]
    params = [workspace_id]
    # "open" (the console default) hides dismissed findings; "all" shows every one.
    if status == "open":
        where.append("status != 'dismissed'")
    elif status and status != "all":
        where.append("status = ?")
        params.append(status)
    if matched:
        where.append("EXISTS (SELECT 1 FROM finding_matches m WHERE m.finding_id = findings.id)")
    if severity in SEVERITY_ORDER:
        allowed = SEVERITY_ORDER[:SEVERITY_ORDER.index(severity) + 1]
        where.append("severity IN (%s)" % _placeholders(allowed))
        params.extend(allowed)
    if category:
        where.append("category = ?")
        params.append(category)
    if text:
        where.append("(title LIKE ? OR snippet LIKE ? OR url LIKE ? OR notes LIKE ?)")
        like = "%" + text + "%"
        params.extend([like, like, like, like])
    return " AND ".join(where), params


SORTS = {
    "score": "score DESC, last_seen DESC",
    "recent": "last_seen DESC",
    "first": "first_seen DESC",
}


def list_findings(workspace_id, status=None, limit=200, offset=0, matched=False,
                  severity=None, category=None, text=None, sort="score"):
    where, params = _finding_filters(workspace_id, status, matched, severity, category, text)
    query = "SELECT * FROM findings WHERE %s ORDER BY %s LIMIT ? OFFSET ?" % (
        where, SORTS.get(sort, SORTS["score"]))
    with connection() as conn:
        return _rows(conn.execute(query, params + [limit, offset]))


def count_findings(workspace_id, status=None, matched=False, severity=None,
                   category=None, text=None):
    where, params = _finding_filters(workspace_id, status, matched, severity, category, text)
    with connection() as conn:
        return conn.execute("SELECT COUNT(*) AS c FROM findings WHERE %s" % where,
                            params).fetchone()["c"]


def get_finding(finding_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)))


def list_matches_for_finding(finding_id):
    # term_value is the watch term's own value: blank for an extract-all term,
    # which intel weighs lower than a match on a client-specific value.
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT m.*, t.term AS term_value FROM finding_matches m "
            "LEFT JOIN watch_terms t ON t.id = m.term_id "
            "WHERE m.finding_id = ? ORDER BY m.id", (finding_id,)))


def set_finding_status(finding_id, status):
    with connection() as conn:
        conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))


def count_findings_by_status(workspace_id):
    with connection() as conn:
        rows = _rows(conn.execute(
            "SELECT status, COUNT(*) AS c FROM findings WHERE workspace_id = ? GROUP BY status",
            (workspace_id,)))
        return {row["status"]: row["c"] for row in rows}


# analyses

def create_analysis(finding_id, workspace_id, root_url, created_by):
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO analyses (finding_id, workspace_id, status, root_url, created_at, created_by) "
            "VALUES (?, ?, 'queued', ?, ?, ?)",
            (finding_id, workspace_id, root_url, _now(), created_by),
        )
        return cur.lastrowid


def get_analysis(analysis_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)))


def mark_analysis_running(analysis_id):
    with connection() as conn:
        conn.execute(
            "UPDATE analyses SET status = 'running', started_at = ? WHERE id = ?",
            (_now(), analysis_id))


def mark_analysis_finished(analysis_id, status, stats, error):
    with connection() as conn:
        conn.execute(
            "UPDATE analyses SET status = ?, finished_at = ?, stats_json = ?, error = ? WHERE id = ?",
            (status, _now(), json.dumps(stats) if stats else None, error, analysis_id),
        )


def add_analysis_page(analysis_id, url, title, text, links):
    with connection() as conn:
        conn.execute(
            "INSERT INTO analysis_pages (analysis_id, url, title, text, links_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (analysis_id, url, title, text, json.dumps(links), _now()),
        )


def list_analysis_pages(analysis_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT * FROM analysis_pages WHERE analysis_id = ? ORDER BY id", (analysis_id,)))


def list_analyses_for_finding(finding_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT * FROM analyses WHERE finding_id = ? ORDER BY id DESC", (finding_id,)))


# settings

def get_settings():
    with connection() as conn:
        return {row["key"]: row["value"]
                for row in _rows(conn.execute("SELECT key, value FROM settings"))}


def set_setting(key, value):
    with connection() as conn:
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (key, value, _now()),
        )


def delete_setting(key):
    with connection() as conn:
        conn.execute("DELETE FROM settings WHERE key = ?", (key,))


# sources (instances, secrets, probes)

def get_source_by_name(name):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM sources WHERE name = ?", (name,)))


def create_source(name, kind, enabled, config_dict):
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO sources (name, kind, enabled, config_json, auth_blob, created_at) "
            "VALUES (?, ?, ?, ?, NULL, ?)",
            (name, kind, 1 if enabled else 0, json.dumps(config_dict), _now()))
        return cur.lastrowid


def delete_source(source_id):
    with connection() as conn:
        conn.execute("DELETE FROM sources WHERE id = ?", (source_id,))


def update_source_secrets(source_id, secrets_dict):
    with connection() as conn:
        conn.execute("UPDATE sources SET auth_blob = ? WHERE id = ?",
                     (json.dumps(secrets_dict) if secrets_dict else None, source_id))


def set_source_probe(source_id, result):
    with connection() as conn:
        conn.execute("UPDATE sources SET last_probe_json = ? WHERE id = ?",
                     (json.dumps(result), source_id))


# job results

def link_job_finding(job_id, finding_id, source, query, is_new):
    with connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO job_findings (job_id, finding_id, source, query, is_new, "
            "created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (job_id, finding_id, source, (query or "")[:200], 1 if is_new else 0, _now()))


def list_job_findings(job_id, limit=500):
    with connection() as conn:
        rows = _rows(conn.execute(
            "SELECT f.*, GROUP_CONCAT(DISTINCT jf.source) AS job_sources, "
            "MAX(jf.is_new) AS job_new, "
            "(SELECT COUNT(*) FROM finding_matches m WHERE m.finding_id = f.id) AS match_count "
            "FROM job_findings jf JOIN findings f ON f.id = jf.finding_id "
            "WHERE jf.job_id = ? GROUP BY f.id ORDER BY f.score DESC, f.id DESC LIMIT ?",
            (job_id, limit)))
    return rows


# finding intel and analyst fields

def update_finding_intel(finding_id, category, score, severity):
    with connection() as conn:
        conn.execute("UPDATE findings SET category = ?, score = ?, severity = ? WHERE id = ?",
                     (category, score, severity, finding_id))


def set_finding_notes(finding_id, notes):
    with connection() as conn:
        conn.execute("UPDATE findings SET notes = ? WHERE id = ?", (notes, finding_id))


def mark_finding_alerted(finding_id):
    with connection() as conn:
        conn.execute("UPDATE findings SET alerted_at = ? WHERE id = ?", (_now(), finding_id))


def match_count_map(finding_ids):
    ids = list(finding_ids)
    if not ids:
        return {}
    with connection() as conn:
        rows = conn.execute(
            "SELECT finding_id, COUNT(*) AS c FROM finding_matches WHERE finding_id IN (%s) "
            "GROUP BY finding_id" % _placeholders(ids), ids).fetchall()
    return {r["finding_id"]: r["c"] for r in rows}


def count_findings_by(workspace_ids, column):
    if column not in ("severity", "category", "status"):
        raise ValueError(column)
    ids = list(workspace_ids)
    if not ids:
        return {}
    with connection() as conn:
        rows = conn.execute(
            "SELECT %s AS k, COUNT(*) AS c FROM findings WHERE workspace_id IN (%s) "
            "AND status != 'dismissed' GROUP BY %s" % (column, _placeholders(ids), column),
            ids).fetchall()
    return {r["k"]: r["c"] for r in rows}


def top_findings(workspace_ids, limit=10):
    ids = list(workspace_ids)
    if not ids:
        return []
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT f.*, w.name AS workspace_name FROM findings f "
            "JOIN workspaces w ON w.id = f.workspace_id "
            "WHERE f.workspace_id IN (%s) AND f.status != 'dismissed' AND f.score > 0 "
            "ORDER BY f.score DESC, f.last_seen DESC LIMIT ?" % _placeholders(ids),
            ids + [limit]))


def list_findings_for_export(workspace_id, include_dismissed=False):
    query = "SELECT * FROM findings WHERE workspace_id = ?"
    if not include_dismissed:
        query += " AND status != 'dismissed'"
    query += " ORDER BY score DESC, last_seen DESC"
    with connection() as conn:
        findings = _rows(conn.execute(query, (workspace_id,)))
        if not findings:
            return []
        ids = [f["id"] for f in findings]
        marks = _rows(conn.execute(
            "SELECT m.finding_id, m.term_type, m.matched_value, t.term AS term_value "
            "FROM finding_matches m LEFT JOIN watch_terms t ON t.id = m.term_id "
            "WHERE m.finding_id IN (%s) ORDER BY m.id" % _placeholders(ids), ids))
        srcs = _rows(conn.execute(
            "SELECT finding_id, source, query FROM finding_sources WHERE finding_id IN (%s) "
            "ORDER BY first_seen" % _placeholders(ids), ids))
    by_m, by_s = {}, {}
    for m in marks:
        by_m.setdefault(m["finding_id"], []).append(m)
    for r in srcs:
        by_s.setdefault(r["finding_id"], []).append(r)
    for f in findings:
        f["matches"] = by_m.get(f["id"], [])
        f["sources"] = by_s.get(f["id"], [])
    return findings


def find_watch_term(workspace_id, term, term_type):
    with connection() as conn:
        return _row(conn.execute(
            "SELECT * FROM watch_terms WHERE workspace_id = ? AND lower(term) = lower(?) "
            "AND term_type = ?", (workspace_id, term, term_type)))


def workspace_term_counts():
    with connection() as conn:
        rows = conn.execute(
            "SELECT workspace_id, COUNT(*) AS c FROM watch_terms WHERE enabled = 1 "
            "GROUP BY workspace_id").fetchall()
    return {r["workspace_id"]: r["c"] for r in rows}


def workspace_open_counts():
    with connection() as conn:
        rows = conn.execute(
            "SELECT workspace_id, COUNT(*) AS c, "
            "SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) AS hot "
            "FROM findings WHERE status = 'new' GROUP BY workspace_id").fetchall()
    return {r["workspace_id"]: {"new": r["c"], "hot": r["hot"] or 0} for r in rows}


def list_unscored_finding_ids():
    with connection() as conn:
        return [r["id"] for r in conn.execute(
            "SELECT id FROM findings WHERE score = 0 AND category = 'other' "
            "AND severity = 'info'").fetchall()]


# match maintenance

def list_all_matches():
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT m.id, m.finding_id, m.term_id, m.term_type, m.matched_value, "
            "t.term AS term_value FROM finding_matches m "
            "LEFT JOIN watch_terms t ON t.id = m.term_id"))


def delete_match(match_id):
    with connection() as conn:
        conn.execute("DELETE FROM finding_matches WHERE id = ?", (match_id,))


def delete_term_matches_for_finding(finding_id):
    """Drop a finding's matches from stored watch terms (hunt matches stay)."""
    with connection() as conn:
        conn.execute("DELETE FROM finding_matches WHERE finding_id = ? AND term_id IS NOT NULL",
                     (finding_id,))


# evidence

def add_evidence(row):
    cols = ("finding_id", "workspace_id", "captured_at", "trigger", "url", "http_status", "dir",
            "raw_sha256", "text_sha256", "png_sha256", "has_screenshot", "screenshot_note",
            "presence_json", "error")
    with connection() as conn:
        cur = conn.execute(
            "INSERT INTO evidence (%s) VALUES (%s)" % (", ".join(cols), _placeholders(cols)),
            [row.get(c) for c in cols])
        return cur.lastrowid


def get_evidence(evidence_id):
    with connection() as conn:
        return _row(conn.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)))


def list_evidence(finding_id):
    with connection() as conn:
        return _rows(conn.execute(
            "SELECT * FROM evidence WHERE finding_id = ? ORDER BY id DESC", (finding_id,)))


def latest_evidence_map(finding_ids):
    ids = list(finding_ids)
    if not ids:
        return {}
    with connection() as conn:
        rows = _rows(conn.execute(
            "SELECT e.* FROM evidence e JOIN (SELECT finding_id, MAX(id) AS mid FROM evidence "
            "WHERE finding_id IN (%s) GROUP BY finding_id) x ON e.id = x.mid" % _placeholders(ids),
            ids))
    return {r["finding_id"]: r for r in rows}
