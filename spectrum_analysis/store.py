#!/usr/bin/env python3
# =============================================================================
# Location: store.py
#
# Author: Keith Pachulski
# Company: Red Cell Security LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License: MIT License
#
#   Permission is hereby granted, free of charge, to any person obtaining a
#   copy of this software and associated documentation files (the "Software"),
#   to deal in the Software without restriction, including without limitation
#   the rights to use, copy, modify, merge, publish, distribute, sublicense,
#   and/or sell copies of the Software, and to permit persons to whom the
#   Software is furnished to do so, subject to the following conditions:
#
#   The above copyright notice and this permission notice shall be included in
#   all copies or substantial portions of the Software.
#
#   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
#   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
#   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
#   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
#   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
#   FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
#   DEALINGS IN THE SOFTWARE.
#
# Purpose:
#   Persists engagement sessions, every detection, and operator saved markers to
#   SQLite.
#
#   One engagement is one session and every marker is bound to one, which keeps
#   observations from separate engagements apart and becomes the tenant boundary if
#   this moves to a server grade database. A marker records the detector's
#   measurement rather than the pixel that was clicked, along with the antenna in
#   use, without which a level reading is uninterpretable later. WAL is enabled so
#   a reader never blocks the sweep thread.
#
# DISCLAIMER:
#   This software is provided for lawful, authorized use only. The author and Red
#   Cell Security LLC accept no liability for any use of this software.
# =============================================================================

"""SQLite persistence for engagement sessions, detections, and saved markers."""

import json
import os
import sqlite3
import threading
import time
from typing import Dict, List, Optional

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_info (
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    preset_key  TEXT,
    band_plan   TEXT,
    gain        TEXT,
    started_at  REAL    NOT NULL,
    ended_at    REAL,
    ppm_correction REAL DEFAULT 0.0,
    notes       TEXT    DEFAULT ''
);

CREATE TABLE IF NOT EXISTS markers (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      INTEGER NOT NULL,
    label           TEXT    NOT NULL,
    center_hz       REAL    NOT NULL,
    occupied_bw_hz  REAL,
    peak_dbfs       REAL,
    floor_dbfs      REAL,
    snr_db          REAL,
    first_seen      REAL,
    last_seen       REAL,
    duration_s      REAL,
    frame_count     INTEGER,
    classification  TEXT,
    band_name       TEXT,
    antenna_note    TEXT    DEFAULT '',
    notes           TEXT    DEFAULT '',
    created_at      REAL    NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      INTEGER NOT NULL,
    center_hz       REAL    NOT NULL,
    occupied_bw_hz  REAL,
    peak_dbfs       REAL,
    floor_dbfs      REAL,
    snr_db          REAL,
    first_seen      REAL,
    last_seen       REAL,
    duration_s      REAL,
    frame_count     INTEGER,
    classification  TEXT,
    band_name       TEXT,
    channel         TEXT    DEFAULT '',
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS flags (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT    NOT NULL,
    center_hz   REAL    NOT NULL,
    channel     TEXT    DEFAULT '',
    label       TEXT    DEFAULT '',
    created_at  REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS clips (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  INTEGER NOT NULL,
    marker_id   INTEGER,
    path        TEXT    NOT NULL,
    created_at  REAL    NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS screenshots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  INTEGER NOT NULL,
    marker_id   INTEGER,
    caption     TEXT    DEFAULT '',
    created_at  REAL    NOT NULL,
    png         BLOB    NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    FOREIGN KEY (marker_id)  REFERENCES markers(id)  ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_markers_session ON markers(session_id);
CREATE INDEX IF NOT EXISTS idx_markers_center  ON markers(session_id, center_hz);
CREATE INDEX IF NOT EXISTS idx_events_session  ON events(session_id, first_seen);
"""

# Columns added after version 1. Each is applied only where absent, so the same
# pass upgrades a version 1 database and is a no-op on a new one. Adding a column
# in a later version means adding a line here and nothing else.
ADDED_COLUMNS = (
    ("sessions", "country", "TEXT DEFAULT ''"),
    ("sessions", "site", "TEXT DEFAULT ''"),
    ("sessions", "operator", "TEXT DEFAULT ''"),
    ("sessions", "antenna", "TEXT DEFAULT ''"),
    ("sessions", "latitude", "REAL"),
    ("sessions", "longitude", "REAL"),
    ("markers", "channel", "TEXT DEFAULT ''"),
    ("markers", "latitude", "REAL"),
    ("markers", "longitude", "REAL"),
    ("events", "latitude", "REAL"),
    ("events", "longitude", "REAL"),
    ("sessions", "baseline_id", "INTEGER"),
)

# Session fields the operator may edit after the session is open.
SESSION_FIELDS = ("name", "preset_key", "country", "site", "operator", "antenna",
                  "latitude", "longitude", "notes", "baseline_id")

# Uncommitted detections allowed to accumulate before a commit is forced. A busy
# band closes events many times a second and a commit per event would put a disk
# sync in the path of the interface thread.
EVENT_COMMIT_BATCH = 25


class Store:
    """Thread safe SQLite store for sessions, detections, and markers.

    A single connection is shared behind a lock rather than opening one per
    thread. Writes are rare compared to the sweep, so lock contention is not a
    concern, and a single connection avoids the write lock conflicts that several
    concurrent writers would otherwise hit.

    Every timestamp is stored as seconds since the epoch, which is UTC by
    definition. Conversion to local time happens only at display.
    """

    def __init__(self, path: str = "spectrum.db"):
        self.path = path
        directory = os.path.dirname(os.path.abspath(path))
        if directory and not os.path.isdir(directory):
            os.makedirs(directory, exist_ok=True)

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._pending_events = 0
        self._configure()
        self._migrate()
        self.session_id: Optional[int] = None

    def _configure(self) -> None:
        """Apply pragmas. WAL keeps readers from blocking the writing thread."""
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            # NORMAL rather than FULL. Under WAL this still survives an
            # application crash, only losing durability against an OS level
            # crash, and it avoids an fsync on every marker write.
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.commit()

    def _migrate(self) -> None:
        """Create the schema, add any columns a newer version introduced."""
        with self._lock:
            self._conn.executescript(SCHEMA)
            for table, column, declaration in ADDED_COLUMNS:
                present = {row["name"] for row in
                           self._conn.execute("PRAGMA table_info({0})".format(table))}
                if column not in present:
                    self._conn.execute("ALTER TABLE {0} ADD COLUMN {1} {2}".format(
                        table, column, declaration))
            row = self._conn.execute("SELECT version FROM schema_info").fetchone()
            if row is None:
                self._conn.execute("INSERT INTO schema_info (version) VALUES (?)",
                                   (SCHEMA_VERSION,))
            elif row["version"] < SCHEMA_VERSION:
                self._conn.execute("UPDATE schema_info SET version = ?", (SCHEMA_VERSION,))
            self._conn.commit()

    def close(self) -> None:
        """Close the connection, ending any open session first."""
        if self.session_id is not None:
            self.end_session()
        with self._lock:
            self._conn.commit()
            self._conn.close()

    def start_session(
        self,
        name: str,
        preset_key: Optional[str] = None,
        band_plan: Optional[List[Dict]] = None,
        gain: Optional[Dict] = None,
        notes: str = "",
        meta: Optional[Dict] = None,
    ) -> int:
        """Open a new session and make it the active one for all writes."""
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO sessions (name, preset_key, band_plan, gain, started_at, notes) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    name,
                    preset_key,
                    json.dumps(band_plan) if band_plan else None,
                    json.dumps(gain) if gain else None,
                    time.time(),
                    notes,
                ),
            )
            self._conn.commit()
            self.session_id = int(cursor.lastrowid)
        if meta:
            self.update_session(meta)
        return self.session_id

    def resume_session(self, session_id: int) -> bool:
        """Make an earlier session the active one, so new records join it.

        The session being left is stamped closed. The one being resumed has its
        end stamp cleared, since it is open again. Returns False when the id does
        not exist, leaving the current session active.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM sessions WHERE id = ?", (int(session_id),)).fetchone()
        if row is None:
            return False
        if self.session_id is not None and self.session_id != int(session_id):
            self.end_session()
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET ended_at = NULL WHERE id = ?", (int(session_id),))
            self._conn.commit()
        self.session_id = int(session_id)
        return True

    def end_session(self) -> None:
        """Stamp the active session closed."""
        if self.session_id is None:
            return
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET ended_at = ? WHERE id = ?",
                (time.time(), self.session_id),
            )
            self._conn.commit()
            self._pending_events = 0
        self.session_id = None

    def get_session(self, session_id: Optional[int] = None) -> Dict:
        """One session row as a dict, the active one by default."""
        target = session_id if session_id is not None else self.session_id
        if target is None:
            return {}
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sessions WHERE id = ?", (int(target),)).fetchone()
        return dict(row) if row is not None else {}

    def update_session(self, fields: Dict) -> None:
        """Edit operator supplied session fields. Unknown keys are ignored."""
        if self.session_id is None:
            return
        chosen = {k: v for k, v in fields.items() if k in SESSION_FIELDS}
        if not chosen:
            return
        assignments = ", ".join("{0} = ?".format(k) for k in chosen)
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET {0} WHERE id = ?".format(assignments),
                list(chosen.values()) + [self.session_id],
            )
            self._conn.commit()

    def set_ppm_correction(self, ppm: float) -> None:
        """Record the frequency correction derived for this session.

        The HackRF crystal is not temperature compensated and drifts most during
        the first minutes after power on. Storing the correction with the session
        rather than globally means markers taken in one session can be reconciled
        later without assuming the same offset applied to another.
        """
        if self.session_id is None:
            return
        with self._lock:
            self._conn.execute(
                "UPDATE sessions SET ppm_correction = ? WHERE id = ?",
                (float(ppm), self.session_id),
            )
            self._conn.commit()

    def save_event(self, event: Dict) -> None:
        """Record one finished detection.

        This is what makes an unattended sweep leave a record. The averaged
        center is stored where the detector supplied one, since a single visit's
        centroid moves with the modulation.
        """
        if self.session_id is None:
            return
        with self._lock:
            self._conn.execute(
                "INSERT INTO events ("
                "session_id, center_hz, occupied_bw_hz, peak_dbfs, floor_dbfs, snr_db, "
                "first_seen, last_seen, duration_s, frame_count, classification, "
                "band_name, channel, latitude, longitude) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.session_id,
                    float(event.get("center_mean_hz") or event.get("center_hz", 0.0)),
                    event.get("occupied_bw_hz"),
                    event.get("peak_dbfs"),
                    event.get("floor_dbfs"),
                    event.get("snr_db"),
                    event.get("first_seen"),
                    event.get("last_seen"),
                    event.get("duration_s"),
                    event.get("frame_count"),
                    event.get("classification"),
                    event.get("band_name"),
                    event.get("channel", ""),
                    event.get("latitude"),
                    event.get("longitude"),
                ),
            )
            self._pending_events += 1
            if self._pending_events >= EVENT_COMMIT_BATCH:
                self._conn.commit()
                self._pending_events = 0

    def flush(self) -> None:
        """Commit any detections still waiting on the batch threshold."""
        if not self._pending_events:
            return
        with self._lock:
            self._conn.commit()
            self._pending_events = 0

    def list_events(self, session_id: Optional[int] = None) -> List[Dict]:
        """Every recorded detection for a session, oldest first."""
        target = session_id if session_id is not None else self.session_id
        if target is None:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE session_id = ? ORDER BY first_seen ASC",
                (int(target),),
            ).fetchall()
        return [dict(row) for row in rows]

    def delete_events(self, channel: str, center_hz: float, tolerance_hz: float,
                      session_id: Optional[int] = None) -> int:
        """Remove the detections behind one activity row. Returns how many.

        Matched the way the activity summary groups them, by channel name where
        there is one and otherwise by proximity in frequency, so that deleting a
        row removes exactly what the row was built from.
        """
        target = session_id if session_id is not None else self.session_id
        if target is None:
            return 0
        with self._lock:
            if channel:
                cursor = self._conn.execute(
                    "DELETE FROM events WHERE session_id = ? AND channel = ?",
                    (int(target), channel))
            else:
                cursor = self._conn.execute(
                    "DELETE FROM events WHERE session_id = ? AND IFNULL(channel, '') = '' "
                    "AND ABS(center_hz - ?) <= ?",
                    (int(target), float(center_hz), float(tolerance_hz)))
            self._conn.commit()
            self._pending_events = 0
            return int(cursor.rowcount)

    def save_marker(self, label: str, event: Dict, notes: str = "") -> int:
        """Persist a marker from a detector event dict.

        The event dict is the detector's own measurement of the signal. Nothing
        here is derived from cursor position, so a marker saved from a click at
        the edge of a signal still records the measured center frequency rather
        than wherever the pointer happened to land.
        """
        if self.session_id is None:
            raise RuntimeError("no active session, call start_session first")

        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO markers ("
                "session_id, label, center_hz, occupied_bw_hz, peak_dbfs, floor_dbfs, "
                "snr_db, first_seen, last_seen, duration_s, frame_count, classification, "
                "band_name, antenna_note, notes, created_at, channel, latitude, longitude"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.session_id,
                    label,
                    float(event.get("center_hz", 0.0)),
                    event.get("occupied_bw_hz"),
                    event.get("peak_dbfs"),
                    event.get("floor_dbfs"),
                    event.get("snr_db"),
                    event.get("first_seen"),
                    event.get("last_seen"),
                    event.get("duration_s"),
                    event.get("frame_count"),
                    event.get("classification"),
                    event.get("band_name"),
                    event.get("antenna_note", ""),
                    notes,
                    time.time(),
                    event.get("channel", ""),
                    event.get("latitude"),
                    event.get("longitude"),
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def update_marker(self, marker_id: int, label: str, notes: str) -> None:
        """Edit the operator supplied fields of a marker, leaving measurements alone."""
        with self._lock:
            self._conn.execute(
                "UPDATE markers SET label = ?, notes = ? WHERE id = ?",
                (label, notes, int(marker_id)),
            )
            self._conn.commit()

    def delete_marker(self, marker_id: int) -> None:
        """Remove a marker."""
        with self._lock:
            self._conn.execute("DELETE FROM markers WHERE id = ?", (int(marker_id),))
            self._conn.commit()

    def list_markers(self, session_id: Optional[int] = None) -> List[Dict]:
        """All markers for a session, ordered by frequency for report use."""
        target = session_id if session_id is not None else self.session_id
        if target is None:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM markers WHERE session_id = ? ORDER BY center_hz ASC",
                (int(target),),
            ).fetchall()
        return [dict(row) for row in rows]

    def save_screenshot(self, png: bytes, caption: str = "",
                        marker_id: Optional[int] = None) -> int:
        """Keep a capture of the display with the session.

        Stored in the database rather than as loose files, so the pictures travel
        with the session when the database is copied and cannot be separated from
        the markers they belong to. One tied to a marker is removed with it.
        """
        if self.session_id is None:
            raise RuntimeError("no active session, call start_session first")
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO screenshots (session_id, marker_id, caption, created_at, png) "
                "VALUES (?, ?, ?, ?, ?)",
                (self.session_id, marker_id, caption, time.time(), sqlite3.Binary(png)))
            self._conn.commit()
            return int(cursor.lastrowid)

    def list_screenshots(self, session_id: Optional[int] = None) -> List[Dict]:
        """A session's captures, oldest first, each with its image bytes."""
        target = session_id if session_id is not None else self.session_id
        if target is None:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM screenshots WHERE session_id = ? ORDER BY created_at ASC",
                (int(target),)).fetchall()
        return [dict(row, png=bytes(row["png"])) for row in rows]

    def save_clip(self, path: str, marker_id: Optional[int] = None) -> None:
        """Record that an IQ clip file belongs to this session, and to which marker.

        The clip itself is a file beside the database. Only its location is kept
        here, so that it can be found and removed with the marker it was
        recorded for.
        """
        if self.session_id is None:
            return
        with self._lock:
            self._conn.execute(
                "INSERT INTO clips (session_id, marker_id, path, created_at) VALUES (?, ?, ?, ?)",
                (self.session_id, marker_id, os.path.abspath(path), time.time()))
            self._conn.commit()

    def list_clips(self, marker_id: Optional[int] = None,
                   session_id: Optional[int] = None) -> List[Dict]:
        """Clip records for one marker, or for a whole session when none is given."""
        target = session_id if session_id is not None else self.session_id
        if target is None:
            return []
        query, values = "SELECT * FROM clips WHERE session_id = ?", [int(target)]
        if marker_id is not None:
            query, values = query + " AND marker_id = ?", values + [int(marker_id)]
        with self._lock:
            rows = self._conn.execute(query, values).fetchall()
        return [dict(row) for row in rows]

    def remove_clips(self, marker_id: Optional[int] = None,
                     session_id: Optional[int] = None) -> int:
        """Delete clip files from disk along with their records. Returns how many.

        A file already gone is not an error, since the operator may have moved or
        removed it by hand. A file that exists and cannot be deleted keeps its
        record, so it is not silently orphaned on disk.
        """
        removed = 0
        for clip in self.list_clips(marker_id, session_id):
            try:
                if os.path.exists(clip["path"]):
                    os.remove(clip["path"])
            except OSError:
                continue
            with self._lock:
                self._conn.execute("DELETE FROM clips WHERE id = ?", (clip["id"],))
                self._conn.commit()
            removed += 1
        return removed

    def clear_screenshots(self, session_id: Optional[int] = None) -> int:
        """Remove every capture held for a session. Returns how many.

        Called once a report has been written, since the pictures are then in
        the report. The database file is compacted afterwards, because deleting
        rows alone leaves the file the same size on disk.
        """
        target = session_id if session_id is not None else self.session_id
        if target is None:
            return 0
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM screenshots WHERE session_id = ?", (int(target),))
            self._conn.commit()
            self._pending_events = 0
            removed = int(cursor.rowcount)
            if removed:
                try:
                    self._conn.execute("VACUUM")
                    # Under WAL the compacted pages sit in the log until a
                    # checkpoint, so the file itself does not shrink without one.
                    self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                except sqlite3.Error:
                    # Compaction is a saving, not a requirement. The pictures
                    # are gone either way.
                    pass
        return removed

    def list_flags(self) -> List[Dict]:
        """Every watched and ignored frequency.

        These belong to the kit rather than to one session, since a site repeater
        worth ignoring today is still worth ignoring on the next visit.
        """
        with self._lock:
            rows = self._conn.execute("SELECT * FROM flags ORDER BY center_hz ASC").fetchall()
        return [dict(row) for row in rows]

    def set_flag(self, kind: str, center_hz: float, channel: str = "",
                 label: str = "") -> None:
        """Mark a frequency as watch or ignore."""
        if kind not in ("watch", "ignore"):
            raise ValueError("flag kind must be watch or ignore")
        with self._lock:
            self._conn.execute(
                "INSERT INTO flags (kind, center_hz, channel, label, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (kind, float(center_hz), channel or "", label or "", time.time()))
            self._conn.commit()

    def clear_flag(self, flag_id: int) -> None:
        """Remove a watch or ignore entry."""
        with self._lock:
            self._conn.execute("DELETE FROM flags WHERE id = ?", (int(flag_id),))
            self._conn.commit()

    def list_sessions(self) -> List[Dict]:
        """Every session with its marker and detection counts, newest first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT s.*, "
                "(SELECT COUNT(*) FROM markers m WHERE m.session_id = s.id) AS marker_count, "
                "(SELECT COUNT(*) FROM events e WHERE e.session_id = s.id) AS event_count, "
                "(SELECT COUNT(*) FROM screenshots p WHERE p.session_id = s.id) "
                "AS screenshot_count "
                "FROM sessions s ORDER BY s.started_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]
