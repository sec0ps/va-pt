#!/usr/bin/env python3
# =============================================================================
# Location: report.py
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
#   Turns a session into something a reader can act on. Folds individual
#   detections into one line of activity per frequency, and writes the marker
#   and activity exports and the engagement report.
#
# DISCLAIMER:
#   This software is provided for lawful, authorized use only. The author and Red
#   Cell Security LLC accept no liability for any use of this software.
# =============================================================================

"""Activity summary, CSV export, and HTML report for an engagement session."""

import base64
import csv
import html
import json
import time
from typing import Dict, List, Optional

# Detections without a named channel are treated as the same emitter when their
# centers fall within this distance. Half of a 12.5 kHz channel, so neighbouring
# narrowband channels stay separate while one transmitter's wander does not split.
ACTIVITY_MATCH_HZ = 6250.0

LEVEL_NOTE = ("Levels are dBFS, relative to receiver full scale at the gain in use. "
              "They are not calibrated dBm and are comparable only within one band "
              "and one gain setting.")


def utc_iso(timestamp: Optional[float]) -> str:
    """Epoch seconds as an ISO 8601 UTC string, empty when unset."""
    if not timestamp:
        return ""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(timestamp)))


def merge_activity(records: List[Dict], event: Dict, closed: bool = True,
                   count_hit: bool = True) -> Dict:
    """Fold one detection into the per frequency activity records.

    A named channel is the identity where there is one, otherwise proximity in
    frequency. The live view calls this once when a transmission opens, to count
    the hit and show it as active, and again when it closes, to add the airtime.
    A summary built from stored detections does both in one call.
    """
    hz = float(event.get("center_mean_hz") or event.get("center_hz", 0.0))
    channel = event.get("channel") or ""

    record = None
    for candidate in records:
        if channel:
            if candidate["channel"] == channel:
                record = candidate
                break
        elif not candidate["channel"] and abs(candidate["center_hz"] - hz) <= ACTIVITY_MATCH_HZ:
            record = candidate
            break

    if record is None:
        record = {
            "center_hz": hz, "channel": channel,
            "band_name": event.get("band_name") or "",
            "hits": 0, "airtime_s": 0.0,
            "first_seen": event.get("first_seen") or time.time(),
            "last_seen": event.get("last_seen") or time.time(),
            "best_snr_db": float(event.get("snr_db") or 0.0),
            "peak_dbfs": float(event.get("peak_dbfs") or -200.0),
            "floor_dbfs": float(event.get("floor_dbfs") or 0.0),
            "occupied_bw_hz": float(event.get("occupied_bw_hz") or 0.0),
            "classification": event.get("classification") or "",
            "antenna_note": event.get("antenna_note") or "",
            "active": False,
        }
        records.append(record)

    if count_hit:
        # Running mean of the measured center, so the figure settles on the
        # emitter rather than on whichever visit happened to be first.
        record["center_hz"] += (hz - record["center_hz"]) / float(record["hits"] + 1)
        record["hits"] += 1
    if closed:
        record["airtime_s"] += float(event.get("duration_s") or 0.0)
    record["active"] = not closed
    record["first_seen"] = min(record["first_seen"], event.get("first_seen") or record["first_seen"])
    record["last_seen"] = max(record["last_seen"], event.get("last_seen") or record["last_seen"])
    record["best_snr_db"] = max(record["best_snr_db"], float(event.get("snr_db") or 0.0))
    record["peak_dbfs"] = max(record["peak_dbfs"], float(event.get("peak_dbfs") or -200.0))
    record["occupied_bw_hz"] = max(record["occupied_bw_hz"],
                                   float(event.get("occupied_bw_hz") or 0.0))
    if event.get("classification"):
        record["classification"] = event["classification"]
    return record


def summarize(events: List[Dict]) -> List[Dict]:
    """Activity records for a list of stored detections, busiest first."""
    records: List[Dict] = []
    for event in events:
        merge_activity(records, event)
    return sorted(records, key=lambda r: (-r["hits"], r["center_hz"]))


def _session_columns(session: Dict) -> Dict:
    """Session context repeated on every exported row, so a row stands alone."""
    return {
        "session": session.get("name", ""),
        "country": session.get("country", ""),
        "site": session.get("site", ""),
        "operator": session.get("operator", ""),
        "preset": session.get("preset_key", ""),
        "ppm_correction": session.get("ppm_correction", 0.0),
    }


def export_markers_csv(store, path: str, session_id: Optional[int] = None) -> int:
    """Write a session's markers to CSV. Returns the number written."""
    markers = store.list_markers(session_id)
    context = _session_columns(store.get_session(session_id))
    columns = [
        "frequency_mhz", "channel", "label", "classification", "band",
        "bandwidth_khz", "peak_dbfs_relative", "floor_dbfs_relative", "snr_db",
        "duration_s", "first_seen_utc", "last_seen_utc", "antenna", "notes",
    ] + list(context)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for marker in markers:
            row = {
                "frequency_mhz": "{0:.6f}".format(marker["center_hz"] / 1e6),
                "channel": marker.get("channel") or "",
                "label": marker["label"],
                "classification": marker.get("classification") or "",
                "band": marker.get("band_name") or "",
                "bandwidth_khz": "{0:.2f}".format((marker.get("occupied_bw_hz") or 0) / 1e3),
                "peak_dbfs_relative": marker.get("peak_dbfs"),
                "floor_dbfs_relative": marker.get("floor_dbfs"),
                "snr_db": marker.get("snr_db"),
                "duration_s": marker.get("duration_s"),
                "first_seen_utc": utc_iso(marker.get("first_seen")),
                "last_seen_utc": utc_iso(marker.get("last_seen")),
                "antenna": marker.get("antenna_note") or "",
                "notes": marker.get("notes") or "",
            }
            row.update(context)
            writer.writerow(row)
    return len(markers)


def export_activity_csv(store, path: str, session_id: Optional[int] = None) -> int:
    """Write a session's per frequency activity to CSV. Returns the row count."""
    records = summarize(store.list_events(session_id))
    context = _session_columns(store.get_session(session_id))
    columns = [
        "frequency_mhz", "channel", "band", "hits", "airtime_s", "best_snr_db",
        "peak_dbfs_relative", "bandwidth_khz", "classification",
        "first_seen_utc", "last_seen_utc",
    ] + list(context)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        for record in records:
            row = {
                "frequency_mhz": "{0:.6f}".format(record["center_hz"] / 1e6),
                "channel": record["channel"],
                "band": record["band_name"],
                "hits": record["hits"],
                "airtime_s": "{0:.1f}".format(record["airtime_s"]),
                "best_snr_db": "{0:.1f}".format(record["best_snr_db"]),
                "peak_dbfs_relative": "{0:.1f}".format(record["peak_dbfs"]),
                "bandwidth_khz": "{0:.2f}".format(record["occupied_bw_hz"] / 1e3),
                "classification": record["classification"],
                "first_seen_utc": utc_iso(record["first_seen"]),
                "last_seen_utc": utc_iso(record["last_seen"]),
            }
            row.update(context)
            writer.writerow(row)
    return len(records)


def _table(headers: List[str], rows: List[List]) -> str:
    if not rows:
        return "<p class='none'>None recorded.</p>"
    head = "".join("<th>{0}</th>".format(html.escape(h)) for h in headers)
    body = "".join(
        "<tr>{0}</tr>".format("".join(
            "<td>{0}</td>".format(html.escape(str(cell))) for cell in row))
        for row in rows)
    return "<table><thead><tr>{0}</tr></thead><tbody>{1}</tbody></table>".format(head, body)


def export_html(store, path: str, session_id: Optional[int] = None,
                image_png: Optional[bytes] = None) -> None:
    """Write a self contained report for one session.

    One file with no external references, so it can be mailed or attached to a
    deliverable as it stands. The display capture is embedded rather than linked
    for the same reason.
    """
    session = store.get_session(session_id)
    records = summarize(store.list_events(session_id))
    markers = store.list_markers(session_id)

    try:
        gain = json.loads(session.get("gain") or "{}")
    except ValueError:
        gain = {}
    position = ""
    if session.get("latitude") is not None and session.get("longitude") is not None:
        position = "{0:.5f}, {1:.5f}".format(session["latitude"], session["longitude"])

    facts = [
        ("Session", session.get("name", "")),
        ("Country", session.get("country", "")),
        ("Site", session.get("site", "")),
        ("Position", position),
        ("Operator", session.get("operator", "")),
        ("Antenna", session.get("antenna", "")),
        ("Started (UTC)", utc_iso(session.get("started_at"))),
        ("Ended (UTC)", utc_iso(session.get("ended_at")) or "in progress"),
        ("Band plan", session.get("preset_key", "")),
        ("Gain", "amp {0} dB, LNA {1} dB, VGA {2} dB".format(
            gain.get("amp_db", "?"), gain.get("lna_db", "?"), gain.get("vga_db", "?"))),
        ("Oscillator correction", "{0:+.2f} ppm".format(session.get("ppm_correction") or 0.0)),
        ("Notes", session.get("notes", "")),
    ]
    fact_rows = "".join(
        "<tr><th>{0}</th><td>{1}</td></tr>".format(html.escape(k), html.escape(str(v)))
        for k, v in facts if v not in ("", None))

    activity = _table(
        ["Frequency MHz", "Channel", "Band", "Hits", "Airtime s", "Best SNR dB",
         "BW kHz", "First seen UTC", "Last seen UTC"],
        [["{0:.4f}".format(r["center_hz"] / 1e6), r["channel"], r["band_name"],
          r["hits"], "{0:.1f}".format(r["airtime_s"]), "{0:.1f}".format(r["best_snr_db"]),
          "{0:.1f}".format(r["occupied_bw_hz"] / 1e3),
          utc_iso(r["first_seen"]), utc_iso(r["last_seen"])] for r in records])

    marked = _table(
        ["Label", "Frequency MHz", "Channel", "Band", "BW kHz", "SNR dB", "Class",
         "Seen UTC", "Notes"],
        [[m["label"], "{0:.6f}".format(m["center_hz"] / 1e6), m.get("channel") or "",
          m.get("band_name") or "", "{0:.1f}".format((m.get("occupied_bw_hz") or 0) / 1e3),
          "{0:.1f}".format(m.get("snr_db") or 0.0), m.get("classification") or "",
          utc_iso(m.get("first_seen")), m.get("notes") or ""] for m in markers])

    image = ""
    if image_png:
        image = "<h2>Spectrum at export</h2><img alt='spectrum' src='data:image/png;base64,{0}'>".format(
            base64.b64encode(image_png).decode("ascii"))

    document = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>RF survey {title}</title>
<style>
body {{ font: 13px/1.45 -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
       color: #1b1f24; margin: 32px auto; max-width: 1100px; padding: 0 20px; }}
h1 {{ font-size: 20px; margin: 0 0 4px; }}
h2 {{ font-size: 14px; margin: 28px 0 8px; text-transform: uppercase;
      letter-spacing: 1px; color: #4a5361; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ text-align: left; padding: 5px 9px; border-bottom: 1px solid #dfe3e8;
          vertical-align: top; }}
thead th {{ border-bottom: 2px solid #9aa3b0; font-size: 11px; text-transform: uppercase;
            letter-spacing: .5px; color: #4a5361; }}
table.facts {{ width: auto; }} table.facts th {{ color: #4a5361; font-weight: 600; }}
td {{ font-variant-numeric: tabular-nums; }}
img {{ max-width: 100%; border: 1px solid #dfe3e8; }}
.note, .none {{ color: #4a5361; }}
</style></head><body>
<h1>RF survey, {title}</h1>
<p class="note">Generated {generated} UTC. Red Cell Security RF Spectrum Analyzer.</p>
<h2>Session</h2><table class="facts">{facts}</table>
<h2>Activity by frequency</h2>
<p class="note">{count} frequencies, {hits} transmissions. {level_note}</p>
{activity}
<h2>Markers</h2>{markers}
{image}
</body></html>
""".format(
        title=html.escape(session.get("name", "")),
        generated=utc_iso(time.time()).replace("T", " ").replace("Z", ""),
        facts=fact_rows, count=len(records), hits=sum(r["hits"] for r in records),
        level_note=html.escape(LEVEL_NOTE), activity=activity, markers=marked, image=image,
    )
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(document)
