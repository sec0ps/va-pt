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

"""Activity summary, CSV and map export, and the Word report for a session."""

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
            "latitude": None, "longitude": None, "fix_snr_db": None,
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
    # The position kept for a frequency is where it was heard strongest. With one
    # receiver and no bearing, that is the best single estimate of where the
    # emitter is, and it is what a walk or drive survey is trying to find.
    snr = float(event.get("snr_db") or 0.0)
    if event.get("latitude") is not None and event.get("longitude") is not None:
        if record["fix_snr_db"] is None or snr > record["fix_snr_db"]:
            record["latitude"] = float(event["latitude"])
            record["longitude"] = float(event["longitude"])
            record["fix_snr_db"] = snr
    return record


def same_emitter(first: Dict, second: Dict) -> bool:
    """Whether two frequency records describe the same emitter.

    By channel name when both have one, otherwise by proximity. Used wherever a
    record is checked against a list it did not come from, such as a baseline
    from another session or the watch and ignore lists.
    """
    if first.get("channel") and second.get("channel"):
        return first["channel"] == second["channel"]
    return abs(float(first["center_hz"]) - float(second["center_hz"])) <= ACTIVITY_MATCH_HZ


def compare(current: List[Dict], baseline: List[Dict]) -> Dict[str, List]:
    """Split activity into what is new, what is gone, and what is unchanged.

    New is heard now and absent from the baseline. Gone is in the baseline and
    not heard now, which only means something when the current session has run
    long enough to have heard it.
    """
    new = [r for r in current if not any(same_emitter(r, b) for b in baseline)]
    common = [r for r in current if any(same_emitter(r, b) for b in baseline)]
    gone = [b for b in baseline if not any(same_emitter(b, r) for r in current)]
    by_frequency = lambda r: r["center_hz"]
    return {"new": sorted(new, key=by_frequency), "gone": sorted(gone, key=by_frequency),
            "common": sorted(common, key=by_frequency)}


def flag_for(record: Dict, flags: List[Dict]) -> Optional[Dict]:
    """The watch or ignore entry covering a frequency record, if any."""
    for flag in flags:
        if same_emitter(record, flag):
            return flag
    return None


def _positioned(store, session_id: Optional[int]) -> List[Dict]:
    """Activity records that can be placed on a map.

    A record with no fix of its own falls back to the position typed for the
    session, so a static survey still maps as one site.
    """
    session = store.get_session(session_id)
    placed = []
    for record in summarize(store.list_events(session_id)):
        latitude, longitude = record["latitude"], record["longitude"]
        if latitude is None and session.get("latitude") is not None:
            latitude, longitude = session["latitude"], session.get("longitude")
        if latitude is None or longitude is None:
            continue
        placed.append(dict(record, latitude=latitude, longitude=longitude))
    return placed


def _map_title(record: Dict) -> str:
    name = "{0:.4f} MHz".format(record["center_hz"] / 1e6)
    return "{0}  {1}".format(record["channel"], name) if record["channel"] else name


def export_geojson(store, path: str, session_id: Optional[int] = None) -> int:
    """Write mapped activity as GeoJSON points. Returns the number written."""
    placed = _positioned(store, session_id)
    features = [{
        "type": "Feature",
        "geometry": {"type": "Point", "coordinates": [r["longitude"], r["latitude"]]},
        "properties": {
            "name": _map_title(r),
            "frequency_mhz": round(r["center_hz"] / 1e6, 6),
            "channel": r["channel"], "band": r["band_name"], "hits": r["hits"],
            "airtime_s": round(r["airtime_s"], 1), "best_snr_db": round(r["best_snr_db"], 1),
            "first_seen_utc": utc_iso(r["first_seen"]),
            "last_seen_utc": utc_iso(r["last_seen"]),
        },
    } for r in placed]
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"type": "FeatureCollection", "features": features}, handle, indent=1)
    return len(placed)


def export_kml(store, path: str, session_id: Optional[int] = None) -> int:
    """Write mapped activity as KML placemarks. Returns the number written."""
    placed = _positioned(store, session_id)
    session = store.get_session(session_id)
    marks = "".join(
        "<Placemark><name>{name}</name><description>{detail}</description>"
        "<Point><coordinates>{lon:.6f},{lat:.6f},0</coordinates></Point></Placemark>\n".format(
            name=html.escape(_map_title(r)),
            detail=html.escape("{0}, {1} transmissions, {2:.1f} s airtime, best SNR {3:.0f} dB, "
                               "last heard {4}".format(r["band_name"], r["hits"], r["airtime_s"],
                                                       r["best_snr_db"], utc_iso(r["last_seen"]))),
            lon=r["longitude"], lat=r["latitude"])
        for r in placed)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<kml xmlns="http://www.opengis.net/kml/2.2"><Document><name>{0}</name>\n'
            '{1}</Document></kml>\n'.format(html.escape(session.get("name", "")), marks))
    return len(placed)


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


def _docx_table(document, headers: List[str], rows: List[List]) -> None:
    """Add a bordered table with a header row, or a line saying there is nothing."""
    if not rows:
        document.add_paragraph("None recorded.")
        return
    table = document.add_table(rows=1, cols=len(headers))
    table.style = "Light Grid Accent 1"
    for cell, text in zip(table.rows[0].cells, headers):
        cell.text = text
    for row in rows:
        for cell, value in zip(table.add_row().cells, row):
            cell.text = "" if value is None else str(value)
    # Sized down from body text. These tables run to nine columns, and at body
    # size the frequency and time columns wrap inside their cells.
    from docx.shared import Pt
    for row in table.rows:
        for cell in row.cells:
            for paragraph in cell.paragraphs:
                for run in paragraph.runs:
                    run.font.size = Pt(8)


def _docx_picture(document, png: bytes, caption: str, max_width, max_height) -> None:
    """Add an image with its caption beneath. A damaged image is named, not fatal.

    The image is scaled to fit inside both limits. Fitted to width alone, a
    capture of a tall window is taller than what is left of the page, and Word
    then pushes it to a page of its own, away from its heading and its caption.
    """
    import io
    import struct
    try:
        # Pixel size from the PNG header, which is all that is needed to keep
        # the proportions.
        pixels_wide, pixels_high = struct.unpack(">II", png[16:24])
        width = min(int(max_width), int(max_height * pixels_wide / float(pixels_high)))
        document.add_picture(io.BytesIO(png), width=width)
        # Kept with the caption that follows, so the two never split.
        document.paragraphs[-1].paragraph_format.keep_with_next = bool(caption)
    except Exception as exc:
        document.add_paragraph("[image could not be embedded: {0}]".format(exc))
    if caption:
        paragraph = document.add_paragraph(caption)
        paragraph.runs[0].italic = True


def export_docx(store, path: str, session_id: Optional[int] = None,
                image_png: Optional[bytes] = None) -> None:
    """Write the engagement report for one session as a Word document.

    Landscape, because the activity table is wide and the spectrum captures are
    wider than they are tall. Every capture taken during the session is included,
    the ones saved with a marker beside that marker and the rest in their own
    section, followed by the display as it stood at export.
    """
    from docx import Document
    from docx.enum.section import WD_ORIENT
    from docx.shared import Inches

    session = store.get_session(session_id)
    records = summarize(store.list_events(session_id))
    markers = store.list_markers(session_id)
    shots = store.list_screenshots(session_id)

    document = Document()
    section = document.sections[0]
    section.orientation = WD_ORIENT.LANDSCAPE
    section.page_width, section.page_height = section.page_height, section.page_width
    for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(section, side, Inches(0.75))
    picture_width = section.page_width - section.left_margin - section.right_margin
    # Room is left under the picture for its heading and caption on the same page.
    picture_height = section.page_height - section.top_margin - section.bottom_margin - Inches(1.3)
    stamp = lambda timestamp: utc_iso(timestamp).replace("T", " ").replace("Z", "")

    document.add_heading("RF survey, {0}".format(session.get("name", "")), level=0)
    document.add_paragraph("Generated {0} UTC. Red Cell Security RF Spectrum Analyzer.".format(
        utc_iso(time.time()).replace("T", " ").replace("Z", "")))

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
    document.add_heading("Session", level=1)
    _docx_table(document, ["Item", "Value"],
                [[k, v] for k, v in facts if v not in ("", None)])

    document.add_heading("Activity by frequency", level=1)
    document.add_paragraph("{0} frequencies, {1} transmissions. {2}".format(
        len(records), sum(r["hits"] for r in records), LEVEL_NOTE))
    _docx_table(
        document,
        ["Frequency MHz", "Channel", "Band", "Hits", "Airtime s", "Best SNR dB",
         "BW kHz", "First seen UTC", "Last seen UTC"],
        [["{0:.4f}".format(r["center_hz"] / 1e6), r["channel"], r["band_name"],
          r["hits"], "{0:.1f}".format(r["airtime_s"]), "{0:.1f}".format(r["best_snr_db"]),
          "{0:.1f}".format(r["occupied_bw_hz"] / 1e3),
          stamp(r["first_seen"]), stamp(r["last_seen"])] for r in records])

    # Comparison against the baseline session, where one is set.
    baseline = store.get_session(session.get("baseline_id")) if session.get("baseline_id") else {}
    if baseline:
        delta = compare(records, summarize(store.list_events(baseline["id"])))
        columns = ["Frequency MHz", "Channel", "Band", "Hits", "Airtime s", "Best SNR dB"]
        rows = lambda items: [["{0:.4f}".format(r["center_hz"] / 1e6), r["channel"],
                               r["band_name"], r["hits"], "{0:.1f}".format(r["airtime_s"]),
                               "{0:.1f}".format(r["best_snr_db"])] for r in items]
        document.add_heading("Compared with baseline {0}".format(baseline.get("name", "")), level=1)
        document.add_paragraph(
            "Baseline started {0} UTC. Hits and airtime under Not heard are the "
            "baseline's.".format(utc_iso(baseline.get("started_at"))))
        document.add_heading("New, {0}".format(len(delta["new"])), level=2)
        _docx_table(document, columns, rows(delta["new"]))
        document.add_heading("Not heard this session, {0}".format(len(delta["gone"])), level=2)
        _docx_table(document, columns, rows(delta["gone"]))

    document.add_heading("Markers", level=1)
    _docx_table(
        document,
        ["Label", "Frequency MHz", "Channel", "Band", "BW kHz", "SNR dB", "Class",
         "Seen UTC", "Notes"],
        [[m["label"], "{0:.6f}".format(m["center_hz"] / 1e6), m.get("channel") or "",
          m.get("band_name") or "", "{0:.1f}".format((m.get("occupied_bw_hz") or 0) / 1e3),
          "{0:.1f}".format(m.get("snr_db") or 0.0), m.get("classification") or "",
          stamp(m.get("first_seen")), m.get("notes") or ""] for m in markers])

    # The display as it stood when each marker was saved.
    by_marker = {shot["marker_id"]: shot for shot in shots if shot["marker_id"] is not None}
    for marker in markers:
        shot = by_marker.get(marker["id"])
        if shot is None:
            continue
        document.add_heading("{0}, {1:.6f} MHz".format(
            marker["label"], marker["center_hz"] / 1e6), level=2)
        _docx_picture(document, shot["png"],
                      "Display when the marker was saved, {0} UTC. {1}".format(
                          stamp(shot["created_at"]), marker.get("notes") or "").strip(),
                      picture_width, picture_height)

    loose = [shot for shot in shots if shot["marker_id"] is None]
    if loose:
        document.add_heading("Captures", level=1)
        for index, shot in enumerate(loose):
            # A heading per capture after the first, so each picture has
            # something to stay attached to and the caption is findable in the
            # navigation pane.
            if index:
                document.add_heading(shot["caption"] or "Capture", level=2)
            _docx_picture(document, shot["png"], "{0} UTC. {1}".format(
                stamp(shot["created_at"]), shot["caption"] or "").strip(),
                picture_width, picture_height)

    if image_png:
        document.add_heading("Spectrum at export", level=1)
        _docx_picture(document, image_png, "", picture_width, picture_height)

    document.save(path)
