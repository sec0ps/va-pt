#!/usr/bin/env python3
# =============================================================================
# Location: test_regression.py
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
#   Regression checks that need no radio. Run directly or under pytest. Covers
#   band planning for every preset, channel naming, the capture to detection
#   chain against generated tones, database upgrade, exports, and clip replay.
#
# DISCLAIMER:
#   This software is provided for lawful, authorized use only. The author and Red
#   Cell Security LLC accept no liability for any use of this software.
# =============================================================================

"""Hardware free regression checks for the planner, detector, store, and exports."""

import json
import os
import sqlite3
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import band_plan
import calibrate
import report
from burst_detect import BurstDetector
from dsp_psd import PSDEstimator, synthetic_iq
from iq_replay import IQRecorder, ReplaySource
from sdr_capture import CaptureBlock
from store import Store

def _png() -> bytes:
    """A valid two by two image, built by hand so the test needs no imaging package."""
    import struct
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    rows = b"".join(b"\x00" + b"\x40\x80\xc0" * 2 for _ in range(2))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def _docx_text(path: str):
    """All text in a document, tables included, and its picture count."""
    from docx import Document
    document = Document(path)
    parts = [p.text for p in document.paragraphs]
    for table in document.tables:
        for row in table.rows:
            parts += [cell.text for cell in row.cells]
    return "\n".join(parts), len(document.inline_shapes)


# A known channel centre per region, with the name the operator should be shown.
KNOWN_CHANNELS = (
    ("us_handheld", 462_562_500, "FRS 1"),
    ("us_handheld", 151_940_000, "MURS 3"),
    ("eu_handheld", 446_006_250, "PMR 1"),
    ("au_handheld", 476_425_000, "UHF CB 1"),
    ("au_handheld", 476_437_500, "UHF CB 41"),
    ("cn_handheld", 409_750_000, "CN public 1"),
    ("th_handheld", 245_000_000, "CB245 1"),
    ("tw_handheld", 467_512_500, "TW FRS 1"),
    ("sa_handheld", 467_712_500, "FRS 14"),
)


def _detect(preset_key: str, tone_hz: float):
    """Run generated IQ through the estimator and detector, return opened events."""
    segments, _ = band_plan.plan_from_preset(preset_key)
    segment = next(s for s in segments if s.usable_start_hz <= tone_hz <= s.usable_stop_hz)
    estimator = PSDEstimator(segment.fft_size)
    detector = BurstDetector()
    samples = segment.fft_size * segment.averages
    opened = []
    for visit in range(60):
        tones = (tone_hz,) if visit >= 30 else ()
        iq = synthetic_iq(segment, samples, tones_hz=tones, seed=visit)
        opened += detector.process(estimator.compute(iq, segment, timestamp=float(visit)))["opened"]
    return segment, opened


def test_every_preset_plans():
    for preset in band_plan.list_presets():
        segments, metrics = band_plan.plan_from_preset(preset.key)
        assert segments and metrics.revisit_ms > 0, preset.key
        for segment in segments:
            low = segment.center_hz - segment.sample_rate_hz // 2
            high = segment.center_hz + segment.sample_rate_hz // 2
            assert band_plan.HACKRF_MIN_HZ <= low and high <= band_plan.HACKRF_MAX_HZ, preset.key
        assert preset.region in band_plan.REGIONS, preset.key


def test_every_region_is_listed():
    codes = [code for code, _ in band_plan.list_regions()]
    for wanted in ("US", "EU", "AU", "AS", "SA", "GLOBAL"):
        assert wanted in codes


def test_channel_blocks_stay_inside_their_band():
    for preset in band_plan.PRESETS.values():
        for band in preset.bands:
            for block in band.channels:
                last = block.first_hz + (block.count - 1) * block.spacing_hz
                assert band.start_hz <= block.first_hz and last <= band.stop_hz, band.name


def test_channel_names():
    for preset_key, hz, name in KNOWN_CHANNELS:
        bands = band_plan.get_preset(preset_key).bands
        assert band_plan.channel_name(hz, bands) == name, (preset_key, hz)
        # A kilohertz of oscillator error must not change the answer.
        assert band_plan.channel_name(hz + 1000, bands) == name, (preset_key, hz)
    assert band_plan.channel_name(100_000_000, band_plan.get_preset("us_handheld").bands) == ""


def test_detection_lands_on_the_channel():
    for preset_key, hz, name in KNOWN_CHANNELS:
        segment, opened = _detect(preset_key, hz)
        assert len(opened) == 1, (preset_key, hz, len(opened))
        measured = opened[0]["center_hz"]
        assert abs(measured - hz) <= segment.rbw_hz, (preset_key, hz, measured)
        assert band_plan.channel_name(measured, band_plan.get_preset(preset_key).bands) == name


def test_calibration_raster_follows_region():
    assert calibrate.recommended_raster("US") == "fm_us"
    assert calibrate.recommended_raster("SA") == "fm_us"
    assert calibrate.recommended_raster("AU") == "fm_eu"
    assert calibrate.recommended_raster("AS", "jp_handheld") == "fm_jp"
    for key in ("fm_us", "fm_eu", "fm_jp"):
        assert key in calibrate.RASTERS


def test_user_presets_load():
    example = os.path.join(os.path.dirname(os.path.abspath(__file__)), "presets.example.json")
    before = dict(band_plan.PRESETS)
    try:
        assert band_plan.load_user_presets(example) == 1
        preset = band_plan.get_preset("site_example")
        assert preset.region == "USER" and len(preset.bands) == 2
        assert band_plan.channel_name(446_006_250, preset.bands) == "PMR 1"
        assert band_plan.plan_from_preset("site_example")[0]
    finally:
        band_plan.PRESETS.clear()
        band_plan.PRESETS.update(before)

    with tempfile.TemporaryDirectory() as folder:
        bad = os.path.join(folder, "bad.json")
        with open(bad, "w", encoding="utf-8") as handle:
            json.dump({"presets": [{"key": "x", "bands": [{"name": "n", "start_mhz": 5}]}]}, handle)
        try:
            band_plan.load_user_presets(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed preset accepted")


def test_version_one_database_upgrades():
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "old.db")
        conn = sqlite3.connect(path)
        conn.executescript("""
            CREATE TABLE schema_info (version INTEGER NOT NULL);
            INSERT INTO schema_info VALUES (1);
            CREATE TABLE sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                preset_key TEXT, band_plan TEXT, gain TEXT, started_at REAL NOT NULL,
                ended_at REAL, ppm_correction REAL DEFAULT 0.0, notes TEXT DEFAULT '');
            CREATE TABLE markers (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id INTEGER NOT NULL,
                label TEXT NOT NULL, center_hz REAL NOT NULL, occupied_bw_hz REAL, peak_dbfs REAL,
                floor_dbfs REAL, snr_db REAL, first_seen REAL, last_seen REAL, duration_s REAL,
                frame_count INTEGER, classification TEXT, band_name TEXT,
                antenna_note TEXT DEFAULT '', notes TEXT DEFAULT '', created_at REAL NOT NULL);
            INSERT INTO sessions (name, started_at) VALUES ('before', 1.0);
            INSERT INTO markers (session_id, label, center_hz, created_at)
                VALUES (1, 'kept', 462562500, 2.0);
        """)
        conn.commit()
        conn.close()

        store = Store(path)
        sessions = store.list_sessions()
        assert sessions[0]["name"] == "before" and sessions[0]["marker_count"] == 1
        assert sessions[0]["country"] == ""
        assert store.resume_session(1)
        assert store.list_markers()[0]["label"] == "kept"
        store.save_marker("new", {"center_hz": 1.0, "channel": "FRS 1"})
        assert store.list_markers()[0]["channel"] == "FRS 1"
        store.close()
        # Opening a second time must be a no-op rather than a failed ALTER.
        Store(path).close()


def test_activity_summary_and_exports():
    with tempfile.TemporaryDirectory() as folder:
        store = Store(os.path.join(folder, "s.db"))
        store.start_session("unit", preset_key="au_handheld",
                            meta={"country": "AU", "site": "Sydney", "latitude": -33.8,
                                  "longitude": 151.2})
        for index in range(3):
            store.save_event({"center_hz": 476_425_000 + index * 150, "channel": "UHF CB 1",
                              "snr_db": 20 + index, "first_seen": 100.0 + index * 10,
                              "last_seen": 102.0 + index * 10, "duration_s": 2.0,
                              "band_name": "UHF CB 477", "peak_dbfs": -40.0})
        # Two unnamed detections a kilohertz apart are one emitter, a third
        # 12.5 kHz away is another.
        for hz in (430_000_000, 430_001_000, 430_012_500):
            store.save_event({"center_hz": hz, "snr_db": 10, "first_seen": 200.0,
                              "last_seen": 201.0, "duration_s": 1.0, "peak_dbfs": -60.0})
        store.save_marker("gate", {"center_hz": 476_425_000, "channel": "UHF CB 1"}, "north gate")

        records = report.summarize(store.list_events())
        assert len(records) == 3
        assert records[0]["channel"] == "UHF CB 1" and records[0]["hits"] == 3
        assert abs(records[0]["airtime_s"] - 6.0) < 1e-6 and records[0]["best_snr_db"] == 22

        # Deleting a row removes exactly the detections behind it.
        assert store.delete_events("", 430_000_500, report.ACTIVITY_MATCH_HZ) == 2
        assert store.delete_events("UHF CB 9", 0, report.ACTIVITY_MATCH_HZ) == 0
        assert len(report.summarize(store.list_events())) == 2
        store.save_event({"center_hz": 430_000_000, "snr_db": 10, "first_seen": 200.0,
                          "last_seen": 201.0, "duration_s": 1.0, "peak_dbfs": -60.0})
        store.flush()

        markers_csv = os.path.join(folder, "m.csv")
        activity_csv = os.path.join(folder, "a.csv")
        page = os.path.join(folder, "r.docx")
        assert report.export_markers_csv(store, markers_csv) == 1
        assert report.export_activity_csv(store, activity_csv) == 3
        gate = store.list_markers()[0]["id"]
        store.save_screenshot(_png(), "gate", marker_id=gate)
        store.save_screenshot(_png(), "shift change")
        store.save_screenshot(b"not an image", "damaged")
        report.export_docx(store, page, image_png=_png())
        with open(activity_csv, encoding="utf-8") as handle:
            text = handle.read()
        assert "476.425" in text and "1970-01-01T00:01:40Z" in text and "Sydney" in text
        text, pictures = _docx_text(page)
        assert "UHF CB 1" in text and "north gate" in text and "Sydney" in text
        assert "shift change" in text and "could not be embedded" in text
        # The marker's picture, one loose capture, and the display at export. The
        # damaged one is reported in the text instead of stopping the report.
        assert pictures == 3
        # Clips are found by marker and removed from disk with their records.
        clip_paths = [os.path.join(folder, name) for name in ("a.iq", "b.iq", "c.iq")]
        for clip_path in clip_paths:
            with open(clip_path, "wb") as handle:
                handle.write(b"iq")
        other = store.save_marker("other", {"center_hz": 477_000_000})
        store.save_clip(clip_paths[0], gate)
        store.save_clip(clip_paths[1], gate)
        store.save_clip(clip_paths[2], other)
        os.remove(clip_paths[1])
        assert store.remove_clips(gate) == 2
        assert [os.path.exists(p) for p in clip_paths] == [False, False, True]
        assert store.remove_clips() == 1 and not os.path.exists(clip_paths[2])
        assert store.list_clips() == []
        store.delete_marker(other)

        # A marker takes its picture with it when it is deleted.
        store.delete_marker(gate)
        assert [s["caption"] for s in store.list_screenshots()] == ["shift change", "damaged"]
        assert store.list_sessions()[0]["screenshot_count"] == 2
        # Once a report holds them, the stored copies go and the file shrinks.
        store.save_screenshot(os.urandom(400_000), "large")
        # Measured across the database and its write ahead log, since a recent
        # write may still be in the log.
        on_disk = lambda: sum(os.path.getsize(store.path + suffix)
                              for suffix in ("", "-wal") if os.path.exists(store.path + suffix))
        before = on_disk()
        assert store.clear_screenshots() == 3 and store.list_screenshots() == []
        assert on_disk() < before - 300_000
        assert len(store.list_markers()) == 0 and len(store.list_events()) > 0
        store.close()


def test_baseline_flags_and_maps():
    with tempfile.TemporaryDirectory() as folder:
        store = Store(os.path.join(folder, "s.db"))

        def heard(hz, channel="", snr=20, position=None):
            event = {"center_hz": hz, "channel": channel, "snr_db": snr, "first_seen": 10.0,
                     "last_seen": 12.0, "duration_s": 2.0, "band_name": "b", "peak_dbfs": -50.0}
            if position:
                event["latitude"], event["longitude"] = position
            store.save_event(event)

        first = store.start_session("monday")
        heard(476_425_000, "UHF CB 1")
        heard(430_000_000)
        second = store.start_session("tuesday", meta={"latitude": -33.80, "longitude": 151.20})
        store.update_session({"baseline_id": first})
        heard(476_425_300, "UHF CB 1", snr=10, position=(-33.81, 151.21))
        heard(476_425_000, "UHF CB 1", snr=30, position=(-33.82, 151.22))
        heard(433_920_000)
        store.flush()

        current = report.summarize(store.list_events(second))
        delta = report.compare(current, report.summarize(store.list_events(first)))
        assert [round(r["center_hz"]) for r in delta["new"]] == [433_920_000]
        assert [round(r["center_hz"]) for r in delta["gone"]] == [430_000_000]
        assert [r["channel"] for r in delta["common"]] == ["UHF CB 1"]

        # A frequency is mapped where it was heard strongest.
        cb = next(r for r in current if r["channel"] == "UHF CB 1")
        assert (cb["latitude"], cb["longitude"]) == (-33.82, 151.22)

        store.set_flag("ignore", 433_920_500)
        store.set_flag("watch", 0, channel="UHF CB 1")
        flags = store.list_flags()
        assert report.flag_for(cb, flags)["kind"] == "watch"
        assert report.flag_for(delta["new"][0], flags)["kind"] == "ignore"
        store.clear_flag(report.flag_for(cb, flags)["id"])
        assert report.flag_for(cb, store.list_flags()) is None

        geo, kml, page = (os.path.join(folder, n) for n in ("a.geojson", "a.kml", "r.docx"))
        assert report.export_geojson(store, geo) == 2
        assert report.export_kml(store, kml) == 2
        with open(geo, encoding="utf-8") as handle:
            points = {f["properties"]["frequency_mhz"]: f["geometry"]["coordinates"]
                      for f in json.load(handle)["features"]}
        # The one without its own fix falls back to the session position.
        assert points[433.92] == [151.20, -33.80]
        with open(kml, encoding="utf-8") as handle:
            assert "151.220000,-33.820000" in handle.read()
        report.export_docx(store, page)
        text, _ = _docx_text(page)
        assert "Compared with baseline monday" in text and "Not heard this session, 1" in text
        store.close()


def test_gps_link_reads_gpsd():
    import socket
    import threading
    import time

    import gps_link

    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)

    def serve():
        client, _ = server.accept()
        client.recv(100)
        client.sendall(b'{"class":"VERSION","release":"3"}\n'
                       b'{"class":"TPV","mode":1}\n'
                       b'{"class":"TPV","mode":3,"lat":-33.8688,"lon":151.2093}\n')
        time.sleep(1.0)
        client.close()

    threading.Thread(target=serve, daemon=True).start()
    link = gps_link.GpsLink(port=server.getsockname()[1])
    assert link.fix() is None and link.status() == "off"
    link.start()
    deadline = time.time() + 5.0
    while link.fix() is None and time.time() < deadline:
        time.sleep(0.05)
    assert link.fix() == {"latitude": -33.8688, "longitude": 151.2093}
    link.stop()
    assert link.fix() is None
    server.close()


def test_clip_records_one_segment_and_replays():
    segments, _ = band_plan.plan_from_preset("us_handheld")
    target = next(s for s in segments if s.usable_start_hz <= 462_562_500 <= s.usable_stop_hz)
    samples = target.fft_size * target.averages
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "clip.iq")
        recorder = IQRecorder(path, [target], max_seconds=5.0)
        for visit in range(40):
            for segment in segments:
                tones = (462_562_500,) if visit >= 20 else ()
                block = CaptureBlock(segment=segment,
                                     iq=synthetic_iq(segment, samples, tones_hz=tones, seed=visit),
                                     timestamp=visit * 0.1, overruns=0, sweep_index=visit)
                assert recorder.write(block)
        recorder.stop()
        assert recorder.blocks_written == 40

        # A block past the duration ceiling closes the recording.
        bounded = IQRecorder(os.path.join(folder, "b.iq"), [target], max_seconds=1.0)
        early = CaptureBlock(segment=target, iq=synthetic_iq(target, samples, seed=1),
                             timestamp=0.0, overruns=0, sweep_index=0)
        late = CaptureBlock(segment=target, iq=early.iq, timestamp=2.0, overruns=0, sweep_index=1)
        assert bounded.write(early) and not bounded.write(late) and bounded.stopped

        source = ReplaySource(path, loop=False, realtime=False)
        source.open()
        assert len(source.segments) == 1
        segment = source.segments[0]
        estimator, detector, opened = PSDEstimator(segment.fft_size), BurstDetector(), []
        for visit in range(40):
            iq, _ = source.read(samples)
            opened += detector.process(
                estimator.compute(iq, segment, timestamp=float(visit)))["opened"]
        source.close()
        assert len(opened) == 1 and abs(opened[0]["center_hz"] - 462_562_500) <= segment.rbw_hz


if __name__ == "__main__":
    failures = 0
    for name, check in sorted(globals().items()):
        if name.startswith("test_") and callable(check):
            try:
                check()
                print("pass  {0}".format(name))
            except Exception as exc:
                failures += 1
                print("FAIL  {0}: {1!r}".format(name, exc))
    sys.exit(1 if failures else 0)
