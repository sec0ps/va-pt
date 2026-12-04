#!/usr/bin/env python3
# =============================================================================
# Location: ui_main.py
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
#   Main application window. Hosts the spectrum display, band plan and gain
#   controls, the live event list, saved markers, calibration, and the listener
#   link, and owns the worker thread that turns capture blocks into frames and
#   burst events.
#
#   Threading. The sweep engine owns the radio on a plain thread and publishes to a
#   bounded queue. A worker in a QThread drains it, runs the PSD estimate and the
#   detector, and emits Qt signals, which Qt delivers on the receiving thread's
#   event loop. Only the GUI thread touches widgets, and no Qt object is created on
#   or accessed from the sweep thread.
#
#   Repaint is timer driven rather than frame driven. The sweeper produces frames an
#   order of magnitude faster than a display needs, and detection is unaffected
#   since it runs in the worker regardless of what the display is doing.
#
# DISCLAIMER:
#   This software is provided for lawful, authorized use only. The author and Red
#   Cell Security LLC accept no liability for any use of this software.
# =============================================================================

"""Main window, processing worker thread, and operator controls."""

import logging
import os
import queue
import time
from typing import Dict, List, Optional

import numpy as np
from PySide6.QtCore import QObject, QSettings, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QBrush, QColor, QFont, QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox,
    QDockWidget, QFileDialog, QFormLayout, QInputDialog, QProgressBar, QFrame, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QScrollArea, QSlider,
    QSizePolicy, QSpinBox, QStatusBar, QTableWidget, QTableWidgetItem, QTabWidget,
    QVBoxLayout, QWidget,
)

import band_plan
import calibrate
import gps_link
import portapack_link
import report
from burst_detect import BurstDetector
from dsp_psd import PSDEstimator
from iq_replay import IQRecorder
from sdr_capture import GainProfile, SyntheticSource
from store import Store
from ui_spectrum import DEFAULT_PEAK_DECAY_DB, PERSISTENCE_DECAY, SpectrumDisplay

# Display repaint interval. Roughly 20 frames per second, which is above the rate
# at which a waterfall reads as continuous and well below the rate at which the
# renderer starts competing with the detector for CPU.
REDRAW_INTERVAL_MS = 50

# Interval for the health and statistics line.
STATS_INTERVAL_MS = 500

# Maximum frequencies retained in the activity table. The quietest and oldest are
# shed first, since an unbounded table is the easiest way to turn a long
# engagement into an out of memory failure. Every detection is still in the
# session database regardless of what the table has shed.
MAX_ACTIVITY_ROWS = 500

# Length and size ceiling of the IQ clip recorded around a marker. One segment
# at a fast revisit runs to roughly 13 MB a second, so the size ceiling is what
# bounds the file on a narrow plan and the duration on a wide one.
CLIP_SECONDS = 10.0
CLIP_MAX_BYTES = 256 * 1024 * 1024

# Seconds a held detection stays on the display after its transmission ends,
# unless the operator sets otherwise.
DEFAULT_HOLD_SECONDS = 10

# Minimum time auto listen stays on a frequency before it will follow a new
# detection. Without it a busy band has the listener hopping mid word.
AUTO_LISTEN_HANG_S = 3.0

# Span swept while parked on one frequency, as distances below and above it. Six
# megahertz in all is the widest span that still fits a single tuner dwell at
# 8 MS/s, so the parked frequency is revisited every few milliseconds with
# nothing else in the rotation.
#
# The span is deliberately lopsided. Centred, the parked frequency would sit
# exactly on the tuner centre, which is where the HackRF's DC spike is and where
# the estimator masks it out. The one signal being watched would be the one
# signal erased. Offsetting puts it a megahertz and a half clear of the centre.
PARK_BELOW_HZ = 1_500_000
PARK_ABOVE_HZ = 4_500_000

# Top of the parked signal meter, in dB above the noise floor.
PARK_METER_MAX_DB = 60

# How long a health warning stays up after the condition that raised it was last
# seen. Overload and sample loss arrive in bursts, and a warning that clears
# between two status updates is one the operator never reads.
HEALTH_HOLD_S = 4.0

# Identity under which window layout is stored. Layout is a per operator, per
# machine preference rather than engagement data, so it lives in the platform's
# own settings location and never inside the session database. Mixing the two
# would put a display preference into a record that is meant to document an
# engagement, and would carry it to any machine the database was copied to.
SETTINGS_ORG = "RedCellSecurity"
SETTINGS_APP = "Picket"
# The identity used before the tool was named Picket. Read once, to carry an
# existing layout and operating state across the rename.
LEGACY_SETTINGS_APP = "RFSpectrumAnalyzer"

# Maximum closed detections retained on the display while hold is enabled. Held
# detections exist so a transient is still there to be clicked and recorded
# minutes after it ended, but a busy band would otherwise accumulate them without
# limit until the trace is unreadable and the process is out of memory. The oldest
# are shed first, so the most recent activity is always what survives.
MAX_HELD_EVENTS = 400

STYLE = """
QMainWindow, QWidget { background: #0d0f12; color: #c3c9d4; font-size: 12px; }
QGroupBox {
    border: 1px solid #21242b; border-radius: 2px;
    margin-top: 14px; padding: 10px 8px 8px 8px;
    font-size: 11px; font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin; subcontrol-position: top left;
    left: 6px; padding: 0 4px; color: #6b7382;
    text-transform: uppercase; letter-spacing: 1px;
}
QTableWidget {
    background: #0f1216; alternate-background-color: #12151a;
    gridline-color: #1c1f26; border: 1px solid #21242b;
    selection-background-color: #1d3d52; selection-color: #e6ebf2;
}
QHeaderView::section {
    background: #14171d; color: #6b7382; font-size: 10px;
    text-transform: uppercase;
    border: none; border-bottom: 1px solid #21242b; padding: 5px 4px;
}
QPushButton {
    background: #171b21; border: 1px solid #282d36;
    border-radius: 2px; padding: 6px 10px; color: #c3c9d4;
}
QPushButton:hover { background: #1e232b; border-color: #37404d; }
QPushButton:pressed { background: #253039; }
QComboBox, QLineEdit, QSpinBox, QPlainTextEdit {
    background: #0f1216; border: 1px solid #282d36;
    border-radius: 2px; padding: 4px 6px; selection-background-color: #1d3d52;
}
QComboBox:focus, QLineEdit:focus, QSpinBox:focus { border-color: #3d7d99; }
QComboBox::drop-down { border: none; width: 16px; }
QCheckBox { spacing: 7px; padding: 2px 0; }
QCheckBox::indicator {
    width: 13px; height: 13px; border: 1px solid #363c47;
    border-radius: 2px; background: #0f1216;
}
QCheckBox::indicator:checked { background: #3d7d99; border-color: #4e9ec0; }
QSlider::groove:horizontal { height: 3px; background: #21242b; border-radius: 1px; }
QSlider::sub-page:horizontal { background: #3d7d99; border-radius: 1px; }
QSlider::handle:horizontal {
    background: #8f9aab; width: 9px; margin: -5px 0; border-radius: 2px;
}
QSlider::handle:horizontal:hover { background: #c3c9d4; }
QDockWidget { titlebar-close-icon: none; font-size: 11px; }
QDockWidget::title {
    background: #14171d; padding: 6px 8px; color: #6b7382;
    text-transform: uppercase; letter-spacing: 1px;
}
QScrollArea { border: none; background: #0d0f12; }
QScrollBar:vertical { background: #0d0f12; width: 9px; margin: 0; }
QScrollBar::handle:vertical { background: #282d36; border-radius: 4px; min-height: 24px; }
QScrollBar::handle:vertical:hover { background: #37404d; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; }
QTabBar::tab {
    background: transparent; padding: 7px 14px; color: #6b7382;
    border: none; border-bottom: 2px solid transparent;
    text-transform: uppercase; font-size: 10px; letter-spacing: 1px;
}
QTabBar::tab:selected { color: #4ec9b0; border-bottom-color: #4ec9b0; }
QTabBar::tab:hover:!selected { color: #9aa3b2; }
QTabWidget::pane { border: none; border-top: 1px solid #21242b; }
QStatusBar { background: #14171d; border-top: 1px solid #21242b; color: #6b7382; }
QStatusBar::item { border: none; }
QLabel#readout { color: #4ec9b0; }
QLabel#value { color: #8f9aab; }
QLabel#alert { color: #c8964a; }
QLabel#health_ok { color: #4ec9b0; font-weight: 600; }
QLabel#health_warn { color: #e0a84a; font-weight: 600; }
QLabel#health_bad { color: #e05c5c; font-weight: 600; }
QProgressBar {
    background: #0f1216; border: 1px solid #282d36; border-radius: 2px;
    text-align: center; color: #e6ebf2; max-height: 16px;
}
QProgressBar::chunk { background: #3d7d99; }
QFrame#park_strip { background: #14171d; border: 1px solid #3d7d99; border-radius: 2px; }
QPushButton:checked { background: #1d3d52; border-color: #3d7d99; color: #e6ebf2; }
QToolTip {
    background: #14171d; color: #c3c9d4;
    border: 1px solid #37404d; padding: 5px;
}
"""


def open_settings() -> QSettings:
    """The settings store, seeded from the pre-rename one the first time."""
    settings = QSettings(SETTINGS_ORG, SETTINGS_APP)
    if not settings.allKeys():
        legacy = QSettings(SETTINGS_ORG, LEGACY_SETTINGS_APP)
        for key in legacy.allKeys():
            settings.setValue(key, legacy.value(key))
        settings.sync()
    return settings


def saved_startup() -> Dict:
    """Operating state remembered from the last run, for the launcher.

    Region, preset, and gain belong to where the kit is deployed rather than to
    one engagement, so a kit started in Sydney comes back up on the Australian
    plan it was left on instead of the built in default.
    """
    settings = open_settings()

    def number(key: str, default: int) -> int:
        try:
            return int(settings.value(key, default))
        except (TypeError, ValueError):
            return default

    return {
        "preset": settings.value("plan/preset") or None,
        "amp": settings.value("gain/amp") in (True, "true", "True", 1, "1"),
        "lna": number("gain/lna", 16),
        "vga": number("gain/vga", 20),
        "meta": {key: settings.value("meta/{0}".format(key)) or ""
                 for key in ("country", "site", "operator", "antenna")},
    }


def local_clock(timestamp: Optional[float]) -> str:
    """Epoch seconds as local wall clock time, for tables read on site."""
    if not timestamp:
        return ""
    return time.strftime("%H:%M:%S", time.localtime(float(timestamp)))


class SortItem(QTableWidgetItem):
    """Table cell that sorts on a numeric key rather than on its text."""

    def __init__(self, text: str, key: float):
        super().__init__(text)
        self.key = key

    def __lt__(self, other) -> bool:
        if isinstance(other, SortItem):
            return self.key < other.key
        return super().__lt__(other)


class ProcessingWorker(QObject):
    """Drains capture blocks, runs DSP and detection, publishes Qt signals.

    Lives in a QThread. Holds no references to widgets. Everything leaving this
    object goes out as a signal, which Qt marshals onto the GUI thread's event
    loop, so no widget is ever touched from here.
    """

    frame_ready = Signal(object, object)
    events_changed = Signal(dict)
    error = Signal(str)

    def __init__(self, capture_queue: "queue.Queue", detector: BurstDetector):
        super().__init__()
        self._queue = capture_queue
        self._detector = detector
        self._estimators: Dict[int, PSDEstimator] = {}
        self._running = False

    @Slot()
    def run(self) -> None:
        """Main worker loop. Exits when stop is called."""
        self._running = True
        while self._running:
            try:
                block = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue

            try:
                estimator = self._estimators.get(block.segment.fft_size)
                if estimator is None:
                    estimator = PSDEstimator(block.segment.fft_size)
                    self._estimators[block.segment.fft_size] = estimator

                frame = estimator.compute(
                    block.iq, block.segment,
                    overruns=block.overruns, timestamp=block.timestamp,
                )
                result = self._detector.process(frame)
                floor = self._detector.floor_for_segment(frame.segment_id)

                self.frame_ready.emit(frame, floor)
                if result["opened"] or result["closed"]:
                    self.events_changed.emit(result)
            except Exception as exc:
                # A malformed block must not kill the worker, or the display goes
                # dark permanently after one transient fault in the capture path.
                self.error.emit("processing error: {0}".format(exc))

    @Slot()
    def stop(self) -> None:
        self._running = False


class MarkerDialog(QDialog):
    """Prompts for a label and notes when saving or editing a marker."""

    def __init__(self, event: Dict, parent: Optional[QWidget] = None,
                 label: Optional[str] = None, notes: str = ""):
        super().__init__(parent)
        self.setWindowTitle("Save marker" if label is None else "Edit marker")
        self.setMinimumWidth(400)
        self.event = event

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 12)
        layout.setSpacing(8)
        form = QFormLayout()
        form.setSpacing(5)
        form.setLabelAlignment(Qt.AlignLeft)

        self.label_edit = QLineEdit()
        if label is None:
            # A channel name where there is one, since that is what the operator
            # will say aloud and what the report reader recognises.
            label = event.get("channel") or "{0:.4f} MHz".format(event["center_hz"] / 1e6)
        self.label_edit.setText(label)
        self.label_edit.selectAll()
        form.addRow("Label", self.label_edit)

        # Measured values are shown read only. They come from the detector, not
        # from the click, and are recorded exactly as measured.
        measured = [
            ("Center", "{0:.6f} MHz".format(event["center_hz"] / 1e6)),
            ("Channel", event.get("channel") or "-"),
            ("Occupied BW", "{0:.2f} kHz".format((event.get("occupied_bw_hz") or 0) / 1e3)),
            ("Peak", "{0:.1f} dBFS".format(event.get("peak_dbfs") or 0)),
            ("SNR", "{0:.1f} dB".format(event.get("snr_db") or 0)),
            ("Duration", "{0:.3f} s".format(event.get("duration_s") or 0)),
            ("Class", event.get("classification") or "unknown"),
            ("Band", event.get("band_name") or ""),
        ]
        mono = QFont("Monospace", 9)
        mono.setStyleHint(QFont.TypeWriter)
        for name, value in measured:
            field = QLabel(value)
            field.setObjectName("readout")
            field.setFont(mono)
            caption = QLabel(name)
            caption.setObjectName("value")
            form.addRow(caption, field)

        antenna = event.get("antenna_note", "")
        if antenna:
            note = QLabel(antenna)
            note.setWordWrap(True)
            note.setObjectName("alert")
            form.addRow("Antenna", note)

        layout.addLayout(form)
        notes_caption = QLabel("Notes")
        notes_caption.setObjectName("value")
        layout.addWidget(notes_caption)
        self.notes_edit = QPlainTextEdit()
        self.notes_edit.setPlainText(notes)
        self.notes_edit.setMaximumHeight(90)
        layout.addWidget(self.notes_edit)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def values(self) -> tuple:
        return self.label_edit.text().strip(), self.notes_edit.toPlainText().strip()


class CompareDialog(QDialog):
    """Shows what is new, gone, and unchanged between two sessions."""

    def __init__(self, title: str, delta: Dict, baseline: List[Dict],
                 parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(560, 520)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 12)
        layout.setSpacing(8)

        summary = QLabel("{0} new   {1} not heard   {2} unchanged".format(
            len(delta["new"]), len(delta["gone"]), len(delta["common"])))
        summary.setObjectName("readout")
        layout.addWidget(summary)

        rows = [("NEW", r, r["hits"], None) for r in delta["new"]]
        rows += [("NOT HEARD", r, None, r["hits"]) for r in delta["gone"]]
        for record in delta["common"]:
            then = next((b["hits"] for b in baseline if report.same_emitter(record, b)), None)
            rows.append(("", record, record["hits"], then))

        table = QTableWidget(len(rows), 5)
        table.setHorizontalHeaderLabels(["Status", "Freq MHz", "Channel", "Hits now", "Hits then"])
        table.setAlternatingRowColors(True)
        table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.verticalHeader().hide()
        table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        for row, (status, record, now, then) in enumerate(rows):
            cells = [status, "{0:.4f}".format(record["center_hz"] / 1e6), record["channel"],
                     "" if now is None else str(now), "" if then is None else str(then)]
            for column, text in enumerate(cells):
                table.setItem(row, column, QTableWidgetItem(text))
        layout.addWidget(table)

        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class MainWindow(QMainWindow):
    """Application window. Owns the sweep engine, worker thread, and store."""

    def __init__(self, sweep_engine, detector: BurstDetector, store: Store,
                 preset_key: str = band_plan.DEFAULT_PRESET_KEY,
                 reset_layout: bool = False,
                 gain: Optional[GainProfile] = None,
                 plan_override: Optional[List] = None):
        super().__init__()
        self.setWindowTitle("Picket  Red Cell Security")
        self.setStyleSheet(STYLE)

        # Sized against the screen actually attached rather than a fixed figure.
        # A hardcoded size larger than the display pushes the control dock off the
        # edge, where its buttons are unreachable and there is no obvious way to
        # recover, since the window cannot be dragged smaller than its contents.
        # Overridden below by any saved layout that is still usable.
        available = QGuiApplication.primaryScreen().availableGeometry()
        self.resize(min(1600, int(available.width() * 0.94)),
                    min(950, int(available.height() * 0.90)))

        self.engine = sweep_engine
        self.detector = detector
        self.store = store
        self.preset_key = preset_key
        self._initial_gain = gain or GainProfile()

        # The plan in force. Bands carry the channel names and the expected
        # demodulation, segments say which dwell a given frequency falls in.
        self._bands: List = []
        self._channel_bands: List = []
        self._segments: List = []

        # One record per frequency, built from every detection. This is what the
        # Activity tab shows, in place of a row per key-up.
        self._activity: List[Dict] = []
        self._activity_dirty = False

        # Watched and ignored frequencies, the baseline being compared against,
        # and the parked state when the sweep is held on one frequency.
        self._flags: List[Dict] = store.list_flags()
        self._baseline: Optional[List[Dict]] = None
        self._park: Optional[Dict] = None
        self._last_metrics = None
        self.gps = gps_link.GpsLink()
        # What auto listen last followed, and when.
        self._auto_event_id = None
        self._auto_tuned_at = 0.0

        # Health tracking for the status bar. Counters are cumulative, so a
        # warning is raised on a rise since the last look and held briefly.
        self._seen_overload = 0
        self._seen_lost = 0
        self._overload_until = 0.0
        self._lost_until = 0.0

        self._active_events: Dict[int, Dict] = {}
        # Detections that have ended but are being retained for the record. Kept
        # separate from active ones so the display can distinguish present
        # activity from past activity.
        self._held_events: Dict[int, Dict] = {}
        # Control link to the second receiver. Created unconnected; the operator
        # connects it deliberately, because tuning a listener recovers
        # communications content rather than merely detecting energy.
        self.listener = portapack_link.PortaPackLink()
        self._last_hover: Optional[Dict] = None

        self._settings = open_settings()

        self._mono = QFont("Monospace", 9)
        self._mono.setStyleHint(QFont.TypeWriter)

        self._build_ui()
        self._start_worker()
        if plan_override is not None:
            # A replay is bound to the plan inside the recording.
            self._install_plan(plan_override, band_plan.sweep_metrics(plan_override))
        else:
            self._apply_preset(preset_key, initial=True)
        self._restore_detector()
        self._load_session_view()

        # Restored last, once every widget the saved state refers to exists.
        # Restoring earlier silently discards the parts that name widgets not yet
        # created, which shows up as some panels remembering their size and
        # others not.
        if not reset_layout:
            self._restore_layout()

        self.redraw_timer = QTimer(self)
        self.redraw_timer.timeout.connect(self._redraw)
        self.redraw_timer.start(REDRAW_INTERVAL_MS)

        self.stats_timer = QTimer(self)
        self.stats_timer.timeout.connect(self._update_stats)
        self.stats_timer.start(STATS_INTERVAL_MS)

    def _build_ui(self) -> None:
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(6, 4, 6, 4)
        layout.setSpacing(3)

        self.readout = QLabel("hover the spectrum for a frequency readout")
        self.readout.setObjectName("readout")
        self.readout.setFont(self._mono)
        # Allowed to shrink below its natural width. A fixed width readout sets a
        # floor on the whole window, which on a small display is what pushes the
        # control dock past the edge of the screen.
        self.readout.setMinimumWidth(1)
        self.readout.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)

        # Freezes the picture, not the receiver. Sweeping, detection, and
        # recording all continue underneath, so nothing is missed while a
        # transient is being read off the display.
        self.pause_button = QPushButton("Pause")
        self.pause_button.setCheckable(True)
        self.pause_button.setFixedWidth(72)
        self.pause_button.setToolTip("Freeze the display. Detection keeps running. Space.")
        QShortcut(QKeySequence(Qt.Key_Space), self, activated=self.pause_button.toggle)

        top_row = QHBoxLayout()
        top_row.setSpacing(6)
        # Keeps the display as it looks now, with a caption, for the report.
        self.capture_button = QPushButton("Capture")
        self.capture_button.setFixedWidth(72)
        self.capture_button.setToolTip(
            "Save a picture of the spectrum trace to the session. Every capture goes "
            "into the next report and is removed from the session once that report "
            "is written. Saving a marker takes one automatically.")
        self.capture_button.clicked.connect(lambda: self._capture())

        top_row.addWidget(self.readout, 1)
        top_row.addWidget(self.capture_button)
        top_row.addWidget(self.pause_button)
        layout.addLayout(top_row)

        # Shown only while parked. A level meter for one frequency, which is
        # what turns the analyzer into something to walk toward an emitter with.
        self.park_strip = QFrame()
        self.park_strip.setObjectName("park_strip")
        park_row = QHBoxLayout(self.park_strip)
        park_row.setContentsMargins(8, 4, 8, 4)
        park_row.setSpacing(8)
        self.park_label = QLabel()
        self.park_label.setObjectName("readout")
        self.park_label.setFont(self._mono)
        self.park_meter = QProgressBar()
        self.park_meter.setRange(0, PARK_METER_MAX_DB)
        self.park_meter.setFormat("%v dB over floor")
        self.park_peak = QLabel()
        self.park_peak.setObjectName("value")
        self.park_peak.setFont(self._mono)
        resume_button = QPushButton("Resume sweep")
        resume_button.clicked.connect(self._resume_sweep)
        park_row.addWidget(self.park_label)
        park_row.addWidget(self.park_meter, 1)
        park_row.addWidget(self.park_peak)
        park_row.addWidget(resume_button)
        self.park_strip.hide()
        layout.addWidget(self.park_strip)

        self.display = SpectrumDisplay()
        self.display.hover_changed.connect(self._on_hover)
        self.display.marker_requested.connect(self._on_marker_requested)
        layout.addWidget(self.display, stretch=1)

        self.setCentralWidget(central)
        self.setStatusBar(QStatusBar())
        # Permanent widgets rather than a message, so the health state is always
        # on screen and transient messages no longer get overwritten twice a
        # second by the statistics refresh.
        self.stats_label = QLabel()
        self.stats_label.setObjectName("value")
        self.health_label = QLabel("OK")
        self.health_label.setObjectName("health_ok")
        # The last watched frequency to go active, and when.
        self.watch_label = QLabel()
        self.watch_label.setObjectName("health_warn")
        self.statusBar().addPermanentWidget(self.watch_label)
        self.statusBar().addPermanentWidget(self.stats_label)
        self.statusBar().addPermanentWidget(self.health_label)
        self._build_dock()

    def _build_dock(self) -> None:
        dock = QDockWidget("Control", self)
        # saveState keys dock entries on object name. Without one the dock is
        # anonymous and its size and placement are silently dropped on restore.
        dock.setObjectName("controlDock")
        dock.setAllowedAreas(Qt.RightDockWidgetArea | Qt.LeftDockWidgetArea)
        dock.setFeatures(QDockWidget.DockWidgetMovable | QDockWidget.DockWidgetFloatable)

        tabs = QTabWidget()
        self.control_tabs = tabs
        # The config tab is taller than any laptop screen once every group is
        # expanded, so it scrolls. Without this the lower controls are simply
        # clipped away with nothing to indicate they exist.
        tabs.addTab(self._scrollable(self._build_config_tab()), "Config")
        tabs.addTab(self._build_activity_tab(), "Activity")
        tabs.addTab(self._build_markers_tab(), "Markers")
        tabs.addTab(self._scrollable(self._build_session_tab()), "Session")

        dock.setWidget(tabs)
        dock.setMinimumWidth(300)
        self.addDockWidget(Qt.RightDockWidgetArea, dock)

        # Given a width proportional to the window rather than a fixed one, so a
        # small display keeps most of its pixels for the spectrum.
        self.resizeDocks([dock], [max(340, min(460, self.width() // 3))], Qt.Horizontal)

    @staticmethod
    def _compact(combo: QComboBox) -> QComboBox:
        """Stop a combo box sizing itself to its longest entry.

        Left alone, one long preset or port name sets the minimum width of the
        whole dock and pushes the controls beside it off the edge.
        """
        combo.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        combo.setMinimumContentsLength(6)
        return combo

    @staticmethod
    def _scrollable(page: QWidget) -> QScrollArea:
        """Wrap a panel so overflowing content scrolls instead of being clipped."""
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.NoFrame)
        area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        area.setWidget(page)
        return area

    def _build_config_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 8, 10, 10)
        layout.setSpacing(10)

        layout.addWidget(self._build_plan_box())
        layout.addWidget(self._build_gain_box())
        layout.addWidget(self._build_detector_box())
        layout.addWidget(self._build_retention_box())
        layout.addWidget(self._build_calibration_box())
        layout.addWidget(self._build_listener_box())
        layout.addStretch(1)
        return page

    def _build_listener_box(self) -> QGroupBox:
        box = QGroupBox("Listener")
        layout = QVBoxLayout(box)
        layout.setSpacing(6)

        port_row = QHBoxLayout()
        port_row.setSpacing(6)
        self.listener_port = self._compact(QComboBox())
        self.listener_port.setToolTip(
            "Serial port of the PortaPack. It must be in normal Mayhem mode, not "
            "HackRF mode, since the console is unavailable in HackRF mode."
        )
        self.listener_button = QPushButton("Connect")
        self.listener_button.setFixedWidth(72)
        self.listener_button.clicked.connect(self._toggle_listener)
        port_row.addWidget(self.listener_port, 1)
        port_row.addWidget(self.listener_button)
        layout.addLayout(port_row)

        self.listener_status = QLabel("not connected")
        self.listener_status.setObjectName("readout")
        self.listener_status.setFont(self._mono)
        self.listener_status.setWordWrap(True)
        layout.addWidget(self.listener_status)

        self.auto_listen_check = QCheckBox("Auto listen")
        self.auto_listen_check.setToolTip(
            "Tune the listener to each new detection as it appears. It stays on a "
            "frequency while that transmission lasts, ignored frequencies are "
            "skipped, and a watched frequency always takes over.")
        layout.addWidget(self.auto_listen_check)

        self._refresh_listener_ports()
        return box

    def _stop_listening(self) -> None:
        """Halt the PortaPack receiver so audio stops."""
        if not self.listener.connected:
            return
        self.listener.stop()
        self.listener_stop.setEnabled(False)
        self._show_listener_state(self.listener.state)
        self.statusBar().showMessage("listener stopped", 3000)

    def _refresh_listener_ports(self) -> None:
        self.listener_port.clear()
        ports = portapack_link.available_ports()
        if not ports:
            self.listener_port.addItem("no serial ports", None)
            return
        for entry in ports:
            label = entry["device"]
            if entry["description"]:
                label += "  {0}".format(entry["description"][:24])
            self.listener_port.addItem(label, entry["device"])

    def _toggle_listener(self) -> None:
        if self.listener.connected:
            self.listener.disconnect()
            self.listener_status.setText("not connected")
            self.listener_button.setText("Connect")
            self.listener_stop.setEnabled(False)
            return

        device = self.listener_port.currentData()
        try:
            state = self.listener.connect(device)
        except portapack_link.PortaPackError as exc:
            self.listener_status.setText(str(exc))
            self.listener_status.setToolTip(str(exc))
            return

        self.listener_button.setText("Disconnect")
        self.listener_stop.setEnabled(False)
        self._show_listener_state(state)

    def _show_listener_state(self, state, expected_mode: str = "") -> None:
        if state.missing:
            self.listener_status.setText("connected, firmware too old")
            self.listener_status.setToolTip(state.message)
            return
        text = "{0}\n{1:.6f} MHz  {2}".format(
            state.app_name or "no app", state.frequency_hz / 1e6,
            state.modulation or "mode unknown")
        # The console can set frequency but not demodulation, so a mismatch is
        # reported for the operator to correct on the device. Without this an AM
        # airband channel tuned in NBFM is silence that looks like a dead channel.
        if expected_mode and state.modulation and state.modulation != expected_mode:
            text += "\nset {0} on the PortaPack".format(expected_mode)
        self.listener_status.setText(text)
        self.listener_status.setToolTip(
            "{0}\nport {1}\n{2}".format(state.firmware, state.port, state.message or ""))

    def _listen_to(self, frequency_hz: float, label: str = "", quiet: bool = False) -> None:
        """Hand a frequency to the listening receiver.

        The value passed is the true frequency. The sweeper's own oscillator error
        was removed before the marker existed, and the listener's error is its own
        and is corrected by its Freq Correct setting on the device.
        """
        # Quiet is for auto listen, which must never raise a dialog. A box that
        # appears on its own while the operator is working is worse than a
        # missed tune.
        if not self.listener.connected:
            if not quiet:
                QMessageBox.information(
                    self, "Listener",
                    "Connect the listener first, under Config, Listener.")
            return
        try:
            tuned = self.listener.set_frequency(frequency_hz)
        except portapack_link.PortaPackError as exc:
            if quiet:
                self.statusBar().showMessage("listener: {0}".format(exc), 5000)
            else:
                QMessageBox.warning(self, "Listener", str(exc))
            self._show_listener_state(self.listener.state)
            return
        expected = ""
        for band in self._bands:
            if band.start_hz <= frequency_hz <= band.stop_hz:
                expected = band_plan.expected_modulation(band)
                break
        self._show_listener_state(self.listener.state, expected)
        self.listener_stop.setEnabled(True)
        self.statusBar().showMessage(
            "listening {0:.6f} MHz{1}".format(tuned / 1e6,
                                              "  {0}".format(label) if label else ""), 5000)

    def _build_plan_box(self) -> QGroupBox:
        box = QGroupBox("Band plan")
        layout = QVBoxLayout(box)
        layout.setSpacing(6)

        self.region_combo = self._compact(QComboBox())
        for code, name in band_plan.list_regions():
            self.region_combo.addItem(name, code)
        self.region_combo.currentIndexChanged.connect(
            lambda _index: self._populate_presets(self.region_combo.currentData()))
        layout.addWidget(self.region_combo)

        preset_row = QHBoxLayout()
        preset_row.setSpacing(6)
        self.preset_combo = self._compact(QComboBox())
        apply_button = QPushButton("Apply")
        apply_button.setFixedWidth(64)
        apply_button.clicked.connect(self._on_apply_preset)
        preset_row.addWidget(self.preset_combo, 1)
        preset_row.addWidget(apply_button)
        layout.addLayout(preset_row)

        custom_row = QHBoxLayout()
        custom_row.setSpacing(6)
        self.custom_start = QLineEdit()
        self.custom_start.setPlaceholderText("start MHz")
        self.custom_stop = QLineEdit()
        self.custom_stop.setPlaceholderText("stop MHz")
        custom_button = QPushButton("Set")
        custom_button.setFixedWidth(64)
        custom_button.clicked.connect(self._apply_custom_range)
        custom_row.addWidget(self.custom_start, 1)
        custom_row.addWidget(self.custom_stop, 1)
        custom_row.addWidget(custom_button)
        layout.addLayout(custom_row)

        # Sweep consequences as a compact aligned block. A wide span silently
        # trades away the ability to see short transmissions, and an operator who
        # is not shown that reads an empty waterfall as an empty band.
        self.metrics_grid = QFormLayout()
        self.metrics_grid.setContentsMargins(0, 4, 0, 0)
        self.metrics_grid.setSpacing(3)
        self.metrics_grid.setLabelAlignment(Qt.AlignLeft)
        self.metric_fields = {}
        for key, label in (("segments", "Segments"), ("span", "Span"),
                           ("revisit", "Revisit"), ("burst", "Min burst"),
                           ("rbw", "RBW")):
            field = QLabel("-")
            field.setObjectName("readout")
            field.setFont(self._mono)
            self.metric_fields[key] = field
            caption = QLabel(label)
            caption.setObjectName("value")
            self.metrics_grid.addRow(caption, field)
        layout.addLayout(self.metrics_grid)

        # Present only when a plan genuinely warrants a warning, and shown in
        # full. These are the messages that say the plan cannot see short
        # transmissions, which is the last thing to hide behind a hover.
        self.warning_label = QLabel()
        self.warning_label.setObjectName("alert")
        self.warning_label.setWordWrap(True)
        self.warning_label.hide()
        layout.addWidget(self.warning_label)
        return box

    def _build_gain_box(self) -> QGroupBox:
        box = QGroupBox("Gain")
        layout = QFormLayout(box)
        layout.setSpacing(6)
        layout.setLabelAlignment(Qt.AlignLeft)

        self.amp_combo = QComboBox()
        self.amp_combo.addItems(["off", "14 dB"])
        self.amp_combo.setCurrentIndex(1 if self._initial_gain.amp_db else 0)
        self.amp_combo.setToolTip(
            "Front end amplifier. Off by default because it overloads readily in "
            "dense RF, and the loss of segment wide dynamic range usually costs "
            "more than the sensitivity it buys."
        )
        layout.addRow("Amp", self.amp_combo)

        self.lna_slider, lna_row = self._make_slider(0, 40, 8, self._initial_gain.lna_db)
        self.lna_slider.setToolTip("Intermediate frequency gain, 0 to 40 dB in 8 dB steps.")
        layout.addRow("LNA", lna_row)

        self.vga_slider, vga_row = self._make_slider(0, 62, 2, self._initial_gain.vga_db)
        self.vga_slider.setToolTip("Baseband gain, 0 to 62 dB in 2 dB steps.")
        layout.addRow("VGA", vga_row)

        gain_button = QPushButton("Apply gain")
        gain_button.setToolTip(
            "Raising gain past the point where the noise floor lifts costs dynamic "
            "range and produces false wideband detections. Detector state resets on "
            "every gain change, since a floor learned at the old setting is wrong "
            "by the gain delta."
        )
        gain_button.clicked.connect(self._apply_gain)
        layout.addRow(gain_button)
        return box

    def _build_detector_box(self) -> QGroupBox:
        box = QGroupBox("Detector")
        layout = QFormLayout(box)
        layout.setSpacing(6)
        layout.setLabelAlignment(Qt.AlignLeft)

        self.threshold_spin = QSpinBox()
        self.threshold_spin.setRange(3, 30)
        self.threshold_spin.setValue(int(self.detector.threshold_on_db))
        self.threshold_spin.setSuffix(" dB")
        self.threshold_spin.setToolTip(
            "Trigger level above the tracked noise floor. Six decibels sits near "
            "2.7 standard deviations of the PSD estimate at four averages. Lowering "
            "it without raising the averages or the confirm count reintroduces "
            "noise detections."
        )
        self.threshold_spin.valueChanged.connect(self._apply_threshold)
        layout.addRow("Trigger", self.threshold_spin)

        self.open_spin = QSpinBox()
        self.open_spin.setRange(1, 10)
        self.open_spin.setValue(self.detector.open_frames)
        self.open_spin.setToolTip(
            "Consecutive revisits a signal must be present before an event opens. "
            "This multiplies directly into the shortest burst the plan can catch."
        )
        self.open_spin.valueChanged.connect(self._apply_open_frames)
        layout.addRow("Confirm", self.open_spin)

        self.reject_check = QCheckBox("Reject persistent carriers")
        self.reject_check.setChecked(self.detector.reject_persistent)
        self.reject_check.setToolTip(
            "Suppress events from signals that are almost always present, such as "
            "fixed spurs, images, and continuous carriers. They stay visible on the "
            "trace and remain classified. Turn this off before calibrating, since "
            "broadcast carriers are permanently on."
        )
        self.reject_check.toggled.connect(self._apply_reject)
        layout.addRow(self.reject_check)
        return box

    def _build_retention_box(self) -> QGroupBox:
        box = QGroupBox("Retention")
        layout = QVBoxLayout(box)
        layout.setSpacing(6)

        self.persistence_check = QCheckBox("Persistence")
        self.persistence_check.setChecked(True)
        self.persistence_check.setToolTip(
            "Shade the trace by how often activity has occurred at each frequency "
            "and level. A frequency keyed repeatedly builds a bright solid column, "
            "a single burst leaves a faint trace, which distinguishes steady "
            "activity from a one off."
        )
        self.persistence_check.toggled.connect(self.display.set_persistence_enabled)
        layout.addWidget(self.persistence_check)

        self.hold_peaks_check = QCheckBox("Hold peaks")
        self.hold_peaks_check.setToolTip(
            "Stop the peak trace and the persistence shading decaying, so both "
            "become a permanent record of everything seen since the last clear."
        )
        self.hold_peaks_check.toggled.connect(self._apply_peak_hold)
        layout.addWidget(self.hold_peaks_check)

        self.hold_events_check = QCheckBox("Hold detections")
        self.hold_events_check.setToolTip(
            "Keep detections drawn and clickable after the transmission ends, so a "
            "transient can still be saved as a marker minutes later."
        )
        self.hold_events_check.toggled.connect(self._apply_event_hold)
        layout.addWidget(self.hold_events_check)

        hold_row = QHBoxLayout()
        hold_row.setSpacing(6)
        hold_caption = QLabel("Hold for")
        hold_caption.setObjectName("value")
        self.hold_seconds_spin = QSpinBox()
        self.hold_seconds_spin.setRange(0, 3600)
        self.hold_seconds_spin.setValue(DEFAULT_HOLD_SECONDS)
        self.hold_seconds_spin.setSuffix(" s")
        # Zero is the previous behaviour, kept as an explicit choice.
        self.hold_seconds_spin.setSpecialValueText("until cleared")
        self.hold_seconds_spin.setEnabled(False)
        self.hold_seconds_spin.setToolTip(
            "How long a detection stays drawn and clickable after its "
            "transmission ends. Zero keeps it until cleared.")
        self.hold_events_check.toggled.connect(self.hold_seconds_spin.setEnabled)
        hold_row.addWidget(hold_caption)
        hold_row.addWidget(self.hold_seconds_spin, 1)
        layout.addLayout(hold_row)

        clear_row = QHBoxLayout()
        clear_row.setSpacing(6)
        clear_button = QPushButton("Clear held")
        clear_button.clicked.connect(self._clear_held)
        self.held_label = QLabel("0")
        self.held_label.setObjectName("readout")
        self.held_label.setFont(self._mono)
        self.held_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        clear_row.addWidget(clear_button, 1)
        clear_row.addWidget(self.held_label)
        layout.addLayout(clear_row)
        return box

    def _build_calibration_box(self) -> QGroupBox:
        box = QGroupBox("Calibration")
        layout = QVBoxLayout(box)
        layout.setSpacing(6)

        raster_row = QHBoxLayout()
        raster_row.setSpacing(6)
        self.raster_combo = self._compact(QComboBox())
        for key, raster in calibrate.RASTERS.items():
            self.raster_combo.addItem(raster.name, key)
        run_button = QPushButton("Run")
        run_button.setFixedWidth(64)
        run_button.setToolTip(
            "Derive the oscillator correction from detected broadcast carriers. "
            "Select the regional preset, disable persistent rejection, and let the "
            "sweep run several seconds so each carrier averages out its modulation."
        )
        run_button.clicked.connect(self._run_calibration)
        raster_row.addWidget(self.raster_combo, 1)
        raster_row.addWidget(run_button)
        layout.addLayout(raster_row)

        self.ppm_label = QLabel("not measured")
        self.ppm_label.setObjectName("readout")
        self.ppm_label.setFont(self._mono)
        layout.addWidget(self.ppm_label)
        return box

    def _apply_peak_hold(self, held: bool) -> None:
        """Stop or resume decay of the peak trace and the persistence shading.

        Both are governed together because they answer the same question over
        different timescales. Holding one while the other fades would show a peak
        with no history behind it, or history under a peak that has moved on.
        """
        self.display.set_peak_decay(0.0 if held else DEFAULT_PEAK_DECAY_DB)
        self.display.set_persistence_decay(1.0 if held else PERSISTENCE_DECAY)

    def _apply_event_hold(self, held: bool) -> None:
        """Start or stop retaining detections past the end of a transmission."""
        if not held:
            self._held_events.clear()
            self._update_held_label()

    def _clear_held(self) -> None:
        """Discard accumulated peaks and held detections, keeping the floor.

        The noise floor estimate is left alone deliberately. It takes time to
        converge and starting a fresh observation window is no reason to throw it
        away.
        """
        self.display.clear_peak_hold()
        self._held_events.clear()
        self._update_held_label()
        self.statusBar().showMessage("held peaks and detections cleared", 3000)

    def _update_held_label(self) -> None:
        self.held_label.setText(str(len(self._held_events)))

    def _run_calibration(self) -> None:
        """Derive the oscillator correction from currently detected carriers.

        Applied to the sweep engine so subsequent tuning is corrected, and stored
        against the session so markers taken under it can be reconciled later.
        Nothing already measured is retroactively adjusted, since the correction
        is only valid from the moment it is applied.
        """
        raster_key = self.raster_combo.currentData()
        events = list(self._active_events.values()) + self.detector.active_events()

        result = calibrate.estimate_ppm(events, raster_key)

        if not result.confident:
            self.ppm_label.setText("{0} carriers, not confident".format(result.station_count))
            self.ppm_label.setToolTip(result.message)
            QMessageBox.information(self, "Calibration", result.message)
            return

        self.engine.set_ppm(result.ppm)
        self.store.set_ppm_correction(result.ppm)
        # Every tuned frequency shifts, so floors learned at the old tuning no
        # longer describe the same bins.
        self._flush_active()
        self.detector.reset()
        if self.display.composite is not None:
            self.display.composite.reset()

        self.ppm_label.setText("{0:+.2f} ppm   {1} carriers".format(
            result.ppm, result.station_count))
        self.ppm_label.setToolTip(result.summary())
        detail = "\n".join(
            "  {0:.4f} MHz  assigned {1:.4f}  offset {2:+.0f} Hz".format(
                st["measured_hz"] / 1e6, st["expected_hz"] / 1e6, st["offset_hz"]
            )
            for st in result.stations
        )
        QMessageBox.information(
            self, "Calibration applied",
            "{0}\n\nStations used:\n{1}".format(result.summary(), detail),
        )
        self.statusBar().showMessage(
            "calibration applied, {0:+.2f} ppm".format(result.ppm), 5000)

    @staticmethod
    def _make_slider(low: int, high: int, step: int, value: int) -> tuple:
        """Slider with a live numeric label, stepped to hardware granularity."""
        container = QWidget()
        row = QHBoxLayout(container)
        row.setContentsMargins(0, 0, 0, 0)

        slider = QSlider(Qt.Horizontal)
        slider.setRange(low, high)
        slider.setSingleStep(step)
        slider.setPageStep(step)
        slider.setTickInterval(step)
        slider.setValue(value)

        label = QLabel("{0} dB".format(value))
        label.setMinimumWidth(44)
        label.setObjectName("value")
        slider.valueChanged.connect(lambda v: label.setText("{0} dB".format(v)))

        row.addWidget(slider)
        row.addWidget(label)
        return slider, container

    def _build_activity_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(10)
        self.baseline_label = QLabel("no baseline")
        self.baseline_label.setObjectName("value")
        self.baseline_label.setToolTip(
            "Choose a baseline under Session, Sessions. Frequencies absent from it "
            "are then marked NEW.")
        self.new_only_check = QCheckBox("New only")
        self.new_only_check.setToolTip("Show only frequencies absent from the baseline.")
        self.new_only_check.toggled.connect(lambda _on: self._refresh_activity())
        self.show_ignored_check = QCheckBox("Show ignored")
        self.show_ignored_check.toggled.connect(lambda _on: self._refresh_activity())
        filter_row.addWidget(self.baseline_label, 1)
        filter_row.addWidget(self.new_only_check)
        filter_row.addWidget(self.show_ignored_check)
        layout.addLayout(filter_row)

        self.activity_table = QTableWidget(0, 7)
        self.activity_table.setHorizontalHeaderLabels(
            ["", "Freq MHz", "Channel", "Hits", "Air s", "Last", "SNR"]
        )
        self.activity_table.setAlternatingRowColors(True)
        self.activity_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.activity_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.activity_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.activity_table.verticalHeader().hide()
        # Every column sized to its content, so no figure is ever cut short. At
        # the narrowest dock width the table scrolls sideways instead.
        header = self.activity_table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setMinimumSectionSize(34)
        self.activity_table.setSortingEnabled(True)
        # Most recently heard first, which on arrival at a site is the question
        # being asked. Click a header to rank by hits or airtime instead.
        self.activity_table.sortByColumn(5, Qt.DescendingOrder)
        self.activity_table.setToolTip(
            "One row per frequency. Highlighted rows are transmitting now. "
            "Double click a row to save it as a marker.")
        self.activity_table.itemDoubleClicked.connect(lambda _item: self._mark_selected_activity())
        layout.addWidget(self.activity_table)

        row = QHBoxLayout()
        row.setSpacing(6)
        listen_button = QPushButton("Listen to selected")
        listen_button.clicked.connect(self._listen_selected_activity)
        mark_button = QPushButton("Save marker")
        mark_button.clicked.connect(self._mark_selected_activity)
        delete_button = QPushButton("Delete")
        delete_button.setToolTip(
            "Remove the selected frequency and its recorded detections from this "
            "session. Markers are not affected.")
        delete_button.clicked.connect(self._delete_selected_activity)
        row.addWidget(listen_button, 1)
        row.addWidget(mark_button)
        row.addWidget(delete_button)
        layout.addLayout(row)

        flag_row = QHBoxLayout()
        flag_row.setSpacing(6)
        watch_button = QPushButton("Watch")
        watch_button.setToolTip(
            "Alert whenever the selected frequency goes active. Press again to stop "
            "watching. The list is kept across sessions.")
        watch_button.clicked.connect(lambda: self._toggle_flag("watch"))
        ignore_button = QPushButton("Ignore")
        ignore_button.setToolTip(
            "Hide the selected frequency from this table and from auto listen. It "
            "is still recorded. Tick Show ignored to bring it back, then press "
            "Ignore again.")
        ignore_button.clicked.connect(lambda: self._toggle_flag("ignore"))
        park_button = QPushButton("Park")
        park_button.setToolTip(
            "Stop sweeping the plan and stay on the selected frequency, for short "
            "bursts and for a live level meter.")
        park_button.clicked.connect(self._park_selected_activity)
        flag_row.addWidget(watch_button)
        flag_row.addWidget(ignore_button)
        flag_row.addWidget(park_button)
        layout.addLayout(flag_row)
        return page

    def _status_of(self, record: Dict) -> str:
        """watch, ignore, new, or empty, for one activity record."""
        flag = report.flag_for(record, self._flags)
        if flag is not None:
            return flag["kind"]
        if self._baseline is not None and not any(
                report.same_emitter(record, known) for known in self._baseline):
            return "new"
        return ""

    def _toggle_flag(self, kind: str) -> None:
        """Put the selected frequency on the watch or ignore list, or take it off."""
        record = self._selected_activity()
        if not record:
            return
        existing = report.flag_for(record, self._flags)
        if existing is not None:
            self.store.clear_flag(existing["id"])
        if existing is None or existing["kind"] != kind:
            self.store.set_flag(kind, record["center_hz"], record["channel"])
        self._flags = self.store.list_flags()
        self._refresh_activity()

    def _park_selected_activity(self) -> None:
        record = self._selected_activity()
        if record:
            self._park_on(record["center_hz"], record["channel"])

    def _park_on(self, hz: float, label: str = "") -> None:
        """Hold the sweep on one frequency.

        A plan of one dwell centred on the frequency replaces the band plan, so
        the frequency is revisited every few milliseconds rather than once per
        rotation. The plan being left is kept and comes back on resume.
        """
        saved = self._park["saved"] if self._park else (
            list(self._segments), self._last_metrics)
        low = max(band_plan.HACKRF_MIN_HZ, int(hz) - PARK_BELOW_HZ)
        high = min(band_plan.HACKRF_MAX_HZ, int(hz) + PARK_ABOVE_HZ)
        # The band keeps its name so antenna notes and channel names still apply.
        name = next((band.name for band in self._bands
                     if band.start_hz <= hz <= band.stop_hz), "Parked")
        segments = band_plan.plan_segments([band_plan.Band(name, low, high)])
        metrics = band_plan.sweep_metrics(segments)

        self._park = {"hz": float(hz), "saved": saved, "peak": 0.0}
        self._install_plan(segments, metrics)
        self.park_label.setText("PARKED  {0:.4f} MHz  {1}   revisit {2:.0f} ms".format(
            hz / 1e6, label or "", metrics.revisit_ms))
        self.park_strip.show()

    def _resume_sweep(self) -> None:
        """Leave park and return to the plan that was being swept."""
        if self._park is None:
            return
        segments, metrics = self._park["saved"]
        self._leave_park()
        self._install_plan(segments, metrics)

    def _leave_park(self) -> None:
        self._park = None
        self.park_strip.hide()

    def _update_park_meter(self) -> None:
        """Level of the parked frequency over the noise floor, and its peak."""
        composite = self.display.composite
        col = composite.hz_to_col(self._park["hz"]) if composite else None
        if col is None:
            return
        # A few columns either side, so a kilohertz of drift or modulation does
        # not move the signal off the one column being read.
        low, high = max(0, int(col) - 3), int(col) + 4
        level = float(np.max(composite.current[low:high]))
        over = max(0.0, level - float(np.median(composite.floor[low:high])))
        self._park["peak"] = max(self._park["peak"], over)
        self.park_meter.setValue(int(min(PARK_METER_MAX_DB, over)))
        self.park_peak.setText("{0:.0f} dBFS   peak {1:.0f} dB".format(level, self._park["peak"]))

    def _delete_selected_activity(self) -> None:
        """Remove one activity row and the detections it was built from.

        Deleted from the database as well as the table, since a row removed from
        the table alone would return the next time the session was loaded. A
        frequency that is still transmitting will reappear with its next
        detection, which is correct, as that is new activity.
        """
        record = self._selected_activity()
        if not record:
            return
        self.store.delete_events(record["channel"], record["center_hz"],
                                 report.ACTIVITY_MATCH_HZ)
        self._activity = [r for r in self._activity if r is not record]
        self._refresh_activity()
        self.statusBar().showMessage(
            "deleted {0:.4f} MHz from activity".format(record["center_hz"] / 1e6), 3000)

    def _selected_activity(self) -> Optional[Dict]:
        row = self.activity_table.currentRow()
        if row < 0:
            return None
        # The cell holds the record's position, not the record. Qt hands back a
        # copy of any dict stored in an item, and a copy cannot be matched
        # against the list it came from.
        index = self.activity_table.item(row, 0).data(Qt.UserRole)
        if index is None or not 0 <= index < len(self._activity):
            return None
        return self._activity[index]

    def _listen_selected_activity(self) -> None:
        record = self._selected_activity()
        if record:
            self._listen_to(record["center_hz"], record["channel"] or record["band_name"])

    def _mark_selected_activity(self) -> None:
        """Save the selected frequency as a marker, carrying its measurements."""
        record = self._selected_activity()
        if not record:
            return
        self._save_marker({
            "center_hz": record["center_hz"],
            "channel": record["channel"],
            "occupied_bw_hz": record["occupied_bw_hz"],
            "peak_dbfs": record["peak_dbfs"],
            "floor_dbfs": record["floor_dbfs"],
            "snr_db": record["best_snr_db"],
            "first_seen": record["first_seen"],
            "last_seen": record["last_seen"],
            "duration_s": record["airtime_s"],
            "frame_count": record["hits"],
            "classification": record["classification"],
            "band_name": record["band_name"],
            "antenna_note": record["antenna_note"],
        })

    def _refresh_activity(self) -> None:
        """Redraw the activity table from the records, keeping sort and selection."""
        self._activity_dirty = False
        table = self.activity_table
        selected = self._selected_activity()

        # Sorting is suspended while rows are written. Left on, the table
        # reorders after every cell and the remaining cells of that row land on
        # whichever row has taken its place.
        table.setSortingEnabled(False)
        new_only = self.new_only_check.isChecked()
        show_ignored = self.show_ignored_check.isChecked()
        shown = []
        for index, record in enumerate(self._activity):
            status = self._status_of(record)
            if status == "ignore" and not show_ignored:
                continue
            if new_only and status != "new":
                continue
            shown.append((index, record, status))

        table.setRowCount(len(shown))
        live = QBrush(QColor("#4ec9b0"))
        marks = {"new": ("NEW", "#e0a84a"), "watch": ("WATCH", "#e05c5c"),
                 "ignore": ("IGN", "#6b7382"), "": ("", None)}
        for row, (index, record, status) in enumerate(shown):
            text, colour = marks[status]
            cells = [
                SortItem(text, {"watch": 0, "new": 1, "": 2, "ignore": 3}[status]),
                SortItem("{0:.4f}".format(record["center_hz"] / 1e6), record["center_hz"]),
                QTableWidgetItem(record["channel"]),
                SortItem(str(record["hits"]), record["hits"]),
                SortItem("{0:.1f}".format(record["airtime_s"]), record["airtime_s"]),
                SortItem(local_clock(record["last_seen"]), record["last_seen"]),
                SortItem("{0:.0f}".format(record["best_snr_db"]), record["best_snr_db"]),
            ]
            cells[0].setData(Qt.UserRole, index)
            for column, item in enumerate(cells):
                item.setToolTip("{0}   {1:.1f} kHz wide   first heard {2}".format(
                    record["band_name"], record["occupied_bw_hz"] / 1e3,
                    local_clock(record["first_seen"])))
                if record["active"]:
                    item.setForeground(live)
                table.setItem(row, column, item)
            if colour:
                cells[0].setForeground(QBrush(QColor(colour)))
        table.setSortingEnabled(True)

        if selected is not None:
            for row in range(table.rowCount()):
                if self._activity[table.item(row, 0).data(Qt.UserRole)] is selected:
                    table.selectRow(row)
                    break

    def _build_markers_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        self.markers_table = QTableWidget(0, 4)
        self.markers_table.setHorizontalHeaderLabels(["Label", "Freq MHz", "Channel", "Seen"])
        self.markers_table.verticalHeader().hide()
        self.markers_table.setToolTip("Double click a marker to edit its label and notes.")
        self.markers_table.itemDoubleClicked.connect(lambda _item: self._edit_marker())
        self.markers_table.setAlternatingRowColors(True)
        self.markers_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.markers_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.markers_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.markers_table)

        # Listen and Stop together, since tuning and silencing happen from the
        # same place. Stop is disabled until something is actually being heard.
        listen_row = QHBoxLayout()
        listen_row.setSpacing(6)
        listen_button = QPushButton("Listen to selected")
        listen_button.clicked.connect(self._listen_selected_marker)
        self.listener_stop = QPushButton("Stop")
        self.listener_stop.setFixedWidth(72)
        self.listener_stop.setEnabled(False)
        self.listener_stop.clicked.connect(self._stop_listening)
        listen_row.addWidget(listen_button, 1)
        listen_row.addWidget(self.listener_stop)
        layout.addLayout(listen_row)

        row = QHBoxLayout()
        row.setSpacing(6)
        edit_button = QPushButton("Edit")
        edit_button.clicked.connect(self._edit_marker)
        clip_button = QPushButton("Record clip")
        clip_button.setToolTip(
            "Record {0:.0f} seconds of raw IQ from the sweep segment containing the "
            "selected marker, beside the session database. The clip is deleted with "
            "the marker, and when a report is generated.".format(CLIP_SECONDS))
        clip_button.clicked.connect(self._record_clip)
        park_button = QPushButton("Park")
        park_button.setToolTip("Stop sweeping the plan and stay on the selected marker.")
        park_button.clicked.connect(self._park_selected_marker)
        delete_button = QPushButton("Delete")
        delete_button.clicked.connect(self._delete_marker)
        row.addWidget(edit_button)
        row.addWidget(clip_button)
        row.addWidget(park_button)
        row.addWidget(delete_button)
        layout.addLayout(row)
        return page

    def _park_selected_marker(self) -> None:
        marker = self._selected_marker()
        if marker is not None:
            self._park_on(marker["center_hz"], marker["label"])

    def _selected_marker(self) -> Optional[Dict]:
        row = self.markers_table.currentRow()
        if row < 0:
            return None
        marker_id = self.markers_table.item(row, 0).data(Qt.UserRole)
        for marker in self.store.list_markers():
            if marker["id"] == marker_id:
                return marker
        return None

    def _edit_marker(self) -> None:
        marker = self._selected_marker()
        if marker is None:
            return
        dialog = MarkerDialog(marker, self, label=marker["label"], notes=marker["notes"] or "")
        if dialog.exec() != QDialog.Accepted:
            return
        label, notes = dialog.values()
        if label:
            self.store.update_marker(marker["id"], label, notes)
            self._refresh_markers()

    def _record_clip(self, path: Optional[str] = None) -> None:
        """Record a short raw IQ clip of the segment holding the selected marker.

        One segment for a few seconds rather than the whole plan until stopped.
        That is small enough to keep as evidence against a marker, and it replays
        through --replay as a plan of its own.
        """
        marker = self._selected_marker()
        if marker is None:
            return
        segment = None
        for candidate in self._segments:
            if candidate.usable_start_hz <= marker["center_hz"] <= candidate.usable_stop_hz:
                segment = candidate
                break
        if segment is None:
            QMessageBox.information(self, "Record clip",
                                    "That marker is outside the band plan being swept.")
            return
        if self.engine.recorder is not None:
            QMessageBox.information(self, "Record clip", "A recording is already running.")
            return

        if not path:
            path = os.path.join(
                os.path.dirname(os.path.abspath(self.store.path)),
                "clip_{0:.4f}MHz_{1}.iq".format(
                    marker["center_hz"] / 1e6, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())))
        try:
            recorder = IQRecorder(
                path, [segment], gain=self._current_gain().to_dict(),
                max_seconds=CLIP_SECONDS, max_bytes=CLIP_MAX_BYTES,
                notes="clip for marker {0} at {1:.6f} MHz".format(
                    marker["label"], marker["center_hz"] / 1e6))
        except OSError as exc:
            QMessageBox.warning(self, "Record clip", str(exc))
            return
        self.engine.set_recorder(recorder)
        self.store.save_clip(path, marker["id"])
        self.statusBar().showMessage("recording clip to {0}".format(path), 6000)

    def _build_session_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 8, 10, 10)
        layout.setSpacing(10)

        details = QGroupBox("Details")
        form = QFormLayout(details)
        form.setSpacing(6)
        form.setLabelAlignment(Qt.AlignLeft)
        self.session_fields = {}
        for key, caption, hint in (
                ("name", "Name", ""), ("country", "Country", ""), ("site", "Site", ""),
                ("operator", "Operator", ""), ("antenna", "Antenna", ""),
                ("position", "Position", "latitude, longitude"), ("notes", "Notes", "")):
            field = QLineEdit()
            field.setPlaceholderText(hint)
            self.session_fields[key] = field
            form.addRow(caption, field)
        save_button = QPushButton("Save details")
        save_button.clicked.connect(self._save_session_details)
        form.addRow(save_button)
        layout.addWidget(details)

        earlier = QGroupBox("Sessions")
        earlier_layout = QVBoxLayout(earlier)
        earlier_layout.setSpacing(6)
        self.session_combo = self._compact(QComboBox())
        resume_button = QPushButton("Resume selected")
        resume_button.setToolTip(
            "Continue an earlier session. Its markers and activity come back and "
            "new records are added to it.")
        resume_button.clicked.connect(self._resume_selected_session)
        baseline_button = QPushButton("Use as baseline")
        baseline_button.setToolTip(
            "Treat the selected session as normal for this site. Frequencies it "
            "did not hear are marked NEW on the Activity tab. Select the current "
            "session to clear the baseline.")
        baseline_button.clicked.connect(self._set_baseline)
        compare_button = QPushButton("Compare")
        compare_button.setToolTip(
            "List what this session heard that the selected one did not, and what "
            "the selected one heard that this one has not.")
        compare_button.clicked.connect(self._compare_selected_session)
        earlier_layout.addWidget(self.session_combo)
        earlier_layout.addWidget(resume_button)
        pair = QHBoxLayout()
        pair.setSpacing(6)
        pair.addWidget(baseline_button)
        pair.addWidget(compare_button)
        earlier_layout.addLayout(pair)
        layout.addWidget(earlier)

        position = QGroupBox("GPS")
        position_layout = QVBoxLayout(position)
        position_layout.setSpacing(6)
        self.gps_check = QCheckBox("Use gpsd")
        self.gps_check.setToolTip(
            "Stamp every detection and marker with the position from a gpsd running "
            "on this host. Map exports then place each frequency where it was "
            "heard strongest.")
        self.gps_check.toggled.connect(self._apply_gps)
        self.gps_status = QLabel("off")
        self.gps_status.setObjectName("readout")
        self.gps_status.setFont(self._mono)
        position_layout.addWidget(self.gps_check)
        position_layout.addWidget(self.gps_status)
        layout.addWidget(position)

        export = QGroupBox("Export")
        export_layout = QVBoxLayout(export)
        export_layout.setSpacing(6)
        for caption, kind in (("Report", "report"), ("Markers CSV", "markers"),
                              ("Activity CSV", "activity"), ("Map KML", "kml"),
                              ("Map GeoJSON", "geojson")):
            button = QPushButton(caption)
            button.clicked.connect(lambda _checked=False, k=kind: self._export(k))
            export_layout.addWidget(button)
        layout.addWidget(export)
        layout.addStretch(1)
        return page

    def _load_session_view(self) -> None:
        """Point the Session, Activity, and Markers tabs at the active session."""
        session = self.store.get_session()
        for key in ("name", "country", "site", "operator", "antenna", "notes"):
            self.session_fields[key].setText(str(session.get(key) or ""))
        position = ""
        if session.get("latitude") is not None and session.get("longitude") is not None:
            position = "{0:.5f}, {1:.5f}".format(session["latitude"], session["longitude"])
        self.session_fields["position"].setText(position)

        self.session_combo.clear()
        for entry in self.store.list_sessions():
            self.session_combo.addItem(
                "{0}   {1} markers, {2} detections, {3} captures{4}".format(
                    entry["name"], entry["marker_count"], entry["event_count"],
                    entry["screenshot_count"],
                    "   current" if entry["id"] == self.store.session_id else ""),
                entry["id"])

        self._baseline = None
        self.baseline_label.setText("no baseline")
        baseline = self.store.get_session(session.get("baseline_id")) if session.get(
            "baseline_id") else {}
        if baseline:
            self._baseline = report.summarize(self.store.list_events(baseline["id"]))
            self.baseline_label.setText("baseline  {0}".format(baseline["name"]))

        self._activity = report.summarize(self.store.list_events())
        self._refresh_activity()
        self._refresh_markers()

    def _set_baseline(self) -> None:
        """Compare this session against the selected one from here on."""
        session_id = self.session_combo.currentData()
        if session_id is None:
            return
        # Choosing the session against itself is how the baseline is cleared.
        self.store.update_session(
            {"baseline_id": None if session_id == self.store.session_id else session_id})
        self._load_session_view()
        self.statusBar().showMessage(self.baseline_label.text(), 4000)

    def _compare_selected_session(self) -> None:
        session_id = self.session_combo.currentData()
        if session_id is None or session_id == self.store.session_id:
            QMessageBox.information(self, "Compare", "Select a different session to compare with.")
            return
        other = self.store.get_session(session_id)
        then = report.summarize(self.store.list_events(session_id))
        CompareDialog(
            "{0} against {1}".format(self.store.get_session().get("name", ""), other["name"]),
            report.compare(self._activity, then), then, self).exec()

    def _apply_gps(self, enabled: bool) -> None:
        if enabled:
            self.gps.start()
        else:
            self.gps.stop()
        self.gps_status.setText(self.gps.status())

    def _save_session_details(self) -> None:
        fields = {key: self.session_fields[key].text().strip()
                  for key in ("name", "country", "site", "operator", "antenna", "notes")}
        if not fields["name"]:
            QMessageBox.warning(self, "Session", "A session needs a name.")
            return
        position = self.session_fields["position"].text().strip()
        fields["latitude"] = fields["longitude"] = None
        if position:
            try:
                latitude, longitude = (float(part) for part in position.split(","))
                if not (-90.0 <= latitude <= 90.0 and -180.0 <= longitude <= 180.0):
                    raise ValueError
            except ValueError:
                QMessageBox.warning(self, "Session",
                                    "Position is latitude, longitude in decimal degrees.")
                return
            fields["latitude"], fields["longitude"] = latitude, longitude
        self.store.update_session(fields)
        # Who and where carry over to the next session on this kit. The name,
        # notes, and position belong to this one alone.
        for key in ("country", "site", "operator", "antenna"):
            self._settings.setValue("meta/{0}".format(key), fields[key])
        self._load_session_view()
        self.statusBar().showMessage("session details saved", 3000)

    def _resume_selected_session(self) -> None:
        session_id = self.session_combo.currentData()
        if session_id is None or session_id == self.store.session_id:
            return
        self._flush_active()
        self.store.flush()
        if self.store.resume_session(session_id):
            self._held_events.clear()
            self._update_held_label()
            self._load_session_view()
            self.statusBar().showMessage(
                "resumed {0}".format(self.store.get_session().get("name", "")), 4000)

    def _export(self, kind: str, path: Optional[str] = None) -> None:
        """Write the report or one of the CSV exports for the active session."""
        self.store.flush()
        session = self.store.get_session()
        extension = {"report": "docx", "kml": "kml", "geojson": "geojson"}.get(kind, "csv")
        if not path:
            suggested = os.path.join(
                os.path.dirname(os.path.abspath(self.store.path)),
                "{0}_{1}.{2}".format(session.get("name", "session"),
                                     "map" if kind in ("kml", "geojson") else kind, extension))
            path, _ = QFileDialog.getSaveFileName(
                self, "Export", suggested, "{0} (*.{1})".format(extension.upper(), extension))
            if not path:
                return
        try:
            if kind == "report":
                report.export_docx(self.store, path, image_png=self.display.capture_png())
                # The pictures are in the report now, so the copies held with
                # the session are dropped, along with the session's clip files.
                # Only after the report is on disk.
                self.store.clear_screenshots()
                self._remove_clips()
                self._load_session_view()
            elif kind == "markers":
                report.export_markers_csv(self.store, path)
            elif kind == "activity":
                report.export_activity_csv(self.store, path)
            else:
                writer = report.export_kml if kind == "kml" else report.export_geojson
                if writer(self.store, path) == 0:
                    QMessageBox.information(
                        self, "Export",
                        "Nothing could be placed on a map. Turn on GPS, or enter a "
                        "position under Session, Details.")
        except (OSError, ImportError) as exc:
            QMessageBox.warning(self, "Export", str(exc))
            return
        self.statusBar().showMessage("exported {0}".format(path), 6000)

    def _listen_selected_marker(self) -> None:
        marker = self._selected_marker()
        if marker is not None:
            self._listen_to(marker["center_hz"], marker["label"])

    def _start_worker(self) -> None:
        """Move the processing worker onto its own QThread and start it."""
        self.worker_thread = QThread()
        self.worker = ProcessingWorker(self.engine.queue, self.detector)
        self.worker.moveToThread(self.worker_thread)
        self.worker_thread.started.connect(self.worker.run)
        self.worker.frame_ready.connect(self._on_frame)
        self.worker.events_changed.connect(self._on_events)
        self.worker.error.connect(self._on_worker_error)
        self.worker_thread.start()

    def _populate_presets(self, region: str) -> None:
        self.preset_combo.clear()
        for preset in band_plan.list_presets(region):
            self.preset_combo.addItem(preset.name, preset.key)
        self._refresh_channel_bands()

    def _refresh_channel_bands(self) -> None:
        """Choose which bands name channels for the plan in force.

        The plan's own bands where they carry a numbering. A generic plan such as
        a custom range or the handheld tuning range has none, so it borrows the
        numbering of the selected region, which is what the operator has said
        they are standing in.
        """
        named = [band for band in self._bands if band.channels]
        if not named:
            region = self.region_combo.currentData()
            named = [band for preset in band_plan.list_presets(region)
                     for band in preset.bands if band.channels]
        self._channel_bands = named
        self.display.channel_lookup = lambda hz: band_plan.channel_name(hz, self._channel_bands)

    def _tag(self, event: Dict) -> Dict:
        """Attach the channel name to a detection."""
        event["channel"] = band_plan.channel_name(
            float(event.get("center_mean_hz") or event["center_hz"]), self._channel_bands)
        return event

    def _on_apply_preset(self) -> None:
        key = self.preset_combo.currentData()
        if key:
            self._apply_preset(key)

    def _apply_preset(self, key: str, initial: bool = False) -> None:
        """Switch the band plan, resetting display and detector state."""
        try:
            segments, metrics = band_plan.plan_from_preset(key)
        except (KeyError, ValueError) as exc:
            QMessageBox.warning(self, "Band plan", str(exc))
            return

        self.preset_key = key
        preset = band_plan.get_preset(key)
        # Choosing a plan while parked ends the park without going back to the
        # plan that was parked from.
        self._leave_park()

        if initial:
            self.region_combo.setCurrentIndex(max(0, self.region_combo.findData(preset.region)))
            self._populate_presets(preset.region)
            index = self.preset_combo.findData(key)
            if index >= 0:
                self.preset_combo.setCurrentIndex(index)

        self._bands = list(preset.bands)
        self._settings.setValue("plan/preset", key)
        self.store.update_session({"preset_key": key})
        # The broadcast grid follows the region, so calibration does not depend
        # on the operator knowing that Japan and the Americas differ.
        raster = self.raster_combo.findData(calibrate.recommended_raster(preset.region, key))
        if raster >= 0:
            self.raster_combo.setCurrentIndex(raster)

        # Antenna notes travel with the band so that events and markers record
        # what was connected when a level was measured.
        self.detector.antenna_notes = {
            band.name: band.antenna_note for band in preset.bands
        }
        self._install_plan(segments, metrics)

    def _apply_custom_range(self) -> None:
        """Apply an operator entered range in MHz."""
        try:
            start_hz = int(float(self.custom_start.text()) * 1e6)
            stop_hz = int(float(self.custom_stop.text()) * 1e6)
        except ValueError:
            QMessageBox.warning(self, "Range", "Enter start and stop in MHz.")
            return

        try:
            segments, metrics = band_plan.plan_from_custom_range(start_hz, stop_hz)
        except ValueError as exc:
            QMessageBox.warning(self, "Range", str(exc))
            return

        self.preset_key = "custom"
        self._leave_park()
        self._bands = []
        self.store.update_session({"preset_key": "custom {0:.3f} to {1:.3f} MHz".format(
            start_hz / 1e6, stop_hz / 1e6)})
        self.detector.antenna_notes = {}
        self._install_plan(segments, metrics)

    def _install_plan(self, segments: List, metrics) -> None:
        """Push a new segment plan to the engine, display, and detector."""
        # Transmissions still open under the old plan are written out first.
        # Their record would otherwise be lost with the detector state.
        self._flush_active()
        self._segments = list(segments)
        self._last_metrics = metrics
        self._refresh_channel_bands()
        self.engine.set_segments(segments)
        self.display.set_plan(segments)
        # State learned under the previous plan describes different frequencies
        # and different sample rates, so it is discarded rather than carried over.
        # The activity table is kept, since it is the record of the session and
        # not of one plan.
        self.detector.reset()
        self._held_events.clear()
        self._update_held_label()

        self.metric_fields["segments"].setText("{0}".format(metrics.segment_count))
        self.metric_fields["span"].setText("{0:.1f} MHz".format(metrics.total_span_hz / 1e6))
        self.metric_fields["revisit"].setText("{0:.0f} ms".format(metrics.revisit_ms))
        self.metric_fields["burst"].setText("{0:.0f} ms".format(metrics.min_reliable_burst_ms))
        self.metric_fields["rbw"].setText("{0:.0f} Hz".format(metrics.coarsest_rbw_hz))

        if metrics.warnings:
            self.warning_label.setText("\n\n".join(metrics.warnings))
            self.warning_label.show()
        else:
            self.warning_label.hide()
        self._refresh_markers()

    def _current_gain(self) -> GainProfile:
        return GainProfile(
            amp_db=14 if self.amp_combo.currentIndex() == 1 else 0,
            lna_db=self.lna_slider.value(),
            vga_db=self.vga_slider.value(),
        ).clamp()

    def _apply_gain(self) -> None:
        gain = self._current_gain()
        self.engine.set_gain(gain)
        self._settings.setValue("gain/amp", bool(gain.amp_db))
        self._settings.setValue("gain/lna", gain.lna_db)
        self._settings.setValue("gain/vga", gain.vga_db)
        self._flush_active()
        # Every level in the frame shifts by the gain delta, so a floor learned at
        # the old setting is wrong by that amount and would blind or flood the
        # detector until it reconverged.
        self.detector.reset()
        if self.display.composite is not None:
            self.display.composite.reset()
        self.statusBar().showMessage("gain applied, detector reset", 3000)

    def _apply_threshold(self, value: int) -> None:
        self.detector.threshold_on_db = float(value)
        self.detector.threshold_off_db = float(value) - 2.0

    def _apply_open_frames(self, value: int) -> None:
        self.detector.open_frames = int(value)

    def _apply_reject(self, enabled: bool) -> None:
        self.detector.reject_persistent = bool(enabled)

    @Slot(object, object)
    def _on_frame(self, frame, floor) -> None:
        self.display.ingest(frame, floor)

    @Slot(dict)
    def _on_events(self, result: Dict) -> None:
        for event in result["opened"]:
            self._active_events[event["event_id"]] = self._tag(event)
            record = report.merge_activity(self._activity, event, closed=False, count_hit=True)
            self._activity_dirty = True
            self._react_to_opened(event, self._status_of(record))
        for event in result["closed"]:
            if self._active_events.pop(event["event_id"], None) is None:
                # Opened before the last flush and already written out by it.
                continue
            self._record_closed(self._tag(event))
            if self.hold_events_check.isChecked():
                held = dict(event)
                held["classification"] = "held"
                # Timed from the moment it was held rather than from the event's
                # own timestamps, which in a replay belong to the original capture.
                held["held_at"] = time.time()
                self._held_events[event["event_id"]] = held
                # Oldest shed first, so a long session keeps the most recent
                # activity rather than the first few minutes of it.
                while len(self._held_events) > MAX_HELD_EVENTS:
                    oldest = min(self._held_events,
                                 key=lambda k: self._held_events[k]["last_seen"])
                    del self._held_events[oldest]
                self._update_held_label()

    def _react_to_opened(self, event: Dict, status: str) -> None:
        """Raise the watch alert and drive auto listen for a new transmission."""
        hz = float(event.get("center_mean_hz") or event["center_hz"])
        name = event.get("channel") or "{0:.4f} MHz".format(hz / 1e6)
        if status == "watch":
            QApplication.beep()
            self.watch_label.setText("WATCH  {0}  active {1}   ".format(
                name, local_clock(time.time())))

        if status == "ignore" or not self.auto_listen_check.isChecked():
            return
        if not self.listener.connected:
            return
        now = time.time()
        # Stay with a transmission until it ends and for a short hang time after
        # tuning. A watched frequency is the one thing allowed to interrupt.
        busy = (self._auto_event_id in self._active_events
                or now - self._auto_tuned_at < AUTO_LISTEN_HANG_S)
        if busy and status != "watch":
            return
        self._auto_event_id = event["event_id"]
        self._auto_tuned_at = now
        self._listen_to(hz, name, quiet=True)

    def _record_closed(self, event: Dict) -> None:
        """Add a finished transmission to the activity table and the database."""
        # Stamped with where the kit is as the transmission ends.
        fix = self.gps.fix()
        if fix and event.get("latitude") is None:
            event.update(fix)
        report.merge_activity(self._activity, event, closed=True, count_hit=False)
        self._activity_dirty = True
        self.store.save_event(event)

        if len(self._activity) > MAX_ACTIVITY_ROWS:
            idle = [r for r in self._activity if not r["active"]]
            if idle:
                self._activity.remove(min(idle, key=lambda r: (r["hits"], r["last_seen"])))

    def _flush_active(self) -> None:
        """Write out transmissions still open, ahead of a detector reset.

        A reset discards open events without ever reporting them closed. The
        detector's current measurement is used rather than the snapshot taken
        when each one opened, so the recorded duration is the real one.
        """
        current = {event["event_id"]: event for event in self.detector.active_events()}
        for event_id, opened in list(self._active_events.items()):
            self._record_closed(self._tag(current.get(event_id, opened)))
        self._active_events.clear()

    @Slot(str)
    def _on_worker_error(self, message: str) -> None:
        self.statusBar().showMessage(message, 5000)

    def _on_hover(self, info: Dict) -> None:
        """Update the frequency readout from a pointer position."""
        self._last_hover = info
        self.readout.setText(
            "{0:.6f} MHz   {1}level {2:.1f}   peak {3:.1f}   "
            "floor {4:.1f} dBFS   RBW {5:.0f} Hz   {6}".format(
                info["hz"] / 1e6,
                "{0}   ".format(info["channel"]) if info["channel"] else "",
                info["level_dbfs"], info["peak_dbfs"],
                info["floor_dbfs"], info["rbw_hz"], info["band_name"],
            )
        )

    def _on_marker_requested(self, hz: float) -> None:
        """Bind a click to the nearest active detection, or to the raw cursor.

        The detected event is preferred because it carries measured center
        frequency and occupied bandwidth, whereas the click carries only wherever
        the pointer happened to land. Matching tolerance scales with the event's
        own occupied bandwidth so that a wide signal is clickable across its whole
        width and a narrow one is not captured from far away.
        """
        best = None
        best_distance = None
        # Held detections are searched alongside active ones. A retained spike
        # that cannot be clicked is a picture rather than a record, which defeats
        # the point of retaining it.
        #
        # The snap tolerance is capped hard. It was previously the event's own
        # occupied bandwidth, which meant a detection with an absurdly wide
        # measured bandwidth would match a click hundreds of megahertz away and
        # save that far-off detection instead of the frequency actually clicked.
        # A click should only ever bind to a detection it lands within or very
        # near, so the tolerance never exceeds a small fixed window regardless of
        # how wide the detection claims to be.
        SNAP_MAX_HZ = 50_000
        candidates = list(self._active_events.values()) + list(self._held_events.values())
        for event in candidates:
            bw = max(event.get("occupied_bw_hz", 0.0), 5000.0)
            tolerance = min(bw, SNAP_MAX_HZ)
            distance = abs(event["center_hz"] - hz)
            if distance <= tolerance and (best_distance is None or distance < best_distance):
                best = event
                best_distance = distance

        if best is None:
            info = self._last_hover or {}
            best = {
                "center_hz": hz,
                "occupied_bw_hz": 0.0,
                "peak_dbfs": info.get("level_dbfs", 0.0),
                "floor_dbfs": info.get("floor_dbfs", 0.0),
                "snr_db": info.get("level_dbfs", 0.0) - info.get("floor_dbfs", 0.0),
                "first_seen": time.time(),
                "last_seen": time.time(),
                "duration_s": 0.0,
                "frame_count": 0,
                "classification": "manual",
                "band_name": info.get("band_name", ""),
                "antenna_note": "",
            }
        self._save_marker(self._tag(dict(best)))

    def _capture(self, caption: Optional[str] = None) -> None:
        """Save a picture of the display to the session, for the report."""
        # Taken before the caption prompt opens, so the picture is of the moment
        # the button was pressed and not of whatever arrived while typing.
        png = self.display.capture_png()
        if caption is None:
            caption, accepted = QInputDialog.getText(self, "Capture", "Caption")
            if not accepted:
                return
        self.store.save_screenshot(png, caption.strip())
        self.statusBar().showMessage("capture saved to the session", 3000)

    def _save_marker(self, event: Dict) -> None:
        fix = self.gps.fix()
        if fix and event.get("latitude") is None:
            event = dict(event, **fix)
        # The display as it stands at the moment of marking, taken before the
        # dialog opens. This is the picture that goes beside the marker in the
        # report, and by the time the label is typed the signal may be gone.
        png = self.display.capture_png()
        dialog = MarkerDialog(event, self)
        if dialog.exec() != QDialog.Accepted:
            return
        label, notes = dialog.values()
        if not label:
            return
        try:
            marker_id = self.store.save_marker(label, event, notes)
            self.store.save_screenshot(png, label, marker_id=marker_id)
        except RuntimeError as exc:
            QMessageBox.warning(self, "Marker", str(exc))
            return
        self._refresh_markers()
        self.statusBar().showMessage("marker saved: {0}".format(label), 3000)

    def _refresh_markers(self) -> None:
        markers = self.store.list_markers()
        self.markers_table.setRowCount(len(markers))
        for row, marker in enumerate(markers):
            cells = [
                marker["label"],
                "{0:.6f}".format(marker["center_hz"] / 1e6),
                marker.get("channel") or "",
                local_clock(marker.get("last_seen") or marker.get("created_at")),
            ]
            for column, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if column == 0:
                    item.setData(Qt.UserRole, marker["id"])
                    item.setToolTip(marker.get("notes") or "")
                self.markers_table.setItem(row, column, item)
        self.display.show_saved_markers(markers)

    def _delete_marker(self) -> None:
        row = self.markers_table.currentRow()
        if row < 0:
            return
        marker_id = self.markers_table.item(row, 0).data(Qt.UserRole)
        # Everything recorded for the marker goes with it. Its picture is removed
        # by the database, its clip files are removed here.
        self._remove_clips(marker_id)
        self.store.delete_marker(marker_id)
        self._refresh_markers()

    def _remove_clips(self, marker_id: Optional[int] = None) -> int:
        """Delete clip files for one marker, or for the whole session.

        A clip still being written is stopped first. Deleting the file out from
        under the recorder would leave it writing to a file with no name.
        """
        recorder = self.engine.recorder
        if recorder is not None:
            paths = {clip["path"] for clip in self.store.list_clips(marker_id)}
            if os.path.abspath(recorder.path) in paths:
                self.engine.set_recorder(None)
                recorder.stop()
        return self.store.remove_clips(marker_id)

    def _redraw(self) -> None:
        if self.pause_button.isChecked():
            return
        self.display.redraw(threshold_offset_db=self.detector.threshold_on_db)
        # Held detections are drawn under the active ones, so current activity is
        # never obscured by the record of past activity.
        self.display.show_events(
            list(self._held_events.values()) + list(self._active_events.values())
        )
        if self._park is not None:
            self._update_park_meter()

    def _update_stats(self) -> None:
        """Refresh the health indicator, the counters, and the activity table."""
        stats = self.engine.stats()
        now = time.time()
        rejected = self.display.composite.rejected_frames if self.display.composite else 0

        # A saturating front end is reported as itself, with the remedy. Without
        # this it presents as an unexplained absence of detections while a strong
        # emitter is keyed.
        overload = self.detector.overload_frames()
        # Overruns are samples the radio produced and the host failed to take.
        # Dropped frames are blocks shed because processing fell behind. Both
        # leave gaps in coverage. The synthetic source is unpaced and outruns the
        # processing by design, so its drops say nothing and are not counted.
        lost = stats["overruns"]
        if not isinstance(self.engine.source, SyntheticSource):
            lost += stats["dropped_frames"]
        if overload > self._seen_overload:
            self._overload_until = now + HEALTH_HOLD_S
        if lost > self._seen_lost:
            self._lost_until = now + HEALTH_HOLD_S
        self._seen_overload, self._seen_lost = overload, lost

        if not stats["connected"]:
            state, name = "DEVICE DISCONNECTED", "health_bad"
        elif now < self._overload_until:
            state, name = "OVERLOAD, REDUCE GAIN", "health_warn"
        elif now < self._lost_until:
            state, name = "FALLING BEHIND, COVERAGE GAPS", "health_warn"
        else:
            state, name = "OK", "health_ok"
        if self.pause_button.isChecked():
            state += "   DISPLAY PAUSED"
        if self.health_label.text() != state or self.health_label.objectName() != name:
            self.health_label.setText(state)
            self.health_label.setObjectName(name)
            # The colour is selected by object name, so the style is reapplied.
            self.health_label.setStyleSheet("")
            self.health_label.style().unpolish(self.health_label)
            self.health_label.style().polish(self.health_label)
        self.health_label.setToolTip(
            "queue {0}\ndropped frames {1}\noverruns {2}\noverloaded visits {3}\n"
            "stale frames {4}".format(stats["queue_depth"], stats["dropped_frames"],
                                      stats["overruns"], overload, rejected))

        recording = ""
        if stats.get("recording") and self.engine.recorder is not None:
            recording = "   REC {0} MB".format(self.engine.recorder.stats()["megabytes"])
        self.stats_label.setText(
            "sweeps {0}   ppm {1:+.2f}   transmitting {2}   frequencies {3}{4}   ".format(
                stats["sweeps"], stats.get("ppm", 0.0), len(self._active_events),
                len(self._activity), recording))

        if self._activity_dirty:
            self._refresh_activity()

        if self.gps.running:
            self.gps_status.setText(self.gps.status())
            # The first fix becomes the session position where none was typed,
            # so a report is never without one just because nobody filled it in.
            fix = self.gps.fix()
            if fix and not self.session_fields["position"].text().strip():
                self.store.update_session(fix)
                self.session_fields["position"].setText(
                    "{0:.5f}, {1:.5f}".format(fix["latitude"], fix["longitude"]))

        # Held detections past the hold time are dropped. Zero means keep them
        # until cleared.
        limit = self.hold_seconds_spin.value()
        if limit and self._held_events:
            expired = [key for key, held in self._held_events.items()
                       if now - held["held_at"] > limit]
            for key in expired:
                del self._held_events[key]
            if expired:
                self._update_held_label()
        # Detections are committed in batches. Flushing here bounds what a power
        # loss or a killed process can cost to half a second of them.
        self.store.flush()

    def _save_layout(self) -> None:
        """Record window, dock, splitter, and panel preferences."""
        settings = self._settings
        settings.setValue("window/geometry", self.saveGeometry())
        # saveState covers dock placement, floating state, and width. It is keyed
        # on object names, which is why the dock is named rather than anonymous.
        settings.setValue("window/state", self.saveState())
        settings.setValue("splitter/spectrum", self.display.splitter.saveState())
        settings.setValue("dock/tab", self.control_tabs.currentIndex())
        settings.setValue("display/persistence", self.persistence_check.isChecked())
        settings.setValue("display/hold_peaks", self.hold_peaks_check.isChecked())
        settings.setValue("display/hold_events", self.hold_events_check.isChecked())
        settings.setValue("display/hold_seconds", self.hold_seconds_spin.value())
        settings.setValue("detector/threshold", self.threshold_spin.value())
        settings.setValue("detector/confirm", self.open_spin.value())
        settings.setValue("detector/reject", self.reject_check.isChecked())
        settings.setValue("listener/auto", self.auto_listen_check.isChecked())
        settings.setValue("gps/enabled", self.gps_check.isChecked())
        settings.sync()

    def _restore_detector(self) -> None:
        """Reapply detector settings from the last run.

        Set through the controls so their handlers run and the detector actually
        adopts the value. Independent of the layout, so --reset-layout does not
        also discard how the detector was tuned for the site.
        """
        for key, spin in (("detector/threshold", self.threshold_spin),
                          ("detector/confirm", self.open_spin)):
            try:
                value = int(self._settings.value(key))
            except (TypeError, ValueError):
                continue
            spin.setValue(max(spin.minimum(), min(spin.maximum(), value)))
        reject = self._settings.value("detector/reject")
        if reject is not None:
            self.reject_check.setChecked(reject in (True, "true", "True", 1, "1"))
        for key, check in (("listener/auto", self.auto_listen_check),
                           ("gps/enabled", self.gps_check)):
            check.setChecked(self._settings.value(key) in (True, "true", "True", 1, "1"))

    def _restore_layout(self) -> None:
        """Reapply saved layout, falling back to defaults on anything unusable.

        Every restore is guarded. A saved geometry can name a monitor that is no
        longer attached, which leaves the window positioned off every screen with
        no way to drag it back, and a settings file written by a different version
        can contain state this build cannot interpret.
        """
        settings = self._settings

        geometry = settings.value("window/geometry")
        if geometry is not None:
            try:
                if self.restoreGeometry(geometry) and not self._on_a_screen():
                    # Positioned outside every attached display, which happens
                    # when a monitor present at the last shutdown is now gone.
                    # Discard it and size against the current screen instead.
                    self.statusBar().showMessage(
                        "saved window position is off screen, using defaults", 5000)
                    self._size_to_screen()
            except Exception:
                self._size_to_screen()

        state = settings.value("window/state")
        if state is not None:
            try:
                self.restoreState(state)
            except Exception:
                pass

        splitter_state = settings.value("splitter/spectrum")
        if splitter_state is not None:
            try:
                self.display.splitter.restoreState(splitter_state)
            except Exception:
                pass

        try:
            index = int(settings.value("dock/tab", 0))
            if 0 <= index < self.control_tabs.count():
                self.control_tabs.setCurrentIndex(index)
        except (TypeError, ValueError):
            pass

        # Retention preferences are restored through the checkboxes so their
        # toggled handlers run and the display actually adopts the setting,
        # rather than the box showing one thing while the trace does another.
        for key, widget in (("display/persistence", self.persistence_check),
                            ("display/hold_peaks", self.hold_peaks_check),
                            ("display/hold_events", self.hold_events_check)):
            value = settings.value(key)
            if value is None:
                continue
            widget.setChecked(value in (True, "true", "True", 1, "1"))
        try:
            self.hold_seconds_spin.setValue(int(settings.value("display/hold_seconds")))
        except (TypeError, ValueError):
            pass

    def _on_a_screen(self) -> bool:
        """Whether the window would be visible on some currently attached display."""
        frame = self.frameGeometry()
        for screen in QGuiApplication.screens():
            if screen.availableGeometry().intersects(frame):
                return True
        return False

    def _size_to_screen(self) -> None:
        """Default sizing against the display actually attached."""
        available = QGuiApplication.primaryScreen().availableGeometry()
        self.resize(min(1600, int(available.width() * 0.94)),
                    min(950, int(available.height() * 0.90)))
        self.move(available.center() - self.rect().center())

    def closeEvent(self, event) -> None:
        """Save layout, then shut down the worker, sweep thread, and store."""
        try:
            self._save_layout()
        except Exception as exc:
            # Never let a settings failure prevent a clean shutdown, since that
            # would leave the radio streaming and the session database open.
            logging.getLogger(__name__).warning("could not save layout: %s", exc)

        self.redraw_timer.stop()
        self.stats_timer.stop()
        # Anything still transmitting at shutdown is recorded before the
        # detector goes away.
        self._flush_active()
        self.worker.stop()
        self.worker_thread.quit()
        self.worker_thread.wait(3000)
        self.listener.disconnect()
        self.gps.stop()
        self.engine.stop()
        if self.engine.recorder is not None:
            self.engine.recorder.stop()
        self.store.close()
        super().closeEvent(event)
