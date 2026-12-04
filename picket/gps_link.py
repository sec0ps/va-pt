#!/usr/bin/env python3
# =============================================================================
# Location: gps_link.py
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
#   Reads position from a local gpsd over its JSON socket, on a background
#   thread, so detections can be stamped with where they were heard. Uses no
#   third party package. Absence of gpsd or of a fix disables position and
#   nothing else.
#
# DISCLAIMER:
#   This software is provided for lawful, authorized use only. The author and Red
#   Cell Security LLC accept no liability for any use of this software.
# =============================================================================

"""Background gpsd client supplying the current position fix."""

import json
import logging
import socket
import threading
import time
from typing import Dict, Optional

LOG = logging.getLogger(__name__)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 2947

# A fix older than this is not handed out. A receiver that has lost the sky keeps
# its socket open and simply stops reporting, and stamping detections with the
# last place it knew would put them where the kit used to be.
MAX_FIX_AGE_S = 10.0

RECONNECT_S = 5.0
WATCH_COMMAND = b'?WATCH={"enable":true,"json":true}\n'


class GpsLink:
    """Holds the most recent position reported by gpsd."""

    def __init__(self, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
        self.host = host
        self.port = int(port)
        self._lock = threading.Lock()
        self._fix: Optional[Dict] = None
        self._connected = False
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="gps-link", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._connected = False
        with self._lock:
            self._fix = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

    def fix(self) -> Optional[Dict]:
        """Current position as latitude and longitude, or None without a fresh fix."""
        with self._lock:
            if self._fix is None or time.monotonic() - self._fix["at"] > MAX_FIX_AGE_S:
                return None
            return {"latitude": self._fix["latitude"], "longitude": self._fix["longitude"]}

    def status(self) -> str:
        """One line for the interface."""
        if not self.running:
            return "off"
        if not self._connected:
            return "no gpsd on {0}:{1}".format(self.host, self.port)
        current = self.fix()
        if current is None:
            return "gpsd connected, no fix"
        return "{0:.5f}, {1:.5f}".format(current["latitude"], current["longitude"])

    def _run(self) -> None:
        """Connect, read reports, and reconnect for as long as the link is on."""
        while not self._stop.is_set():
            try:
                with socket.create_connection((self.host, self.port), timeout=5.0) as sock:
                    sock.sendall(WATCH_COMMAND)
                    sock.settimeout(2.0)
                    self._connected = True
                    self._read(sock)
            except OSError as exc:
                LOG.debug("gpsd unavailable: %s", exc)
            self._connected = False
            self._stop.wait(RECONNECT_S)

    def _read(self, sock: socket.socket) -> None:
        pending = b""
        while not self._stop.is_set():
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                return
            pending += chunk
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                self._accept(line)

    def _accept(self, line: bytes) -> None:
        """Keep a position report. Anything else gpsd sends is ignored."""
        try:
            report = json.loads(line.decode("utf-8", "replace"))
        except ValueError:
            return
        # Mode 2 is a two dimensional fix, 3 adds altitude. Below that the
        # receiver has no position and any coordinates present are stale.
        if report.get("class") != "TPV" or int(report.get("mode", 0)) < 2:
            return
        if "lat" not in report or "lon" not in report:
            return
        with self._lock:
            self._fix = {"latitude": float(report["lat"]), "longitude": float(report["lon"]),
                         "at": time.monotonic()}
