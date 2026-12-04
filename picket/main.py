#!/usr/bin/env python3
# =============================================================================
# Location: main.py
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
#   Application entry point. Bootstraps the environment, selects a capture source,
#   opens the session store, wires the sweep engine to the detector and interface,
#   and runs the Qt event loop.
#
#   Import order here is load bearing. The bootstrap runs before any third party
#   import, because a missing dependency would otherwise raise before the code able
#   to install it had run. Three capture sources are selectable: the radio, a
#   synthetic source with tones of known frequency, and replay of recorded IQ.
#
# DISCLAIMER:
#   This software is provided for lawful, authorized use only. The author and Red
#   Cell Security LLC accept no liability for any use of this software.
# =============================================================================

"""Entry point. Bootstraps the environment, then wires capture, DSP, and the UI."""

import os
import sys

# Bootstrap before anything else. This import and call must precede every third
# party import in the process. Moving any import above them reintroduces the
# failure the bootstrap exists to prevent.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bootstrap

# Consumed before argparse exists, since the bootstrap has to run before any
# third party import and argparse cannot be reached through one.
def _take_flag(flag: str) -> bool:
    present = flag in sys.argv
    if present:
        sys.argv.remove(flag)
    return present


_SKIP_BOOTSTRAP = _take_flag("--no-bootstrap")

# Provisioning is handled before the bootstrap, not after, and exits when done.
# It is run under sudo, and letting the bootstrap execute first would create the
# virtual environment owned by root, leaving every later unprivileged launch
# unable to write to it. It also has to work on a bare machine where the
# dependencies the rest of this file imports are not installed yet.
if "--provision" in sys.argv or "--provision-check" in sys.argv:
    import provision
    _check = _take_flag("--provision-check")
    _take_flag("--provision")
    sys.argv = [sys.argv[0]] + (["--check"] if _check else [])
    sys.exit(provision.main())

# Fills the offline package directory and exits. Run once on a connected machine
# so that a kit can be first started somewhere with no network.
if _take_flag("--build-wheels"):
    sys.exit(bootstrap.build_wheelhouse())

bootstrap.ensure_environment(skip=_SKIP_BOOTSTRAP)

# Safe from here. Everything below either was importable already or was installed
# by the bootstrap above.
import argparse
import json
import logging
import time

from PySide6.QtWidgets import QApplication, QMessageBox

import band_plan
import calibrate
from burst_detect import BurstDetector
from iq_replay import IQRecorder, ReplaySource, describe
from sdr_capture import (
    GainProfile, HackRFSource, SweepEngine, SyntheticSource,
    HACKRF_AVAILABLE, enumerate_devices,
)
from store import Store
from ui_main import MainWindow, saved_startup

LOG = logging.getLogger("picket")

# Session database names. The second is what the tool wrote before it was named
# Picket.
DEFAULT_DB = "picket.db"
LEGACY_DB = "spectrum.db"

# Tones injected by the synthetic source, placed on real FRS, GMRS, and MURS
# channel centers so a detected frequency can be checked against a published
# assignment rather than against an arbitrary test value.
SYNTHETIC_TONES = (
    151_820_000,
    462_562_500,
    462_687_500,
    467_612_500,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Picket, Red Cell Security RF monitoring and analysis. Sweeps a band "
                    "plan on one HackRF, records what transmits, and flags what is new.",
        epilog="On first launch a virtual environment is created beside this "
               "script and Python dependencies are installed into it, from the "
               "wheels directory beside the script when one exists and from the "
               "network otherwise. Radio access uses the libhackrf shared library "
               "already on the host, so there is nothing to compile. Region, "
               "preset, and gain are remembered between launches and the flags "
               "below override them for one run.",
    )
    source_group = parser.add_argument_group("capture source")
    source_group.add_argument("--synthetic", action="store_true",
                              help="generated IQ with known tones, no radio required")
    source_group.add_argument("--replay", metavar="FILE", default=None,
                              help="replay a previously recorded IQ capture")
    source_group.add_argument("--replay-once", action="store_true",
                              help="stop at the end of a replay instead of looping")
    source_group.add_argument("--replay-fast", action="store_true",
                              help="replay without pacing, for fast regression runs")
    source_group.add_argument("--serial", default=None,
                              help="HackRF serial, needed only with more than one attached")

    record_group = parser.add_argument_group("recording")
    record_group.add_argument("--record", metavar="FILE", default=None,
                              help="record raw IQ, roughly 28 MB/s on the default preset")
    record_group.add_argument("--record-max-gb", type=float, default=2.0,
                              help="recording size ceiling in GB, default 2.0")

    parser.add_argument("--preset", default=None,
                        help="starting band plan preset key, default is the last one used")
    parser.add_argument("--presets", metavar="FILE", default=None,
                        help="JSON file of additional presets, default presets.json "
                             "beside the session database")
    parser.add_argument("--ppm", type=float, default=0.0,
                        help="oscillator correction in ppm, or calibrate from the UI")
    parser.add_argument("--reset-layout", action="store_true",
                        help="ignore the saved window layout and start from defaults")
    parser.add_argument("--session", default=None,
                        help="engagement session name, defaults to a timestamp")
    parser.add_argument("--resume", action="store_true",
                        help="continue the most recent session instead of opening a new one")
    for flag in ("country", "site", "operator", "antenna"):
        parser.add_argument("--{0}".format(flag), default=None,
                            help="{0} recorded with the session, default is the last "
                                 "one entered".format(flag))
    parser.add_argument("--db", default=None,
                        help="path to the session database, default picket.db")
    parser.add_argument("--lna", type=int, default=None,
                        help="LNA gain in dB, 0 to 40, default is the last one applied")
    parser.add_argument("--vga", type=int, default=None,
                        help="VGA gain in dB, 0 to 62, default is the last one applied")
    parser.add_argument("--amp", action="store_true",
                        help="enable the 14 dB front end amplifier")

    info_group = parser.add_argument_group("information")
    info_group.add_argument("--list-devices", action="store_true",
                            help="enumerate attached SDRs and exit")
    info_group.add_argument("--list-presets", action="store_true",
                            help="print every preset with its sweep metrics and exit")
    info_group.add_argument("--describe", metavar="FILE", default=None,
                            help="summarize an IQ recording and exit")
    info_group.add_argument("--verbose", action="store_true", help="debug level logging")
    # Declared for help output only. Both are consumed and acted on before the
    # bootstrap runs, so argparse never sees them.
    info_group.add_argument("--provision", action="store_true",
                            help="one time host setup: HackRF tools, device group "
                                 "membership, and udev rule. Needs root.")
    info_group.add_argument("--provision-check", action="store_true",
                            help="report host provisioning state and exit")
    info_group.add_argument("--no-provision", action="store_true",
                            help="skip the startup device-access check entirely")

    # Declared for help output only. These are stripped from argv before argparse
    # runs, because the bootstrap they control must execute before any third party
    # import and therefore before a parser can exist.
    boot_group = parser.add_argument_group("environment bootstrap")
    boot_group.add_argument("--no-bootstrap", action="store_true",
                            help="use the current interpreter, skip the virtual environment")
    boot_group.add_argument("--build-wheels", action="store_true",
                            help="download every dependency into the wheels directory "
                                 "for offline first launch, then exit")
    return parser.parse_args()


def print_presets() -> None:
    """Print the operator facing consequences of every preset."""
    header = "{0:<24} {1:<34} {2:>5} {3:>11} {4:>10} {5:>11}".format(
        "Key", "Preset", "Segs", "Span", "Revisit", "Min burst"
    )
    print(header)
    print("-" * len(header))
    for preset in band_plan.list_presets():
        try:
            _, metrics = band_plan.plan_from_preset(preset.key)
        except ValueError as exc:
            print("{0:<24} {1:<34} error {2}".format(preset.key, preset.name, exc))
            continue
        print("{0:<24} {1:<34} {2:>5} {3:>9.1f} M {4:>8.0f} ms {5:>9.0f} ms".format(
            preset.key, preset.name, metrics.segment_count,
            metrics.total_span_hz / 1e6, metrics.revisit_ms,
            metrics.min_reliable_burst_ms,
        ))


def build_source(args: argparse.Namespace, gain: GainProfile):
    """Select the capture source. Returns (source, segments_override, kind)."""
    if args.replay:
        source = ReplaySource(
            args.replay,
            loop=not args.replay_once,
            realtime=not args.replay_fast,
        )
        source.open()
        # The recording carries its own segment plan. Replaying against a
        # different plan would feed the detector blocks captured at frequencies
        # and sample rates it was not told about.
        return source, source.segments, "replay"

    if args.synthetic:
        return SyntheticSource(tones_hz=SYNTHETIC_TONES, gain=gain,
                               burst_period_s=1.2, burst_duty=0.35), None, "synthetic"

    if not HACKRF_AVAILABLE:
        LOG.error("libhackrf could not be loaded, cannot open hardware")
        return None, None, "none"

    hackrfs = enumerate_devices()
    if not hackrfs:
        LOG.error("no HackRF found. Confirm the device is attached and that "
                  "hackrf_info sees it.")
        return None, None, "none"
    if len(hackrfs) > 1 and args.serial is None:
        LOG.warning("%d HackRF devices attached, opening the first, "
                    "pass --serial to choose. Serials: %s", len(hackrfs),
                    ", ".join(str(d.get("serial")) for d in hackrfs))

    return HackRFSource(serial=args.serial, gain=gain), None, "hardware"


def _ensure_ready(auto: bool) -> None:
    """Check and, unless disabled, provision device access on startup.

    Delegates to provision.ensure_ready, which is silent on a host that is
    already set up and otherwise escalates once through sudo to configure it.
    A host where the operator declines still runs on the synthetic and replay
    sources, so nothing here is fatal.
    """
    try:
        import provision
    except Exception:
        return
    try:
        provision.ensure_ready(auto=auto)
    except Exception as exc:
        LOG.warning("device readiness check failed: %s", exc)


def main() -> int:
    args = parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s  %(message)s",
    )

    _ensure_ready(auto=not args.no_provision)

    if args.db is None:
        # A database from before the rename is carried on with rather than
        # abandoned for an empty new one, which would hide every earlier session
        # and every baseline built from them.
        args.db = DEFAULT_DB
        if not os.path.exists(DEFAULT_DB) and os.path.exists(LEGACY_DB):
            args.db = LEGACY_DB
            LOG.info("using the existing %s. Rename it to %s when convenient.",
                     LEGACY_DB, DEFAULT_DB)

    # Operator presets are registered before anything reads the preset table, so
    # they appear in --list-presets and can be named by --preset.
    presets_path = args.presets or os.path.join(
        os.path.dirname(os.path.abspath(args.db)), "presets.json")
    if args.presets or os.path.isfile(presets_path):
        try:
            LOG.info("loaded %d presets from %s",
                     band_plan.load_user_presets(presets_path), presets_path)
        except (OSError, ValueError) as exc:
            LOG.error("user presets not loaded: %s", exc)

    if args.list_presets:
        print_presets()
        return 0

    if args.describe:
        try:
            print(json.dumps(describe(args.describe), indent=2))
        except (OSError, ValueError) as exc:
            LOG.error("%s", exc)
            return 1
        return 0

    if args.list_devices:
        devices = enumerate_devices()
        if not devices:
            print("no HackRF devices found")
            if not HACKRF_AVAILABLE:
                print("libhackrf could not be loaded on this host")
        for device in devices:
            print("[{0}] {1}  serial {2}".format(
                device["index"], device["board"], device["serial"]))
        return 0 if devices else 1

    # What this kit was last set to. Explicit flags win for the one run.
    saved = saved_startup()
    gain = GainProfile(
        amp_db=14 if (args.amp or saved["amp"]) else 0,
        lna_db=args.lna if args.lna is not None else saved["lna"],
        vga_db=args.vga if args.vga is not None else saved["vga"],
    ).clamp()
    if args.preset is None:
        args.preset = (saved["preset"] if saved["preset"] in band_plan.PRESETS
                       else band_plan.DEFAULT_PRESET_KEY)

    try:
        source, plan_override, kind = build_source(args, gain)
    except (OSError, ValueError) as exc:
        LOG.error("capture source failed to open: %s", exc)
        return 1

    if source is None:
        LOG.error("no capture source available. Use --synthetic to work without a "
                  "radio, or --replay to work from a recording.")
        return 1

    if plan_override is not None:
        segments = plan_override
        metrics = band_plan.sweep_metrics(segments)
        preset_key = "replay"
    else:
        try:
            segments, metrics = band_plan.plan_from_preset(args.preset)
        except (KeyError, ValueError) as exc:
            LOG.error("%s", exc)
            return 1
        preset_key = args.preset

    app = QApplication(sys.argv)

    store = Store(args.db)
    meta = {key: getattr(args, key) if getattr(args, key) is not None else saved["meta"][key]
            for key in ("country", "site", "operator", "antenna")}
    earlier = store.list_sessions() if args.resume else []
    if earlier and store.resume_session(earlier[0]["id"]):
        session_name = earlier[0]["name"]
    else:
        session_name = args.session or time.strftime("session-%Y%m%d-%H%M%S")
        store.start_session(
            name=session_name,
            preset_key=preset_key,
            band_plan=[
                {"segment_id": s.segment_id, "band": s.band_name,
                 "center_hz": s.center_hz, "sample_rate_hz": s.sample_rate_hz}
                for s in segments
            ],
            gain=gain.to_dict(),
            meta=meta,
        )
    if args.ppm:
        store.set_ppm_correction(args.ppm)
    LOG.info("session %s opened in %s", session_name, args.db)

    detector = BurstDetector()
    if plan_override is None:
        preset = band_plan.get_preset(preset_key)
        detector.antenna_notes = {band.name: band.antenna_note for band in preset.bands}

    recorder = None
    if args.record:
        if kind == "replay":
            LOG.error("refusing to record a replay, the source is already a recording")
            return 1
        recorder = IQRecorder(
            args.record, segments, gain=gain.to_dict(),
            max_bytes=int(args.record_max_gb * 1e9),
            notes="session {0}, preset {1}".format(session_name, preset_key),
        )

    engine = SweepEngine(source, segments, ppm_correction=args.ppm, recorder=recorder)
    engine.start()

    window = MainWindow(engine, detector, store, preset_key=preset_key,
                        reset_layout=args.reset_layout, gain=gain,
                        plan_override=plan_override)
    window.show()

    if kind == "synthetic":
        # Stated plainly and unmissably. An operator who mistakes generated tones
        # for live spectrum will record findings that do not exist.
        QMessageBox.information(
            window, "Synthetic source active",
            "No radio is attached. Displayed signals are generated test tones at "
            "151.820, 462.5625, 462.6875, and 467.6125 MHz.\n\n"
            "Nothing shown here is live spectrum.",
        )
    elif kind == "replay":
        info = source.stats()
        QMessageBox.information(
            window, "Replay active",
            "Replaying {0}\n\n{1} blocks, {2:.1f} s of capture.\n\n"
            "This is recorded spectrum, not live. Frequencies and levels are "
            "those of the original capture.".format(
                args.replay, info["blocks"], info["duration_s"]),
        )

    if recorder is not None:
        QMessageBox.warning(
            window, "IQ recording active",
            "Recording raw IQ to {0}, ceiling {1:.1f} GB.\n\n"
            "A raw recording preserves the full content of every transmission in "
            "the captured span. Confirm this is within the engagement scope."
            .format(args.record, args.record_max_gb),
        )

    LOG.info(
        "sweeping %d segments, revisit %.0f ms, shortest reliable burst %.0f ms",
        metrics.segment_count, metrics.revisit_ms, metrics.min_reliable_burst_ms,
    )
    for warning in metrics.warnings:
        LOG.warning("%s", warning)
    if args.ppm:
        LOG.info("oscillator correction %+.3f ppm applied at tune", args.ppm)

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
