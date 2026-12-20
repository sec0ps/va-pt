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
# Purpose: Tor process lifecycle and control-port management for the darkweb
#          recon subsystem. Launches a private managed tor on fixed ports with
#          cookie-authenticated control for NEWNYM rotation, enforces the
#          bootstrap timeout on any thread, logs bootstrap progress and tor
#          warnings, clears port conflicts, and offers an attach-only controller
#          for CLIs.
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

"""Tor process lifecycle and control-port management for isolated darkweb fetches.

The controller launches a dedicated tor instance on its fixed configured SOCKS
and control ports rather than reusing a system tor: NEWNYM identity rotation
needs a control port that the distro-default torrc leaves disabled, so a private
tor is required. Ports stay deterministic so the operator can reach the SOCKS
proxy directly and so the fetcher's config-derived port always matches the live
instance.

If a configured port is already bound, start() clears it in order. First it
reaps an orphaned managed tor left by a hard-killed run: one owned by our uid,
tied to our tor data directory, and no longer the child of a live Python
process (so a running console's tor is never mistaken for an orphan). Then,
with ``tor_stop_conflicts`` on (the default), it stops and disables the distro
tor service (``tor.service`` plus the ``tor@default.service`` instance found
through each tor process's cgroup) with ``systemctl disable --now``, through sudo
when not root. Nothing else in the toolkit uses Tor, so the only Tor on the box
is the one this tool launches, and it runs only while the console (or a CLI
run) does. A tor launched by hand under the same uid that holds the ports is
terminated with a warning. Anything else holding the ports fails start() with
the holder named and the manual fixes, and no non-tor process is ever touched.
"""

from __future__ import annotations

import os
import re
import sys
import shutil
import signal
import socket
import subprocess
import time
import logging
import threading

import stem
import stem.connection
import stem.process
from stem.control import Controller

from config import Config

log = logging.getLogger("recon.tor")


class TorError(Exception):
    pass


def _port_available(port: int, host: str = "127.0.0.1") -> bool:
    """Return True if a TCP listener can bind host:port right now."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _argv(pid: int) -> list:
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as fh:
            return [a.decode("utf-8", "replace") for a in fh.read().split(b"\x00") if a]
    except OSError:
        return []


def _ppid(pid: int) -> int:
    try:
        with open("/proc/%d/stat" % pid) as fh:
            # field 4, after the parenthesized comm which may contain spaces
            return int(fh.read().rsplit(")", 1)[1].split()[1])
    except (OSError, IndexError, ValueError):
        return 0


def _child_of_live_python(pid: int) -> bool:
    """True when the process's parent is a running Python interpreter -- the
    console or a CLI that launched this tor and still owns it."""
    parent = _ppid(pid)
    if parent <= 1:
        return False
    argv = _argv(parent)
    return bool(argv) and os.path.basename(argv[0]).startswith("python")


def _is_tor(argv: list) -> bool:
    return bool(argv) and os.path.basename(argv[0]) == "tor"


def _tor_pids() -> list:
    if not os.path.isdir("/proc"):
        return []
    self_pid = os.getpid()
    out = []
    for entry in os.listdir("/proc"):
        if entry.isdigit() and int(entry) != self_pid and _is_tor(_argv(int(entry))):
            out.append(int(entry))
    return out


_BOOTSTRAP_RE = re.compile(r"Bootstrapped (\d+)%")
_UNIT_RE = re.compile(r"/(tor(?:@[^/]+)?\.service)$")


def _systemd_tor_units() -> list:
    """systemd units that tor processes on this host run under, from
    /proc/<pid>/cgroup, which is world-readable even for the debian-tor user."""
    units = []
    for pid in _tor_pids():
        try:
            with open("/proc/%d/cgroup" % pid) as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for line in lines:
            match = _UNIT_RE.search(line.rsplit(":", 1)[-1])
            if match and match.group(1) not in units:
                units.append(match.group(1))
    return units


def _listening_inodes(ports) -> set:
    want = {"%04X" % p for p in ports}
    inodes = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table) as fh:
                next(fh)
                for line in fh:
                    cols = line.split()
                    if cols[3] == "0A" and cols[1].rsplit(":", 1)[1] in want:
                        inodes.add(cols[9])
        except (OSError, StopIteration, IndexError):
            continue
    return inodes


def _own_pids_holding(ports) -> list:
    """Pids we can inspect (our uid) that hold a listening socket on ports."""
    inodes = _listening_inodes(ports)
    if not inodes:
        return []
    wanted = {"socket:[%s]" % i for i in inodes}
    our_uid = os.getuid()
    pids = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            if os.stat("/proc/%d" % pid).st_uid != our_uid:
                continue
            for fd in os.listdir("/proc/%d/fd" % pid):
                if os.readlink("/proc/%d/fd/%s" % (pid, fd)) in wanted:
                    pids.append(pid)
                    break
        except OSError:
            continue
    return pids


def _privileged(cmd: list) -> list:
    """Prefix cmd with sudo when not root. Non-interactive (sudo -n) without a
    terminal, so a service run fails fast instead of hanging on a prompt."""
    if os.geteuid() == 0:
        return cmd
    if shutil.which("sudo") is None:
        return cmd
    interactive = sys.stdin is not None and sys.stdin.isatty()
    return ["sudo"] + ([] if interactive else ["-n"]) + cmd


def _systemctl(*args: str) -> tuple:
    try:
        proc = subprocess.run(_privileged(["systemctl"] + list(args)), capture_output=True,
                              text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return proc.returncode == 0, (proc.stderr or proc.stdout).strip()


def _our_orphan_tor_pids(data_dir: str) -> list:
    """Return pids of orphaned managed-tor processes this user owns.

    A match requires all of: the process is owned by our uid, its executable is
    tor, and it is tied to *our* tor data directory (the path appears in its
    argv, or it holds an open fd beneath that directory -- e.g. the datadir
    lock). This deliberately excludes the distro tor service and any other
    user's tor, so a conflict is only ever resolved by killing our own leftover,
    never a foreign process. Returns [] on platforms without /proc.
    """
    proc_root = "/proc"
    if not os.path.isdir(proc_root):
        return []
    our_uid = os.getuid()
    self_pid = os.getpid()
    marker = os.path.abspath(data_dir)
    matches = []
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == self_pid:
            continue
        base = os.path.join(proc_root, entry)
        try:
            if os.stat(base).st_uid != our_uid:
                continue
            with open(os.path.join(base, "cmdline"), "rb") as fh:
                argv = [a for a in fh.read().split(b"\x00") if a]
        except OSError:
            continue
        if not argv:
            continue
        if os.path.basename(argv[0].decode("utf-8", "replace")) != "tor":
            continue
        if _child_of_live_python(pid):
            continue  # a live console's or CLI's tor, not an orphan
        cmdline = b" ".join(argv).decode("utf-8", "replace")
        if marker in cmdline or _holds_fd_under(pid, marker):
            matches.append(pid)
    return matches


def _tor_pids_on(data_dir: str) -> list:
    """Our tor processes on data_dir, whoever their parent is."""
    marker = os.path.abspath(data_dir)
    out = []
    for pid in _tor_pids():
        try:
            if os.stat("/proc/%d" % pid).st_uid != os.getuid():
                continue
        except OSError:
            continue
        if marker in " ".join(_argv(pid)) or _holds_fd_under(pid, marker):
            out.append(pid)
    return out


def _holds_fd_under(pid: int, directory: str) -> bool:
    """True if the process holds an open fd under `directory` (e.g. datadir lock)."""
    fd_dir = "/proc/%d/fd" % pid
    prefix = directory.rstrip(os.sep) + os.sep
    try:
        for fd in os.listdir(fd_dir):
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target == directory or target.startswith(prefix):
                return True
    except OSError:
        pass
    return False


def _reap_pid(pid: int, timeout: float = 5.0) -> None:
    """SIGTERM a pid, wait for exit, SIGKILL as a last resort."""
    try:
        os.kill(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


class TorController:
    def __init__(self, config=None):
        self.config = config or Config()
        self._process = None
        self._controller = None
        self._newnym_lock = threading.Lock()
        self._last_newnym = 0.0
        self.bootstrap_percent = 0
        self.bootstrap_summary = ""
        self.last_warning = ""

    def _busy_ports(self) -> list:
        return [
            p
            for p in (self.config.tor_socks_port, self.config.tor_control_port)
            if not _port_available(p)
        ]

    def _wait_ports(self, timeout: float) -> list:
        deadline = time.time() + timeout
        busy = self._busy_ports()
        while busy and time.time() < deadline:
            time.sleep(0.2)
            busy = self._busy_ports()
        return busy

    def _ensure_ports_free(self) -> None:
        """Clear the configured ports, or fail fast naming the holder.

        Order: our own orphaned managed tor; then (tor_stop_conflicts) systemd tor
        service, stopped and disabled; then a hand-launched tor under
        our uid. A non-tor holder is never touched.
        """
        if not self._busy_ports():
            return
        for pid in _our_orphan_tor_pids(self.config.tor_data_dir):
            log.warning("reaping orphaned managed tor (pid %d) holding our ports", pid)
            _reap_pid(pid)
        if not self._wait_ports(5.0):
            return

        if getattr(self.config, "tor_stop_conflicts", True):
            units = _systemd_tor_units()
            if units:
                # tor.service is the enabled parent on Debian/Ubuntu; disabling it
                # with the instance keeps the distro tor from coming back at boot.
                targets = ["tor.service"] + [u for u in units if u != "tor.service"]
                log.warning("stopping and disabling the system tor service (%s) holding port %s; "
                            "this tool runs its own tor only while it is running",
                            ", ".join(targets), ", ".join(str(p) for p in self._busy_ports()))
                ok, detail = _systemctl("disable", "--now", *targets)
                if not ok:
                    log.error("could not stop %s: %s", ", ".join(targets),
                              detail or "permission denied")
                elif not self._wait_ports(10.0):
                    return
            busy = self._busy_ports()
            for pid in _own_pids_holding(busy):
                argv = _argv(pid)
                if _is_tor(argv) and not _child_of_live_python(pid):
                    log.warning("terminating tor pid %d (%s) holding port %s; it was not "
                                "started by this tool and will not be relaunched",
                                pid, " ".join(argv)[:120], ", ".join(str(p) for p in busy))
                    _reap_pid(pid)
            if not self._wait_ports(5.0):
                return

        busy = self._busy_ports()
        ports = " and ".join(str(p) for p in busy)
        holder_pids = _own_pids_holding(busy)
        holders = [" ".join(_argv(p))[:80] for p in holder_pids]
        units = _systemd_tor_units()
        detail = ""
        live = [p for p in holder_pids if _is_tor(_argv(p)) and _child_of_live_python(p)]
        if live:
            detail = (" by the tor of another running darkweb-recon process (pid %d); stop that "
                      "console or use --tor-mode attach" % _ppid(live[0]))
        elif holders:
            detail = " (held by %s)" % "; ".join(holders)
        elif units:
            detail = " (system tor service %s could not be stopped; run interactively so sudo " \
                     "can prompt, or stop it once with: sudo systemctl disable --now tor)" % (
                         ", ".join(units))
        raise TorError(
            "tor port %s already in use%s; the app launches its own managed tor. Free the "
            "port, or run with alternate ports (export TOR_SOCKS_PORT=9060 "
            "TOR_CONTROL_PORT=9061)" % (ports, detail))

    def start(self):
        if self._process is not None:
            return
        data_dir = self.config.tor_data_dir
        os.makedirs(data_dir, exist_ok=True)
        self.bootstrap_percent = 0
        self.bootstrap_summary = ""
        self.last_warning = ""

        self._ensure_ports_free()

        tor_config = {
            "SocksPort": str(self.config.tor_socks_port),
            "ControlPort": str(self.config.tor_control_port),
            "DataDirectory": data_dir,
            "CookieAuthentication": "1",
            "AvoidDiskWrites": "1",
            # tor records "Dormant 1" in its state file after a day without
            # client traffic and resumes dormant on the next start, sitting at
            # "Bootstrapped 0%" forever. Every start of the console is activity.
            "DormantCanceledByStartup": "1",
        }
        if self.config.tor_extra_config:
            tor_config.update(self.config.tor_extra_config)

        # stem enforces its own launch timeout with SIGALRM, which only works on
        # the main thread; the console bootstraps tor on a background thread, so
        # the timeout is enforced here instead: a watchdog terminates the tor on
        # our data directory, stem sees its stdout close, and launch raises.
        timed_out = threading.Event()

        def watchdog():
            timed_out.set()
            for pid in _tor_pids_on(data_dir):
                _reap_pid(pid)

        timer = threading.Timer(self.config.tor_bootstrap_timeout, watchdog)
        timer.daemon = True
        timer.start()
        try:
            self._process = stem.process.launch_tor_with_config(
                config=tor_config,
                tor_cmd=self.config.tor_cmd,
                init_msg_handler=self._bootstrap_handler,
                timeout=None,
                take_ownership=True,
            )
        except OSError as exc:
            if timed_out.is_set():
                exc = "bootstrap timed out after %ss" % self.config.tor_bootstrap_timeout
            hint = (" (stuck at %d%%: %s; last tor warning: %s)"
                    % (self.bootstrap_percent, self.bootstrap_summary or "no progress",
                       self.last_warning or "none"))
            raise TorError("failed to launch tor: %s%s" % (exc, hint))
        finally:
            timer.cancel()

        try:
            self._controller = Controller.from_port(port=self.config.tor_control_port)
            self._controller.authenticate()
        except (stem.SocketError, stem.connection.AuthenticationFailure) as exc:
            self.stop()
            raise TorError("control port setup failed: %s" % exc)

    def _bootstrap_handler(self, line):
        # tor's own stdout until bootstrap completes. Progress lines log at info
        # (tor_verbose); warnings and errors always log, because they are the
        # only explanation when bootstrap stalls (clock skew, blocked network,
        # unreachable guards, a bad torrc option).
        text = line.split("] ", 1)[-1].strip()
        match = _BOOTSTRAP_RE.search(line)
        if match:
            self.bootstrap_percent = int(match.group(1))
            self.bootstrap_summary = text
        if "[warn]" in line or "[err]" in line:
            self.last_warning = text
            log.warning("tor: %s", text)
        elif self.config.tor_verbose:
            # Every notice line during bootstrap: a stall is usually explained
            # by one (clock, guard selection, directory fetch, network state).
            log.info("tor: %s", text)

    def new_identity(self, wait_for_guard=True):
        with self._newnym_lock:
            if self._controller is None:
                raise TorError("controller not started")
            if wait_for_guard:
                elapsed = time.time() - self._last_newnym
                guard = self.config.tor_newnym_guard
                if elapsed < guard:
                    time.sleep(guard - elapsed)
            self._controller.signal(stem.Signal.NEWNYM)
            self._last_newnym = time.time()

    def wake(self):
        """Bring tor out of dormant mode (it goes dormant after a day with no
        client traffic). Cheap and harmless when it is already active."""
        if self._controller is not None:
            try:
                self._controller.signal(stem.Signal.ACTIVE)
            except Exception as exc:
                log.debug("tor wake signal failed: %s", exc)

    def is_running(self):
        return self._process is not None and self._process.poll() is None

    def stop(self):
        if self._controller is not None:
            try:
                self._controller.close()
            except Exception:
                pass
            self._controller = None
        if self._process is not None:
            try:
                self._process.terminate()
                self._process.wait(timeout=10)
            except Exception:
                try:
                    self._process.kill()
                except Exception:
                    pass
            self._process = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.stop()


class AttachedTorController:
    """Control-only client for a tor this process does not own.

    Attaches to a tor already running on the configured control port -- the
    console's managed instance -- so a separate tool such as the engine probe can
    rotate identity and share circuits without launching a second tor on the same
    ports. It never launches, terminates, or reaps a process: start() opens and
    authenticates a control connection and nothing more, and stop() closes only
    that connection, leaving the borrowed tor running. If no tor is listening on
    the control port, start() raises TorError so the caller can launch its own or
    fail per its selected mode.
    """

    def __init__(self, config=None):
        self.config = config or Config()
        self._controller = None
        self._newnym_lock = threading.Lock()
        self._last_newnym = 0.0

    def start(self):
        if self._controller is not None:
            return
        if _port_available(self.config.tor_control_port):
            raise TorError(
                "no running tor on control port %d to attach to; start the console "
                "(run.py) or use --tor-mode launch" % self.config.tor_control_port)
        try:
            self._controller = Controller.from_port(port=self.config.tor_control_port)
            self._controller.authenticate()
        except (stem.SocketError, stem.connection.AuthenticationFailure) as exc:
            self.stop()
            raise TorError("could not attach to running tor control port: %s" % exc)

    def new_identity(self, wait_for_guard=True):
        with self._newnym_lock:
            if self._controller is None:
                raise TorError("controller not started")
            if wait_for_guard:
                elapsed = time.time() - self._last_newnym
                guard = self.config.tor_newnym_guard
                if elapsed < guard:
                    time.sleep(guard - elapsed)
            self._controller.signal(stem.Signal.NEWNYM)
            self._last_newnym = time.time()

    def is_running(self):
        return self._controller is not None

    def stop(self):
        # Close only the control connection; never signal, terminate, or reap the
        # process -- the tor belongs to the console, not to this client.
        if self._controller is not None:
            try:
                self._controller.close()
            except Exception:
                pass
            self._controller = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.stop()
