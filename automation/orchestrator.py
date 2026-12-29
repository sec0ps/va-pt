#!/usr/bin/env python3
# =============================================================================
# Location    automation/orchestrator.py
# Author      Keith Pachulski
# Company     Red Cell Security LLC
# Email       keith@redcellsecurity.org
# Website     www.redcellsecurity.org
#
# License     MIT License
#
# Purpose     Entry point and pipeline coordination for the orchestrator. Scope
#             resolution, preflight, discovery, per-host scan/analyze/check, the
#             fire and brute phases, and sequenced teardown. Passes an optional
#             nmap output directory through to the scanner for archival.
#             Discovery runs in small batches on its own thread and hands each
#             batch's live hosts to the scan pool as soon as the batch finishes,
#             so per-host testing starts while the rest of the scope is swept.
#             Every service on a host is exploited, each stopping at its own
#             first session, and each module fires once per daemon rather than
#             once per port. --stop-at-first-session narrows exploit fires to
#             one proven path per host; brute and access checks are unaffected.
#
# DISCLAIMER
#             This software is provided "as is" without warranty of any kind. The
#             author and Red Cell Security LLC accept no liability for damage or
#             misuse arising from its operation.
# =============================================================================
"""
orchestrator.py - entry point and pipeline coordination.

Resolves scope (single IPs, CIDRs, ranges, hostnames) with dedup, excludes, and a
size guard, runs preflight and the firewall disable, then drives the per-host
pipeline. Discovery is the same connect pass run in small batches on its own
thread, each batch's live hosts fed straight into the per-host pool, so discovery
and per-host work overlap. Everything after is per-host parallel on a bounded
pool: vulners scan, candidate assembly, and check. Detonation runs on a separate, smaller pool so blocked fires never
starve the scan workers.

The run is done when no host remains in a non-terminal state, with one nuance:
in check mode an exploitable host is finished, while in autopwn it stays pending
until fired. Teardown is sequenced once by a single signal handler: stop new work,
drain in-flight, restore the firewall, flush a final checkpoint and findings, stop
the TUI. The firewall also has its own atexit backstop from system.py.
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

# =============================================================================
# Runtime venv bootstrap.
#
# This runs at import time, before any project module or third-party package is
# imported, so its correctness never depends on the rest of the tree staying
# import-clean. Under sudo the process is root, and root does not see a user's
# pip --user site-packages, so putting a user-writable directory on root's
# import path would be a local privilege-escalation surface. The runtime instead
# lives in a root-owned venv. If we are not already running under that venv, it
# is built on first use (root required) and the program re-execs under the venv
# interpreter, preserving arguments, cwd, and identity. Idempotent and loop-safe
# via an environment sentinel and a prefix check. The two flags it honors are
# parsed by hand here because argparse is not yet wired up at import time; the
# real parser in main() declares them again for --help and validation.
# =============================================================================

DEFAULT_VENV_DIR = "/opt/va-pt-venv"
RUNTIME_DEPS = ("rich", "pymetasploit3")
_REEXEC_SENTINEL = "VAPT_RUNTIME_BOOTSTRAPPED"


def _boot_fatal(msg):
    """Fail the bootstrap before logging exists: stderr and a hard exit."""
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(1)


def _boot_arg_value(argv, name, default):
    """Read --name VALUE or --name=VALUE from a raw argv slice, else default."""
    prefix = name + "="
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(prefix):
            return a[len(prefix):]
    return default


def _venv_python(venv_dir):
    return os.path.join(venv_dir, "bin", "python")


def _venv_ready(venv_python, deps):
    """True when the venv interpreter exists and can import every dep."""
    if not os.access(venv_python, os.X_OK):
        return False
    try:
        proc = subprocess.run([venv_python, "-c", "import " + ", ".join(deps)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    except OSError:
        return False
    return proc.returncode == 0


def _pip_install(venv_python, deps):
    """Install deps into the venv with pip output inherited so the one-time
    install shows real progress. Returns the pip return code."""
    cmd = [venv_python, "-m", "pip", "install", *deps]
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL)
    except OSError as e:
        print(f"runtime: pip not runnable: {e}", file=sys.stderr)
        return 1
    return proc.returncode


def _build_venv(venv_dir, venv_python, deps):
    """Create the venv if absent, then install deps. Root required. Surfaces a
    missing python3-venv package with an actionable hint."""
    if not os.path.exists(venv_python):
        print(f"runtime: creating venv at {venv_dir} (one time)", file=sys.stderr)
        try:
            proc = subprocess.run([sys.executable, "-m", "venv", venv_dir],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE)
        except OSError as e:
            _boot_fatal(f"could not create venv at {venv_dir}: {e}")
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).decode(errors="replace").strip()
            if "ensurepip" in detail or "venv" in detail.lower():
                _boot_fatal(
                    "could not create venv; install the python3-venv package "
                    f"(e.g. apt install python3-venv). detail: {detail}")
            _boot_fatal(f"could not create venv at {venv_dir}: {detail}")
    print(f"runtime: installing {', '.join(deps)} into {venv_dir}",
          file=sys.stderr)
    if _pip_install(venv_python, deps) != 0:
        _boot_fatal(f"pip install of {', '.join(deps)} into {venv_dir} failed")


def _bootstrap_runtime():
    """Ensure this program runs under an interpreter that can import
    RUNTIME_DEPS, re-execing under a root-owned venv when it does not. No-op for
    --help, --no-venv, an already-bootstrapped child, or a run already inside the
    venv. On the first real run this does not return: it re-execs the program."""
    argv = sys.argv[1:]
    if "-h" in argv or "--help" in argv:
        return
    if "--no-venv" in argv:
        return
    if os.environ.get(_REEXEC_SENTINEL):
        return
    venv_dir = _boot_arg_value(argv, "--venv-dir", DEFAULT_VENV_DIR)
    if os.path.realpath(sys.prefix) == os.path.realpath(venv_dir):
        return
    venv_python = _venv_python(venv_dir)
    if not _venv_ready(venv_python, RUNTIME_DEPS):
        if not (hasattr(os, "geteuid") and os.geteuid() == 0):
            _boot_fatal(
                f"runtime venv at {venv_dir} is not built; re-run with sudo to "
                f"create it (one time), or pass --no-venv if "
                f"{', '.join(RUNTIME_DEPS)} are already importable by this "
                "interpreter")
        _build_venv(venv_dir, venv_python, RUNTIME_DEPS)
    os.environ[_REEXEC_SENTINEL] = "1"
    print(f"runtime: handing off to {venv_python}", file=sys.stderr)
    try:
        os.execv(venv_python,
                 [venv_python, os.path.abspath(sys.argv[0])] + sys.argv[1:])
    except OSError as e:
        _boot_fatal(f"could not re-exec under venv python: {e}")


# Gate the runtime before any project module or third-party package is imported.
_bootstrap_runtime()

from state import RunState, HostState, TERMINAL_STATES, Access
from scanner import Scanner, ScanConfig, NmapError
from msf import (MsfClient, MsfConfig, RANK_VALUES, BRUTE_USER_SEED,
                 BRUTE_PASS_SEED, DEFERRED_BRUTE_PORTS, BRUTE_PORT_PEERS,
                 FIRE_DEFERRED, FIRE_REJECTED, login_module_for, locate_wordlist,
                 write_builtin_wordlists, is_session_capable_login,
                 MYSQL_LOGIN_MODULE, mysql_handshake_safe)
from system import (preflight, PreflightError, FirewallManager, MsfdManager,
                    find_msfrpcd, resolve_run_as, resolve_iface_ip)

logger = logging.getLogger(__name__)

# Fire ordering in autopwn: confirmed-vulnerable first, then likely, then
# Exploit candidates arrive rank-sorted from msf; fire ordering is by rank alone
# now that there is no check verdict to weight.
_RANK_ORDER = RANK_VALUES


@dataclass
class OrchestratorConfig:
    workers: int = 10
    fire_workers: int = 16           # concurrent (host, service) fires; LPORT pool is the ceiling
    brute_workers: int = 16          # concurrent (host, service) login scanners
    chunk_size: int = 2048
    # hosts per discovery batch; each batch's live hosts start per-host testing as
    # soon as it finishes. 0 restores the single bulk pass that blocks until the
    # whole scope is swept. Never larger than chunk_size.
    discovery_batch: int = 32
    checkpoint_interval: float = 15.0
    poll_interval: float = 0.25
    headless_status_interval: float = 5.0
    status_keepalive_interval: float = 60.0   # heartbeat when stats unchanged
    verify_catalog_path: str = ""    # scripted-verify catalog; empty uses engine default
    keep_msfrpcd: bool = False       # force-keep even with no open sessions
    # Exploit fires (first pass and credentialed re-fire) stop for a host once it
    # holds an exploit session. Off fires every service. Brute and aux unaffected.
    stop_at_first_session: bool = False
    # Prove and release: at teardown, capture read-only proof of execution in every
    # open session, record it on the finding, kill the session, and stop a daemon we
    # started even with sessions open. Access does not persist; the proof is the
    # evidence. Off keeps today's behavior (sessions preserved, daemon detached).
    release_msfrpcd: bool = False


DEFAULT_CONFIG_FILE = ".orchestration_config"


class OrchestrationConfig:
    """Persisted run config in the working directory, mode 0600. Holds the msfrpcd
    RPC password (so unattended runs reuse one credential) and the resolved msfrpcd
    binary path (so a nonstandard install is located once, not every run). Both
    point at or guard a localhost-bound daemon, so a 0600 root-owned JSON file is
    the right place. JSON so it can grow without a format change."""

    def __init__(self, path=DEFAULT_CONFIG_FILE):
        self.path = path

    # -- accessors --

    def read_password(self):
        pw = self._load().get("msf_rpc_password", "")
        return pw if isinstance(pw, str) else ""

    def ensure_password(self):
        """Return the stored password, generating and persisting one if absent."""
        data = self._load()
        pw = data.get("msf_rpc_password", "")
        if isinstance(pw, str) and pw:
            return pw
        pw = secrets.token_urlsafe(32)
        data["msf_rpc_password"] = pw
        data.setdefault("version", 1)
        data.setdefault(
            "created",
            datetime.datetime.now(datetime.timezone.utc).isoformat())
        self._save(data)
        logger.info("generated msfrpcd password, stored at %s (0600)",
                    os.path.abspath(self.path))
        return pw

    def read_msfrpcd_path(self):
        p = self._load().get("msfrpcd_path", "")
        return p if isinstance(p, str) else ""

    def set_msfrpcd_path(self, path):
        """Persist the resolved msfrpcd path. No-op if already stored as given."""
        data = self._load()
        if data.get("msfrpcd_path") == path:
            return
        data["msfrpcd_path"] = path
        data.setdefault("version", 1)
        self._save(data)

    def read_brute_wordlists(self):
        """The stored (user_file, pass_file) absolute paths, or ("", "")."""
        d = self._load()
        u, p = d.get("brute_user_file", ""), d.get("brute_pass_file", "")
        return (u if isinstance(u, str) else ""), (p if isinstance(p, str) else "")

    def set_brute_wordlists(self, user_file, pass_file):
        """Persist resolved wordlist paths so later runs skip the locate step."""
        data = self._load()
        if (data.get("brute_user_file") == user_file
                and data.get("brute_pass_file") == pass_file):
            return
        data["brute_user_file"] = user_file
        data["brute_pass_file"] = pass_file
        data.setdefault("version", 1)
        self._save(data)

    # -- file io --

    def _load(self):
        if not os.path.exists(self.path):
            return {}
        self._enforce_perms()
        try:
            with open(self.path, "r") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            logger.warning("could not read %s: %s", self.path, e)
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data):
        """Atomic 0600 write: temp file in the same dir, then replace."""
        d = os.path.dirname(os.path.abspath(self.path)) or "."
        try:
            fd, tmp = tempfile.mkstemp(prefix=".orch_", dir=d)
        except OSError as e:
            raise PreflightError(f"could not write {self.path}: {e}")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps(data, indent=2) + "\n")
            os.replace(tmp, self.path)
            self._chown_to_invoker()
        except OSError as e:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise PreflightError(f"could not write {self.path}: {e}")

    def _enforce_perms(self):
        try:
            mode = stat.S_IMODE(os.stat(self.path).st_mode)
        except OSError:
            return
        if mode & 0o077:
            logger.warning("%s had loose perms %o; tightening to 0600",
                           self.path, mode)
            try:
                os.chmod(self.path, 0o600)
            except OSError as e:
                logger.warning("could not tighten perms on %s: %s", self.path, e)
        self._chown_to_invoker()

    def _chown_to_invoker(self):
        """Under sudo the file is created root-owned; hand it to the invoking
        user so later non-sudo tools (e.g. msf.py reading the RPC password) can
        read it. No-op when not running as root, not under sudo, or already
        owned by the invoking user."""
        try:
            if os.geteuid() != 0:
                return
        except AttributeError:
            return                          # non-POSIX; nothing to do
        pw = resolve_run_as()
        if pw is None:
            return
        try:
            if os.stat(self.path).st_uid == pw.pw_uid:
                return
            os.chown(self.path, pw.pw_uid, pw.pw_gid)
            logger.info("chowned %s to %s (sudo invoker)", self.path, pw.pw_name)
        except OSError as e:
            logger.warning("could not chown %s to invoking user: %s",
                           self.path, e)


def _first_line(path):
    """First non-empty, stripped line of a file, or "" if unreadable/empty."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if s:
                    return s
    except OSError:
        pass
    return ""


class Orchestrator:
    def __init__(self, run: RunState, scanner: Scanner, msf_client: MsfClient,
                 firewall: FirewallManager, msfd: MsfdManager,
                 cfg: OrchestratorConfig, config_file: OrchestrationConfig = None):
        self.run = run
        self.scanner = scanner
        self.msf = msf_client
        self.fw = firewall
        self.msfd = msfd
        self.cfg = cfg
        self.config_file = config_file or OrchestrationConfig()
        self._scan_pool = None
        self._fire_pool = None
        self._brute_pool = None
        self._stop = threading.Event()
        # let the scanner kill in-flight nmap the moment we start stopping
        if hasattr(self.scanner, "attach_stop"):
            self.scanner.attach_stop(self._stop)
        self._teardown_done = False
        self._verify_catalog = self._load_verify_catalog()
        self._teardown_lock = threading.Lock()
        self._completed = False         # True only on normal completion (no signal)
        self._discovered_ports = {}
        self._wordlists = None           # (user_file, pass_file, temp_files), resolved once
        # Fire runs one task per (host, service) so a host's services fire in
        # parallel; these track outstanding services per host so the host finalizes
        # to exploited/failed only when its last service completes.
        self._fire_lock = threading.Lock()
        self._fire_pending = {}          # ip -> outstanding attack-task count
        # Seeded mode: hosts arrive already analyzed (from a prior pass's findings),
        # so discovery, scan, credential priming, and the brute phase are skipped and
        # only analyze->attack runs. Set by _main when --seed-file is given.
        self.seeded = False

    # -- lifecycle --

    def _load_verify_catalog(self):
        """Rebuild the NSE catalog from the installed scripts, then load it. Rebuilding
        on start keeps the catalog current with the script corpus on every run, with no
        separate refresh step and no stale-catalog lapse. Best effort: a rebuild problem
        falls back to whatever catalog is already on disk, and an absent catalog disables
        the verify pass silently without affecting exploitation. The script-database
        update is skipped because the catalog is built by parsing the scripts directly."""
        try:
            import nse_catalog
        except ImportError:
            return None
        path = getattr(self.cfg, "verify_catalog_path", "") or None
        try:
            nse_catalog.rebuild(update_db=False, path=path)
        except Exception:
            logger.warning("nse catalog rebuild on start failed; "
                           "using the existing catalog if present")
        try:
            return nse_catalog.load_catalog(path)
        except Exception:
            return None

    def _probe_alive(self, ip, timeout=3.0):
        """True if the host still answers a TCP connect on a port discovery found
        open. Connect-based, not ICMP, because the whole pipeline scans -sT -Pn and
        ICMP is commonly filtered. A refused connection still proves the host is up
        (something answered), so only a timeout or an unreachable network counts as
        dead. A host with no known open port cannot be probed this way and is
        reported alive, so the breaker never guesses."""
        host = self.run.host_copy(ip)
        ports = [s.port for s in (host.services if host else []) if s.port]
        if not ports:
            return True
        for port in ports[:3]:
            try:
                with socket.create_connection((ip, port), timeout=timeout):
                    return True
            except ConnectionRefusedError:
                return True          # answered, so the host is up
            except OSError:
                continue
        return False

    def _alive(self, ip):
        """Liveness gate for every per-host phase. Returns False once the host has
        been marked unreachable, so a dead host is probed once and then skipped for
        the rest of the run rather than paying a full host-timeout per remaining
        scan. Trips the breaker on the first failed probe and records the operation
        last started against the host as the correlated cause."""
        host = self.run.host_copy(ip)
        if host is None or host.state == HostState.UNREACHABLE:
            return False
        if self._probe_alive(ip):
            return True
        tripped, cause = self.run.mark_unreachable(ip)
        if tripped:
            self.run.record_activity(
                "liveness",
                f"{ip} stopped answering"
                + (f"; last operation started against it: {cause}" if cause else ""))
        return False

    def _verify_phase(self, display):
        """Second stage, after all exploitation has settled. Runs the catalog's
        scripted checks against services that were NOT exploited, to surface flaws
        the exploitation pass did not prove. HARD SAFETY RULE: a service that has an
        open session is never touched here -- the scripted checks are more volatile
        than the exploitation payloads and must not risk an established session or
        the service under it. Ports with a session are fenced out; everything else
        on the host is fair game. Best effort; a tooling problem on one service does
        not affect the sessions or the rest of the run."""
        catalog = self._verify_catalog
        if catalog is None or self._stop.is_set():
            return
        self.run.set_phase("verify")
        detections = []
        for ip in list(self.run.live_hosts()):
            if self._stop.is_set():
                break
            if not self._alive(ip):
                logger.info("verify: skipping %s (unreachable)", ip)
                continue
            host = self.run.host_copy(ip)
            # ports that own a live session are sacred and excluded
            fenced = {s.port for s in host.sessions}
            for port in list(fenced):
                fenced |= BRUTE_PORT_PEERS.get(port, frozenset())
            # The scripted checks are the most volatile thing the run does, so the
            # brute phases' port deferral holds here too: a host offering both SMB
            # ports is scripted on 445 and 139 is left alone. Tracked separately so
            # the log says which rule skipped the port.
            open_ports = {s.port for s in host.services if s.port}
            deferred = {p for p in DEFERRED_BRUTE_PORTS
                        if BRUTE_PORT_PEERS.get(p, frozenset()) & open_ports}
            deferred -= fenced
            scanned = 0
            for svc in host.services:
                if self._stop.is_set():
                    break
                if svc.port in fenced:
                    logger.info("verify: fencing %s:%s (session held); not scanned",
                                ip, svc.port)
                    continue
                if svc.port in deferred:
                    logger.info("verify: deferring %s:%s to its peer port; "
                                "not scanned", ip, svc.port)
                    continue
                # Re-check between services: the scripted checks are the most
                # volatile thing the run does, so a host that drops mid-verify is
                # caught here instead of burning a host-timeout on every port left.
                if not self._alive(ip):
                    logger.info("verify: %s went unreachable mid-verify; "
                                "skipping its remaining service(s)", ip)
                    break
                self.run.set_host_op(
                    ip, f"nse verify scripts on {ip}:{svc.port} "
                        f"({svc.name or 'unknown service'})")
                try:
                    found = self.scanner.nse_discover(ip, svc, catalog)
                except Exception as e:
                    logger.warning("verify error %s:%s: %s", ip, svc.port, e)
                    continue
                scanned += 1
                for det in found:
                    # Checkpoint context is unchanged: a vulnerable detection's
                    # CVEs are recorded on the service.
                    if det["verdict"] == "vulnerable":
                        for cve_id in det["cves"]:
                            self.run.add_nse_cve(ip, svc.port, cve_id,
                                                 det["script_id"])
                    # Every kept detection is emitted for the console to classify.
                    detections.append({
                        "ip": ip,
                        "port": svc.port,
                        "service": svc.name or "",
                        "product": svc.product or "",
                        "script_id": det["script_id"],
                        "categories": det["categories"],
                        "verdict": det["verdict"],
                        "cves": det["cves"],
                        "output": det["output"],
                    })
            if scanned or fenced or deferred:
                logger.info("verify %s: %d service(s) scanned, %d fenced by "
                            "session, %d deferred by port",
                            ip, scanned, len(fenced), len(deferred))
        if detections:
            try:
                path = self.run.write_nse_detections(detections)
                if path:
                    logger.info("verify detections written to %s (%d record(s))",
                                path, len(detections))
            except Exception:
                logger.exception("verify detections write failed")

    def run_pipeline(self, display=None):
        self._install_signal_handlers()
        discovery = None
        try:
            self.fw.disable()
            if not self.seeded:
                # Resolve wordlists once, before any host can reach firing, so
                # credentialed exploits can draw a default USERNAME/PASSWORD from the
                # seclists top entries, and so the brute phase reuses the same
                # resolution. It no longer waits on discovery, which now overlaps
                # with per-host work.
                self._prime_credentials()
            self._scan_pool = ThreadPoolExecutor(
                max_workers=self.cfg.workers, thread_name_prefix="scan")
            self._fire_pool = ThreadPoolExecutor(
                max_workers=self.cfg.fire_workers, thread_name_prefix="fire")
            if self.seeded or self.cfg.discovery_batch <= 0:
                # Seeded pass, or batching turned off: discovery (if any) runs to
                # completion first, as before.
                if not self.seeded:
                    self._discover_phase()
                self.run.set_phase("scan")
            else:
                # Resumed hosts already past discovery start now; discovery feeds the
                # rest in as each batch completes. Unswept hosts stay QUEUED, which
                # keeps them pending, so the main loop cannot finish early.
                discovery = threading.Thread(
                    target=self._discover_phase, kwargs={"on_live": self._submit_host},
                    name="discovery", daemon=True)
            for ip in self._resumable_hosts():
                if self._stop.is_set():
                    break
                self._submit_host(ip)
            if discovery is not None:
                discovery.start()
            self._main_loop(display)
            if discovery is not None:
                discovery.join()
            # The brute phase runs once the attack pipeline has drained, on a clean
            # completion only (a signal skips it). Credentials it finds upgrade any
            # host the per-host attack left clean. Seeded passes are targeted and
            # skip brute.
            if not self._stop.is_set() and not self.seeded:
                # NSE owns credential discovery and runs first; the msf brute then
                # seeds those creds into session openers on ssh/ftp/telnet and
                # discovery-brutes only the services NSE does not cover.
                self._nse_brute_phase(display)
                self._brute_phase(display)
                self._reconcile_after_brute()
                self._refire_phase()
            # Verification runs only after all exploitation has settled, and never
            # touches a port that holds a session (see _verify_phase).
            if not self._stop.is_set():
                self._verify_phase(display)
            # Normal completion means we ended on _is_done, not a signal.
            self._completed = not self._stop.is_set()
        finally:
            # a cancel kills the discovery nmap through the stop event; wait for the
            # thread so teardown never restores the firewall under a live sweep
            if discovery is not None and discovery.is_alive():
                discovery.join(timeout=30)
            self._teardown(display)

    def _submit_host(self, ip):
        """Hand one host to the per-host scan pool. Called by the main thread for
        resumed hosts and by the discovery thread as each batch completes."""
        if self._stop.is_set() or self._scan_pool is None:
            return
        try:
            self._scan_pool.submit(self._process_host, ip)
        except RuntimeError:
            # pool already shut down by a cancel racing the discovery thread
            logger.debug("scan pool closed; %s not submitted", ip)

    def _install_signal_handlers(self):
        try:
            signal.signal(signal.SIGINT, self._on_signal)
            signal.signal(signal.SIGTERM, self._on_signal)
        except ValueError:
            # not in main thread (e.g. under a test harness); skip
            logger.debug("signal handlers not installed (not main thread)")

    def _on_signal(self, signum, frame):
        if self._stop.is_set():
            logger.warning("shutdown already in progress; waiting for safe "
                           "teardown (firewall restore)")
            return
        logger.warning("signal %d received; graceful shutdown", signum)
        self._stop.set()

    # -- discovery --

    def _discover_phase(self, on_live=None):
        """Sweep the QUEUED hosts with the discovery pass, batch by batch. Each
        host's result is applied as its batch finishes; with on_live set, every live
        host is handed to it immediately so per-host testing starts while later
        batches are still being swept. Never raises: an unexpected failure marks
        the hosts not yet swept as errored, so they cannot stay pending and hold
        the main loop open."""
        self.run.set_phase("discovery")
        # Flush immediately so the status poller shows the discovery phase before
        # the first batch finishes, rather than staying blank during a long sweep.
        self.run.save_checkpoint()
        queued = [ip for ip in self.run.pending_hosts()
                  if self.run.get_state(ip) == HostState.QUEUED]
        size = self.cfg.chunk_size
        if on_live is not None and self.cfg.discovery_batch > 0:
            size = min(size, self.cfg.discovery_batch)
        batches = list(_chunks(queued, size))
        if len(batches) > 1:
            logger.info("discovery: %d host(s) in %d batch(es) of up to %d",
                        len(queued), len(batches), size)
        swept = 0
        try:
            for n, chunk in enumerate(batches, 1):
                if self._stop.is_set():
                    break
                try:
                    results = self.scanner.discover(chunk)
                except NmapError as e:
                    logger.error("discovery failed for a batch of %d: %s",
                                 len(chunk), e)
                    for ip in chunk:
                        self.run.set_error(ip, f"discovery failed: {e}")
                    swept += len(chunk)
                    continue
                found = 0
                for ip in chunk:
                    dr = results.get(ip)
                    if dr is not None and dr.up:
                        if dr.hostname:
                            self.run.set_hostname(ip, dr.hostname)
                        self.run.set_services(ip, dr.services)
                        self._discovered_ports[ip] = [s.port for s in dr.services]
                        self.run.transition(ip, HostState.DISCOVERED)
                        found += 1
                        if on_live is not None:
                            on_live(ip)
                    elif dr is not None and dr.timed_out:
                        self.run.set_incomplete(
                            ip, "discovery hit the per-host time limit")
                        self.run.transition(ip, HostState.INCOMPLETE)
                    else:
                        self.run.transition(ip, HostState.DOWN)
                swept += len(chunk)
                try:
                    self.run.save_checkpoint()
                except OSError as e:
                    # a failed save is retried by the main loop's periodic save;
                    # it must never stop the sweep
                    logger.warning("checkpoint save failed during discovery: %s", e)
                if len(batches) > 1:
                    logger.info("discovery batch %d/%d: %d live of %d, %d of %d "
                                "host(s) swept", n, len(batches), found, len(chunk),
                                swept, len(queued))
        except Exception as e:
            logger.exception("discovery aborted")
            for ip in queued:
                if self.run.get_state(ip) == HostState.QUEUED:
                    self.run.set_error(ip, f"discovery aborted: {e}")
        if self._stop.is_set():
            return
        live = self.run.stats().live
        self.run.record_activity("phase", f"discovered {live} live host(s)")
        logger.info("discovery complete: %d live host(s)", live)
        if on_live is not None:
            self.run.set_phase("scan")

    def _resumable_hosts(self):
        # after discovery: hosts in any non-terminal, non-queued state
        return [ip for ip in self.run.pending_hosts()
                if self.run.get_state(ip) != HostState.QUEUED]

    # -- per-host pipeline (resumes from current stable state) --

    def _process_host(self, ip):
        if self._stop.is_set():
            return
        with self.run.worker_slot():
            try:
                state = self.run.get_state(ip)
                if state == HostState.DISCOVERED:
                    self._do_scan(ip)
                    state = self.run.get_state(ip)
                    if state in TERMINAL_STATES:
                        return
                if state == HostState.ANALYZED:
                    self._do_analyze(ip)
                    state = self.run.get_state(ip)
                    if state in TERMINAL_STATES:
                        return
                if state == HostState.ATTACKING:
                    self._submit_attack(ip)
            except Exception as e:
                if self._stop.is_set():
                    logger.info("host %s stopped by cancel", ip)
                elif self.run.get_state(ip) == HostState.UNREACHABLE:
                    # the liveness breaker already classified this host; an error
                    # from the aborted phase must not relabel it
                    logger.info("host %s is unreachable; pipeline stopped for it", ip)
                else:
                    self.run.set_error(ip, f"pipeline error: {e}")
                    logger.exception("pipeline failed for %s", ip)

    def _submit_attack(self, ip):
        """Attack the host on every avenue at once: exploit candidates fire (grouped
        by service, first session wins the group), and auxiliary/unauth candidates
        run to prove unauthenticated access. With stop_at_first_session the first
        exploit session on any service ends exploit fires for the whole host. The
        host finalizes when the last task completes, COMPROMISED if it has any
        session, credential, or access, else CLEAN."""
        if self._stop.is_set():
            return
        host = self.run.host_copy(ip)
        groups = self._service_groups(host)
        aux_cands = _aux_candidates(host)
        total = len(groups) + len(aux_cands)
        if total == 0:
            self.run.transition(ip, HostState.CLEAN)
            return
        with self._fire_lock:
            self._fire_pending[ip] = total
        for key, cands in groups.items():
            try:
                self._fire_pool.submit(self._fire_service_wrapper, ip, key, cands)
            except RuntimeError:
                # Pool shutting down during teardown. Account for the un-submitted
                # task so the host still finalizes rather than hanging pending.
                self._attack_done(ip)
        for cand in aux_cands:
            try:
                self._fire_pool.submit(self._aux_wrapper, ip, cand)
            except RuntimeError:
                self._attack_done(ip)

    def _service_groups(self, host):
        """Group a host's fireable exploit candidates by service, preserving rank
        order within each group. The same daemon on two ports (Samba 139/445,
        UnrealIRCd 6667/6697) shares one product key so it is one group -- a session
        on either port satisfies it. Each group fires as one parallel task; the
        group stops at its first session, so a risky overflow like trans2open is
        never fired at a daemon usermap_script already popped on this port or its
        sibling."""
        # Resolve a daemon key per port in two passes. nmap reads a product on some
        # ports of a daemon and not others (the four AD LDAP ports 389/636/3268/3269
        # answer "ldap" but only the cleartext ones carry a product), so a port with
        # no product inherits the product of a sibling port answering the same
        # service name. Keying on the product alone made that daemon four groups and
        # fired the same module four times; keying on the service name alone would
        # merge genuinely different daemons that share a name (Apache on 80 and
        # nginx on 8080 are both "http" but carry different products).
        by_name = {}
        for svc in host.services:
            name = (svc.name or "").strip().lower()
            if name and svc.product and name not in by_name:
                by_name[name] = svc.product
        port_service = {}
        for svc in host.services:
            name = (svc.name or "").strip().lower()
            port_service[svc.port] = (svc.product or by_name.get(name)
                                      or name or f"port-{svc.port}")
        groups = {}
        seen = {}
        for cand in _fireable(host):
            key = port_service.get(cand.port, f"port-{cand.port}")
            # One attempt per module per daemon. The same daemon on two ports
            # (Samba 139/445) yields the same module once per port; firing it on the
            # second port re-tests the identical code path and doubles the phase.
            # The first (lowest-ranked-order) port is kept.
            mods = seen.setdefault(key, set())
            if cand.module in mods:
                continue
            mods.add(cand.module)
            groups.setdefault(key, []).append(cand)
        return groups

    def _fire_service_wrapper(self, ip, key, cands):
        if self._stop.is_set():
            self._attack_done(ip)
            return
        with self.run.worker_slot():
            try:
                self._do_fire_service(ip, cands)
            except Exception:
                logger.exception("fire failed for %s service %s", ip, key)
        self._attack_done(ip)

    def _do_fire_service(self, ip, cands):
        """Fire one service's candidates in rank order, stopping at the first
        session. Runs concurrently with the host's other services on the fire
        pool. With stop_at_first_session, the host is checked before every fire,
        the first one included, so a session on any sibling service ends this
        service too; only fires already in flight overlap."""
        host = self.run.host_copy(ip)
        stop_host = self.cfg.stop_at_first_session
        abort = (lambda: self._host_exploited(ip)) if stop_host else None
        for i, cand in enumerate(cands):
            if self._stop.is_set():
                break
            if stop_host and self._host_exploited(ip):
                self._skip_rest(ip, cands[i:])
                return
            if not self._alive(ip):
                self._skip_rest_unreachable(ip, cands[i:])
                return
            self.run.set_host_op(
                ip, f"metasploit fire {cand.module} at {ip}:{cand.port}")
            session, status, detail = self.msf.fire(cand, host, ip, cand.port,
                                                    abort=abort)
            self.run.update_candidate_fire(ip, cand.module, status, detail)
            if session is not None:
                self._add_session(ip, session)
                return

    def _skip_rest(self, ip, cands):
        """Mark a service's unfired exploit candidates skipped because the host
        already holds an exploit session (stop_at_first_session)."""
        for rest in cands:
            self.run.update_candidate_fire(
                ip, rest.module, "skipped",
                "host already exploited; stop at first session")
        logger.info("fire %s: host already exploited, skipping %d remaining "
                    "module(s) on this service", ip, len(cands))

    def _skip_rest_unreachable(self, ip, cands):
        """Mark a service's unfired exploit candidates skipped because the host
        stopped answering, so the record shows they were never given a chance."""
        for rest in cands:
            self.run.update_candidate_fire(
                ip, rest.module, "skipped", "host unreachable")
        logger.info("fire %s: host unreachable, skipping %d remaining module(s) "
                    "on this service", ip, len(cands))

    def _host_exploited(self, ip):
        """True once the host holds a session opened by an exploit module. Brute
        login sessions (auxiliary scanners) do not count."""
        host = self.run.host_copy(ip)
        return bool(host) and any(
            not (s.module or "").startswith("auxiliary/") for s in host.sessions)

    def _aux_wrapper(self, ip, cand):
        if self._stop.is_set():
            self._attack_done(ip)
            return
        with self.run.worker_slot():
            try:
                self._do_run_aux(ip, cand)
            except Exception:
                logger.exception("aux failed for %s %s", ip, cand.module)
        self._attack_done(ip)

    def _do_run_aux(self, ip, cand):
        """Run one auxiliary/unauth module and record any confirmed access. The
        module's service name is looked up from the host by port for the record."""
        host = self.run.host_copy(ip)
        svc_name = ""
        for svc in host.services:
            if svc.port == cand.port:
                svc_name = svc.name
                break
        access, _detail = self.msf.run_auxiliary(cand, ip, cand.port, svc_name)
        for acc in access:
            self.run.add_access(ip, acc)

    def _attack_done(self, ip):
        """Record a finished attack task and finalize the host when its last task
        completes: COMPROMISED if it proved impact (session, credential, or
        access), else CLEAN."""
        with self._fire_lock:
            if ip not in self._fire_pending:
                return
            self._fire_pending[ip] -= 1
            if self._fire_pending[ip] > 0:
                return
            self._fire_pending.pop(ip, None)
        host = self.run.host_copy(ip)
        proven = bool(host and host.is_compromised)
        self.run.transition(
            ip, HostState.COMPROMISED if proven else HostState.CLEAN)

    def _do_scan(self, ip):
        if not self._alive(ip):
            raise NmapError(f"{ip} is unreachable; scan skipped")
        self.run.transition(ip, HostState.SCANNING)
        self.run.set_host_op(ip, f"nmap version/vulners scan of {ip}")
        known = self._discovered_ports.get(ip) or self._ports_from_state(ip)
        # Full ports: connect-sweep every port, then version-detect and vulners the
        # open ones plus those discovery already found. Otherwise just the latter.
        hostname, os_family, services, gap = self.scanner.vulners_scan(
            ip, None if self.scanner.cfg.full_ports else known, known=known)
        if hostname:
            self.run.set_hostname(ip, hostname)
        if os_family:
            self.run.set_fingerprint(ip, os_match=os_family)
        if gap:
            self.run.set_incomplete(ip, gap)
        # a pass that was cut off with nothing keeps what discovery found
        if services or not gap:
            self.run.set_services(ip, services)
        self.run.transition(ip, HostState.ANALYZED)

    def _do_analyze(self, ip):
        """Build every avenue of attack for the host: exploit and auxiliary modules
        matched by CVE (from the -sV/vulners scan) and product name, plus the curated
        unauthenticated tier. A host with no avenue goes straight to CLEAN; otherwise
        it enters ATTACKING."""
        host = self.run.host_copy(ip)
        candidates = []
        for svc in host.services:
            candidates.extend(
                self.msf.candidates_for_service(svc, host.os_match))
            candidates.extend(self.msf.unauth_candidates_for_service(svc))
        if not candidates:
            self.run.transition(ip, HostState.CLEAN)
            return
        self.run.set_candidates(ip, candidates)
        self.run.transition(ip, HostState.ATTACKING)

    def _ports_from_state(self, ip):
        host = self.run.host_copy(ip)
        return [s.port for s in host.services] if host else []

    # -- main loop and completion --

    def _is_done(self):
        return len(self.run.pending_hosts()) == 0

    def _main_loop(self, display):
        last_ckpt = time.time()
        last_status = time.time()
        last_status_log = 0.0
        last_status_snap = None
        while not self._stop.is_set():
            if display is not None:
                try:
                    display.refresh()
                except Exception:
                    logger.exception("display refresh error")
            now = time.time()
            if now - last_ckpt >= self.cfg.checkpoint_interval:
                self.run.save_checkpoint()
                last_ckpt = now
            if display is None and now - last_status >= self.cfg.headless_status_interval:
                s = self.run.stats()
                snap = (s.completed, s.total, s.compromised, s.sessions,
                        s.active_workers)
                # log only when the numbers change; a long, quiet phase (a slow
                # vulners scan or a single long exploit) otherwise repeats the same
                # line every interval. A keepalive after a longer idle still shows
                # the run is alive without the spam.
                changed = snap != last_status_snap
                keepalive = now - last_status_log >= self.cfg.status_keepalive_interval
                if changed or keepalive:
                    logger.info("progress: %d/%d done, %d compromised, %d sessions, "
                                "%d workers", s.completed, s.total, s.compromised,
                                s.sessions, s.active_workers)
                    last_status_log = now
                last_status_snap = snap
                last_status = now
            if self._is_done():
                break
            time.sleep(self.cfg.poll_interval)

    # -- brute phase --

    def _brute_phase(self, display):
        """The msf brute phase, run after _nse_brute_phase has already recovered
        what NSE can. Two kinds of target, both fanned across the brute pool. A
        seed target is a session-capable service (ssh/ftp/telnet) on which NSE
        recovered a credential and no session yet exists; it fires a single
        verified login to open the session NSE cannot. A discover target is a
        service with an msf login scanner that NSE does not cover (redis and the
        tail); it keeps the wordlist-fed stop-on-first-success brute. A service NSE
        covers but cannot open a session for is left to NSE, not re-guessed here."""
        targets = self._brute_targets()
        if not targets:
            return
        self.run.set_phase("brute")
        discover = [t for t in targets if t[0] == "discover"]
        seed = [t for t in targets if t[0] == "seed"]
        user_file, pass_file = "", ""
        if discover:
            user_file, pass_file, _ = self._resolve_wordlists()
        self.run.record_activity(
            "brute", f"brute phase: {len(seed)} seeded opener(s), "
                     f"{len(discover)} discovery brute(s)"
                     + (f", users={os.path.basename(user_file)} "
                        f"passwords={os.path.basename(pass_file)}"
                        if discover else ""))
        self._brute_pool = ThreadPoolExecutor(
            max_workers=self.cfg.brute_workers, thread_name_prefix="brute")
        try:
            futures = [self._brute_pool.submit(self._brute_wrapper, t,
                                               user_file, pass_file)
                       for t in targets]
            self._await_brute(futures, display)
        finally:
            self._brute_pool.shutdown(wait=True)
            self.run.save_checkpoint()

    def _nse_brute_phase(self, display):
        """Credential recovery on session-less services via NSE brute scripts, a
        supplement to the msf brute phase, run CONCURRENTLY on a worker pool the same
        way the msf brute and fire phases are (the brute nmap scans are independent
        per service, so running them one at a time was the bulk of the phase's wall
        time). For every live service with no open session and no recovered
        credential, run the catalog's brute scripts (from the brute_scripts index the
        verify pass never touches) and record any recovered login on the host, so the
        re-fire can reuse it. A port already owned (session) or cracked (credential)
        is fenced out. Best effort; a failure on one service does not affect the
        rest. Absent brute index (old catalog on the box) makes this a no-op."""
        catalog = self._verify_catalog
        if (catalog is None or not catalog.get("brute_scripts")
                or self._stop.is_set() or self.seeded):
            return
        self.run.set_phase("brute")
        targets = []
        for ip in list(self.run.live_hosts()):
            host = self.run.host_copy(ip)
            if host.state == HostState.UNREACHABLE:
                continue
            # A port already owned (a session) or already cracked (a credential) is
            # not attacked again. A credential counts for its peer port too, so an
            # SMB login recovered on 445 also fences 139.
            fenced = ({s.port for s in host.sessions if s.port}
                      | {c.port for c in host.credentials if c.port})
            for port in list(fenced):
                fenced |= BRUTE_PORT_PEERS.get(port, frozenset())
            open_ports = {s.port for s in host.services if s.port}
            for svc in host.services:
                if not svc.port or svc.port in fenced:
                    continue
                # Same deferral as the msf brute: NSE's smb-brute targets 139 as
                # readily as 445, so a host offering both is only bruted on 445.
                if (svc.port in DEFERRED_BRUTE_PORTS
                        and BRUTE_PORT_PEERS.get(svc.port, frozenset()) & open_ports):
                    continue
                targets.append((ip, svc))
        if not targets:
            return
        pool = ThreadPoolExecutor(max_workers=self.cfg.brute_workers,
                                  thread_name_prefix="nsebrute")
        try:
            futures = [pool.submit(self._nse_brute_one, ip, svc)
                       for ip, svc in targets]
            for f in futures:
                try:
                    f.result()
                except Exception:
                    logger.exception("nse brute worker failed")
        finally:
            pool.shutdown(wait=True)

    def _nse_brute_one(self, ip, svc):
        """One service's NSE credential brute, run on the pool. Records recovered
        logins on the host, de-duplicated against what is already known for the port.
        Never raises out to the pool."""
        if self._stop.is_set():
            return
        if not self._alive(ip):
            return
        self.run.set_host_op(
            ip, f"nse credential brute on {ip}:{svc.port} "
                f"({svc.name or 'unknown service'})")
        try:
            creds = self.scanner.nse_brute(ip, svc, self._verify_catalog)
        except Exception as e:
            logger.warning("nse brute error %s:%s: %s", ip, svc.port, e)
            return
        if not creds:
            return
        host = self.run.host_copy(ip)
        existing = {(c.port, c.username, c.password) for c in host.credentials}
        for c in creds:
            key = (c.port, c.username, c.password)
            if key in existing:
                continue
            existing.add(key)
            self.run.add_credential(ip, c)
            self.run.record_activity(
                "brute", f"{ip}:{svc.port} {svc.name or ''} nse cred "
                f"{c.username}:{c.password or '(blank)'}")

    def _refire_phase(self):
        """Second fire pass for credentialed exploits. A recovered credential only
        reaches the fire path after the brute phase runs, so an exploit that needs a
        login (exploit/multi/mysql/mysql_udf_payload and the like) blocks on the
        first pass. For each credential the run recovered, re-fire the candidates on
        that credential's host that blocked or failed on its port, skipping any port
        that already holds a session. Fires with the exact recovered credential, so
        nothing is guessed; a candidate whose module declares no credential option
        is rejected by the fire path rather than re-attempted blindly. With
        stop_at_first_session, a host that holds an exploit session is skipped and
        a re-fire that lands one ends the host's remaining re-fires; a blocked
        candidate keeps its first-pass status so the tooling gap stays visible."""
        stop_host = self.cfg.stop_at_first_session
        for host in self.run.snapshot_hosts():
            if not host.credentials or not host.candidates:
                continue
            ip = host.ip
            if stop_host and self._host_exploited(ip):
                continue
            abort = ((lambda _ip=ip: self._host_exploited(_ip)) if stop_host
                     else None)
            sessioned = {s.port for s in host.sessions if s.port}
            # A credential is filed under its own port and its peer port, so moving
            # the SMB brute from 139 to 445 does not take the recovered login away
            # from a candidate that blocked on the other SMB port.
            creds_by_port = {}
            for c in host.credentials:
                for port in {c.port} | BRUTE_PORT_PEERS.get(c.port, frozenset()):
                    creds_by_port.setdefault(port, []).append(c)
            # Candidate-outer: each blocked candidate is re-tried with the credentials
            # recovered for its port, and we stop the moment it lands a session or
            # reports it takes no credential, so a non-credentialed module blocks once
            # rather than once per credential.
            for cand in host.candidates:
                # Only re-fire candidates the fire phase DEFERRED, meaning the
                # module declared a required credential option and the run had no
                # recovered login to put in it. Those are the only candidates a
                # credential can change. A "no_session" candidate already got a
                # fair attempt and the payload simply did not call back, a
                # "rejected" one cannot match this target at all, and "blocked" is
                # a tooling gap a login does not fix; re-running any of them just
                # burns the exploit timeout.
                if cand.fire_status != FIRE_DEFERRED:
                    continue
                if not cand.port or cand.port in sessioned:
                    continue
                if stop_host and self._host_exploited(ip):
                    break
                # At most two credentials per candidate. The ladder below stops
                # earlier on any outcome that a further credential cannot change,
                # so this cap only bounds the genuinely ambiguous case.
                for cred in creds_by_port.get(cand.port, [])[:2]:
                    if cand.port in sessioned:
                        break
                    self.run.record_activity(
                        "refire", f"{ip}:{cand.port} re-fire {cand.module} with "
                        f"recovered {cred.username or '<user>'} credential")
                    try:
                        session, status, detail = self.msf.fire(
                            cand, host, ip, cand.port, credential=cred,
                            abort=abort)
                    except Exception as e:
                        logger.exception("re-fire failed for %s %s", ip,
                                         cand.module)
                        self.run.record_activity(
                            "refire", f"{ip}:{cand.port} re-fire error: {e}")
                        break
                    self.run.update_candidate_fire(ip, cand.module, status, detail)
                    if session is not None:
                        self._add_session(ip, session)
                        sessioned.add(cand.port)
                        self.run.record_activity(
                            "refire", f"{ip}:{cand.port} {cand.module} landed with "
                            f"recovered credential")
                        break
                    if (status == "blocked"
                            and "no credential option" in (detail or "")):
                        break  # module takes no credential; other creds won't help
                    if status == "no_session":
                        # The exploit ran and the payload never called back, so
                        # authentication already got far enough to deliver it. That
                        # is a payload or target problem, not a credential one, and
                        # the next login cannot change it.
                        break
                    if status == FIRE_REJECTED:
                        break  # cannot match this target; no credential helps

    def _reconcile_after_brute(self):
        """Upgrade any CLEAN or INCOMPLETE host the brute phase gave a credential to
        COMPROMISED, so a host proven only by a late-found login keeps that result."""
        for host in self.run.snapshot_hosts():
            if (host.state in (HostState.CLEAN, HostState.INCOMPLETE)
                    and host.is_compromised):
                try:
                    self.run.transition(host.ip, HostState.COMPROMISED)
                except Exception:
                    pass

    def _brute_targets(self):
        """Brute targets for a host in two passes. Pass one is credential-driven: a
        seed target ("seed", ip, service, module, port, cred) for every recovered
        credential whose service has a login scanner and whose port holds no session
        yet, fired once to prove access (a session where the service opens one, a
        verified-login proof where it does not, e.g. ftp). Pass two is service-driven
        discovery ("discover", ip, service, module, port, None), one per scanner,
        only where no credential is in hand and NSE does not cover the service; SMB
        on 139/445 is claimed once, 139 only when it is the sole SMB port, and a
        scanner already seeded in pass one is not discovered again. A port holding a
        session is never a target; with no credential a session-capable service is
        NSE's miss to own rather than a guess. mysql_login is never fired against a
        pre-5.5 banner (the Rex::Proto::MySQL abort), proof or discovery, so NSE and
        the UDF own mysql."""
        skip = (HostState.DOWN, HostState.QUEUED)
        targets = []
        for host in self.run.snapshot_hosts():
            if host.state in skip or not host.services:
                continue
            if host.state == HostState.UNREACHABLE:
                continue
            sessioned = {s.port for s in host.sessions if s.port}
            version_by_port = {}
            name_by_port = {}
            for svc in host.services:
                version_by_port.setdefault(svc.port, svc.version)
                name_by_port.setdefault(svc.port, svc.name or "")

            # 1) Prove every recovered credential by logging in with it. Driven by
            # the credentials, not the services, so a second port running the same
            # service is proven too (ftp on 21 and 2121) and every cred on a port is
            # tested, which also filters NSE's username==password guesses. mysql is
            # the exception: the login aborts on the pre-4.1 handshake, so NSE and
            # the UDF own the proof there.
            seeded_modules = set()
            seen_cred = set()
            for c in host.credentials:
                if not c.port or c.port in sessioned:
                    continue
                module = login_module_for(c.service, c.port)
                if not module:
                    continue
                if (module == MYSQL_LOGIN_MODULE
                        and not mysql_handshake_safe(version_by_port.get(c.port, ""))):
                    continue
                key = (c.port, c.username, c.password)
                if key in seen_cred:
                    continue
                seen_cred.add(key)
                seeded_modules.add(module)
                targets.append(("seed", host.ip,
                                c.service or name_by_port.get(c.port, ""),
                                module, c.port, c))

            # 2) Discovery brute, one per login scanner, only where no credential is
            # already in hand and NSE does not cover the service. SMB on 139/445 is
            # claimed once (445 preferred), 139 only when it is the sole SMB port.
            seen = set()
            for svc in sorted(host.services,
                              key=lambda s: (s.port in DEFERRED_BRUTE_PORTS,
                                             s.port)):
                module = login_module_for(svc.name, svc.port)
                if not module or module in seen or module in seeded_modules:
                    continue
                seen.add(module)
                if svc.port in sessioned:
                    continue
                if is_session_capable_login(module):
                    continue  # NSE owns discovery and missed; do not guess.
                if self.scanner.nse_covers(svc, self._verify_catalog):
                    continue  # NSE owns discovery for this service
                if (module == MYSQL_LOGIN_MODULE
                        and not mysql_handshake_safe(svc.version)):
                    logger.info("brute: skipping mysql_login on %s:%s (banner "
                                "'%s' not >=5.5)", host.ip, svc.port,
                                svc.version or "unknown")
                    continue
                targets.append(("discover", host.ip, svc.name or "", module,
                                svc.port, None))
        return targets

    def _brute_wrapper(self, target, user_file, pass_file):
        if self._stop.is_set():
            return
        mode, ip, service, module, port, cred = target
        if not self._alive(ip):
            logger.info("brute: skipping %s:%s (unreachable)", ip, port)
            return
        if mode == "seed":
            self.run.set_host_op(
                ip, f"seeded login {module} at {ip}:{port}")
        else:
            self.run.set_host_op(
                ip, f"credential brute {module} at {ip}:{port}")
        with self.run.worker_slot():
            try:
                if mode == "seed":
                    # Credential is already recorded by the NSE phase; prove access
                    # with it. A session where the service opens one, otherwise the
                    # verified-login proof as an access finding (e.g. ftp).
                    sessions, proof = self.msf.brute_service_seeded(
                        service, module, ip, port, cred.username, cred.password)
                    pair = f"{cred.username}:{cred.password or '(blank)'}"
                    for s in sessions:
                        self._add_session(ip, s)
                    if sessions or proof:
                        self.run.verify_credential(ip, cred)
                    if sessions:
                        self.run.record_activity(
                            "brute", f"{ip}:{port} {service} session opened from "
                                     f"recovered cred {pair}")
                    elif proof:
                        self.run.add_access(ip, Access(
                            service=service or "", port=int(port or 0),
                            module=module,
                            proof=f"login verified {pair} - {proof}"))
                        self.run.record_activity(
                            "brute", f"{ip}:{port} {service} login verified {pair} "
                                     f"(no session)")
                    return
                creds, sessions = self.msf.brute_service(
                    service, module, ip, port, user_file, pass_file)
                for c in creds:
                    self.run.add_credential(ip, c)
                    self.run.record_activity(
                        "brute", f"{ip}:{port} {service} cred "
                                 f"{c.username}:{c.password or '(blank)'}")
                for s in sessions:
                    self._add_session(ip, s)
            except Exception as e:
                logger.exception("brute failed for %s:%s (%s)", ip, port, service)
                self.run.record_activity("brute", f"{ip}:{port} brute error: {e}")

    def _await_brute(self, futures, display):
        last_ckpt = time.time()
        while not self._stop.is_set():
            if display is not None:
                try:
                    display.refresh()
                except Exception:
                    logger.exception("display refresh error")
            now = time.time()
            if now - last_ckpt >= self.cfg.checkpoint_interval:
                self.run.save_checkpoint()
                last_ckpt = now
            if all(f.done() for f in futures):
                break
            time.sleep(self.cfg.poll_interval)

    def _prime_credentials(self):
        """Resolve the wordlists up front and seed the default credential used to
        fill required USERNAME/PASSWORD options on credentialed exploits, from the
        list top entries. Cheap and idempotent; the brute phase reuses the result."""
        user_file, pass_file, _ = self._resolve_wordlists()
        self.msf.cfg.cred_user = _first_line(user_file) or self.msf.cfg.cred_user
        self.msf.cfg.cred_pass = _first_line(pass_file) or self.msf.cfg.cred_pass
        if self.msf.cfg.cred_user:
            logger.info("default credential for credentialed exploits: %s / %s",
                        self.msf.cfg.cred_user, self.msf.cfg.cred_pass)

    def _resolve_wordlists(self):
        """(user_file, pass_file, temp_files_to_clean), resolved once per run and
        memoized so fire-time credential priming and the brute phase share it.
        Prefer paths stored in the config; else `locate` the seed files and store
        the hits; else fall back to the built-in lists written to temp files (left
        out of the config so a later run can find real lists once updatedb has run).
        A stored path that has since vanished is treated as absent and re-resolved.
        Temp files are removed in teardown."""
        if self._wordlists is not None:
            return self._wordlists
        user, passw = self.config_file.read_brute_wordlists()
        if user and passw and os.path.isfile(user) and os.path.isfile(passw):
            self._wordlists = (user, passw, [])
            return self._wordlists
        located_user = locate_wordlist(BRUTE_USER_SEED)
        located_pass = locate_wordlist(BRUTE_PASS_SEED)
        if located_user and located_pass:
            self.config_file.set_brute_wordlists(located_user, located_pass)
            logger.info("brute wordlists located: users=%s passwords=%s",
                        located_user, located_pass)
            self._wordlists = (located_user, located_pass, [])
            return self._wordlists
        u, p = write_builtin_wordlists()
        logger.info("brute wordlists not found via locate; using built-in lists")
        self._wordlists = (u, p, [u, p])
        return self._wordlists

    # -- teardown --

    def _teardown(self, display):
        with self._teardown_lock:
            if self._teardown_done:
                return
            self._teardown_done = True
        self._stop.set()
        self.run.set_phase("teardown")
        logger.info("tearing down")
        if self._scan_pool is not None:
            self._scan_pool.shutdown(wait=True, cancel_futures=True)
        if self._fire_pool is not None:
            self._fire_pool.shutdown(wait=True, cancel_futures=True)
        # Prove and release before the firewall is restored, so a session's reverse
        # channel is still open when its proof command runs. Records proof on each
        # finding and kills the session; the daemon disposition below then stops a
        # daemon we started rather than detaching it.
        if self.cfg.release_msfrpcd:
            self.run.set_phase("release")
            self._release_sessions()
        if self._wordlists is not None:
            for p in self._wordlists[2]:
                try:
                    os.unlink(p)
                except OSError:
                    pass
        try:
            self.fw.restore()
        except Exception:
            logger.exception("firewall restore in teardown failed")
        try:
            self.run.save_checkpoint()
        except Exception:
            logger.exception("final checkpoint failed")
        try:
            path = self.run.write_findings()
            if path:
                logger.info("findings written to %s", path)
        except Exception:
            logger.exception("findings write failed")
        self._log_blocked_fires()
        if display is not None:
            if self._completed:
                # Host is already safe here (firewall restored, findings written),
                # so holding the dashboard open for review exposes nothing.
                try:
                    display.wait_for_exit()
                except Exception:
                    pass
            try:
                display.stop()
            except Exception:
                pass
        # Decide msfrpcd disposition before closing the client: by default keep
        # the daemon alive when it holds open sessions, so the access gained
        # survives the run. --keep-msfrpcd forces keep even with none. We only
        # ever stop a daemon we started; a pre-existing one is always left alone.
        if self.cfg.release_msfrpcd:
            # Sessions were proved and killed above; stop a daemon we started.
            keep = False
        else:
            keep = self.cfg.keep_msfrpcd
            if not keep:
                try:
                    keep = len(self.msf.session_list()) > 0
                except Exception:
                    keep = self.run.stats().sessions > 0
        try:
            self.msf.close()
        except Exception:
            pass
        try:
            if keep:
                pid = self.msfd.detach()
                logger.info("msfrpcd left running%s; reach sessions with "
                            "'python msf.py' (list) or 'python msf.py -i <id>'",
                            f" (pid {pid})" if pid else "")
            else:
                self.msfd.stop()
        except Exception:
            logger.exception("msfrpcd disposition in teardown failed")

    def _add_session(self, ip, session):
        """Record a new session with its read-only proof already captured, so the
        evidence is in the checkpoint while the run is still going (a console
        watching the run can report the compromise with proof) and survives a
        session that dies before teardown. Best effort: a failed capture records
        the session without proof and teardown tries again."""
        if not session.proof:
            host = self.run.host_copy(ip)
            try:
                session.proof = self.msf.capture_proof(
                    session.session_id, host.os_match if host else "") or ""
            except Exception as e:
                logger.warning("proof capture failed for session %s on %s: %s",
                               session.session_id, ip, e)
        self.run.add_session(ip, session)

    def _release_sessions(self):
        """Prove and release every open session (release_msfrpcd). For each session
        the run recorded, keep the proof captured when it opened or run the read-only
        proof-of-execution commands now if that capture failed, store the output
        and a released-at timestamp on the session so the finding carries the
        evidence, then kill the session. Access is not preserved in this mode; the
        recorded proof is the deliverable. Best effort per session so one unreachable
        session never blocks teardown. A session already gone from the daemon still
        gets a released-at stamp with whatever proof (if any) was captured."""
        for host in self.run.snapshot_hosts():
            for s in host.sessions:
                sid = s.session_id
                proof = s.proof or ""
                if not proof:
                    try:
                        proof = self.msf.capture_proof(sid, host.os_match)
                    except Exception as e:
                        logger.warning("proof capture failed for session %s on %s: %s",
                                       sid, host.ip, e)
                self.run.set_session_proof(host.ip, sid, proof, time.time())
                try:
                    self.msf.session_stop(sid)
                except Exception:
                    logger.warning("could not stop session %s on %s", sid, host.ip)
                else:
                    logger.info("session %s on %s proved and released", sid, host.ip)

    def _log_blocked_fires(self):
        """Surface every candidate that never got a fair attempt: an option we
        could not set or that was rejected, no payload or LHOST, an empty LPORT
        pool, MSF refusing the module, or an exception mid-fire. These are tooling
        gaps, not clean negatives, so they are reported at WARNING on exit and
        must never be read as the host being safe."""
        blocked = []
        unfired = []
        for h in self.run.snapshot_hosts():
            for c in h.candidates:
                if c.fire_status in ("blocked", "error"):
                    blocked.append((h.ip, c.module, c.fire_status, c.fire_detail))
                elif c.fire_status in (FIRE_DEFERRED, FIRE_REJECTED):
                    unfired.append((h.ip, c.module, c.fire_status, c.fire_detail))
        if blocked:
            logger.warning("%d candidate(s) could not be fired (config/option "
                           "gaps, review before trusting these hosts):",
                           len(blocked))
            for ip, module, status, detail in blocked:
                logger.warning("  %s %s @ %s: %s", status, module, ip,
                               detail or "(no detail)")
        if unfired:
            # Not a gap. These are selection decisions, reported so a module that
            # was deliberately never fired is visible rather than silently absent.
            logger.info("%d candidate(s) were not fired by decision:", len(unfired))
            for ip, module, status, detail in unfired:
                logger.info("  %s %s @ %s: %s", status, module, ip,
                            detail or "(no detail)")


# --- fire candidate selection ----------------------------------------------

def _fireable(host):
    """Exploit candidates for the fire path, rank-highest first. source 'msf'
    marks an exploit module; auxiliary and unauth candidates run a different
    path."""
    out = [c for c in host.candidates if c.source == "msf"]
    out.sort(key=lambda c: _RANK_ORDER.get(c.rank, 0), reverse=True)
    return out


def _aux_candidates(host):
    """Auxiliary and unauthenticated candidates for the run path, deduped by
    module so a module reached by both CVE/product search and the curated map runs
    once. When an exploit module exists for a port, the search-derived auxiliary
    modules on that port are dropped: they are detectors that shadow the exploit
    (java_rmi_server's scanner reports what its exploit lands), and firing the
    exploit is always preferred. Curated unauthenticated-access modules (source
    'unauth': anonymous FTP, unauthenticated Redis, null-session SMB) are always
    kept, since they have no exploit equivalent and are the proof of access."""
    exploit_ports = {c.port for c in host.candidates if c.source == "msf"}
    seen = set()
    out = []
    for c in host.candidates:
        if c.source not in ("auxiliary", "unauth"):
            continue
        if c.source == "auxiliary" and c.port in exploit_ports:
            logger.debug("skip detector aux %s on :%s, exploit available",
                         c.module, c.port)
            continue
        if c.module in seen:
            continue
        seen.add(c.module)
        out.append(c)
    return out


# --- scope expansion -------------------------------------------------------

def _local_ips():
    """All local interface IP addresses (v4 and v6), normalized, for self-exclusion.
    Uses `ip -o addr`, falling back to `hostname -I`. Enumerating every interface
    (not one routing lookup) catches a multi-homed tester with several addresses on
    the scanned network."""
    raw = set()
    try:
        out = subprocess.run(
            ["ip", "-o", "addr", "show"], stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=10, text=True).stdout
        raw.update(re.findall(r"inet6?\s+([0-9A-Fa-f:.]+)/", out))
    except (OSError, subprocess.SubprocessError):
        pass
    if not raw:
        try:
            out = subprocess.run(
                ["hostname", "-I"], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=10, text=True).stdout
            raw.update(out.split())
        except (OSError, subprocess.SubprocessError):
            pass
    norm = set()
    for x in raw:
        try:
            norm.add(str(ipaddress.ip_address(x)))
        except ValueError:
            pass
    return norm


def expand_targets(specs, max_hosts=None):
    """Expand IPs, CIDRs, ranges, and hostnames into a deduped IP list. Counts
    lazily and aborts before materializing an oversized CIDR."""
    seen = {}
    for spec in specs:
        for ip in _expand_one(spec):
            if ip not in seen:
                seen[ip] = None
                if max_hosts and len(seen) > max_hosts:
                    raise SystemExit(
                        f"scope exceeds --max-hosts {max_hosts}; refine scope")
    return list(seen)


def _expand_one(spec):
    spec = (spec or "").strip()
    if not spec or spec.startswith("#"):
        return
    if "/" in spec:
        net = ipaddress.ip_network(spec, strict=False)
        yielded = False
        for h in net.hosts():
            yielded = True
            yield str(h)
        if not yielded:
            yield str(net.network_address)
        return
    if "-" in spec and not _looks_like_hostname(spec):
        yield from _expand_range(spec)
        return
    try:
        yield str(ipaddress.ip_address(spec))
        return
    except ValueError:
        pass
    for ip in _resolve(spec):
        yield ip


def _expand_range(spec):
    left, right = spec.split("-", 1)
    left, right = left.strip(), right.strip()
    start = ipaddress.ip_address(left)
    if "." in right or ":" in right:
        end = ipaddress.ip_address(right)
    else:
        base = left.rsplit(".", 1)[0]
        end = ipaddress.ip_address(f"{base}.{right}")
    lo, hi = (int(start), int(end))
    if hi < lo:
        lo, hi = hi, lo
    for i in range(lo, hi + 1):
        yield str(ipaddress.ip_address(i))


def _looks_like_hostname(spec):
    # a dash inside a label that is not an ip range (e.g. my-host.example.com)
    head = spec.split("-", 1)[0].strip()
    try:
        ipaddress.ip_address(head)
        return False
    except ValueError:
        return True


def _resolve(spec):
    try:
        infos = socket.getaddrinfo(spec, None)
    except OSError as e:
        logger.warning("could not resolve '%s': %s", spec, e)
        return []
    out = {}
    for info in infos:
        addr = info[4][0]
        out[addr] = None
    return list(out)


# --- cli -------------------------------------------------------------------

def _build_seeded_run(args):
    """Build a RunState from a seed file of already-analyzed hosts. Each host's
    services (with their product/version and CVEs) are set and the host is moved to
    the analyzed state, so the pipeline runs analyze->attack without discovery or
    scan. Returns the run, or None if the seed has no hosts."""
    from state import Service
    with open(args.seed_file) as fh:
        data = json.load(fh)
    hosts = data.get("hosts", [])
    if not hosts:
        return None
    run = RunState(mode=args.mode, checkpoint_path=args.checkpoint,
                   findings_path=args.findings)
    added = 0
    for h in hosts:
        ip = h.get("ip")
        if not ip:
            continue
        run.add_host(ip)
        if h.get("hostname"):
            run.set_hostname(ip, h["hostname"])
        if h.get("os"):
            run.set_fingerprint(ip, os_match=h["os"])
        services = [Service.from_dict(s) for s in h.get("services", [])]
        run.set_services(ip, services)
        # step through the lifecycle to analyzed so the pipeline picks it up
        run.transition(ip, HostState.DISCOVERED)
        run.transition(ip, HostState.SCANNING)
        run.transition(ip, HostState.ANALYZED)
        added += 1
    if not added:
        return None
    logger.info("seeded pass: %d host(s) loaded from %s", added, args.seed_file)
    return run


def _read_lines(path):
    with open(path) as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]


def _chunks(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def _scope_guard(targets, args):
    n = len(targets)
    if n > args.max_hosts:
        raise SystemExit(
            f"scope is {n} hosts, exceeds --max-hosts {args.max_hosts}; "
            "refine scope or raise --max-hosts")
    if n > args.confirm_threshold and not args.yes:
        if sys.stdin.isatty():
            resp = input(f"Scope is {n} hosts. Proceed? [y/N] ").strip().lower()
            if resp not in ("y", "yes"):
                raise SystemExit("aborted")
        else:
            raise SystemExit(
                f"scope is {n} hosts (over --confirm-threshold "
                f"{args.confirm_threshold}); pass --yes to run non-interactively")


def _setup_logging(args):
    level = logging.DEBUG if args.verbose else logging.INFO
    handlers = []
    if args.no_tui:
        handlers.append(logging.StreamHandler(sys.stderr))
    logfile = args.log_file or (None if args.no_tui else "vapt_run.log")
    if logfile:
        handlers.append(logging.FileHandler(logfile))
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(level)
    for h in handlers:
        h.setFormatter(fmt)
        root.addHandler(h)


def _parse_args(argv):
    p = argparse.ArgumentParser(
        prog="Latchkey Engine Community",
        description="nmap + vulners + metasploit orchestration (authorized use)")
    p.add_argument("targets", nargs="*", help="IPs, CIDRs, ranges, or hostnames")
    p.add_argument("-iL", "--target-file", help="file of targets, one per line")
    p.add_argument("--exclude", action="append", default=[],
                   help="exclude a target spec (repeatable)")
    p.add_argument("--exclude-file", help="file of exclusions, one per line")
    p.add_argument("--include-self", action="store_true",
                   help="do not auto-exclude the tester's own in-scope addresses")
    p.add_argument("--mode", choices=("autopwn",), default="autopwn",
                   help="autopwn: fire every avenue and report proven impact")
    p.add_argument("--workers", type=int, default=10)
    p.add_argument("--fire-workers", type=int, default=16)
    p.add_argument("--chunk-size", type=int, default=2048)
    p.add_argument("--discovery-batch", type=int, default=32,
                   help="hosts per discovery batch; live hosts from each batch start "
                        "per-host testing immediately (0 = one bulk pass first)")
    p.add_argument("--checkpoint-interval", type=float, default=15.0)
    p.add_argument("--top-ports", type=int, default=1000,
                   help="phase 1 discovery: top N ports for liveness")
    p.add_argument("--ports", default="", help="phase 1 discovery -p override")
    p.add_argument("--discovery-skip-ping", action="store_true",
                   help="phase 1 discovery: add -Pn, skipping host discovery and "
                        "sweeping every address in scope whether or not it "
                        "answers. Only for a scope whose hosts block discovery "
                        "probes; it port-scans dead addresses at full cost.")
    p.add_argument("--no-full-ports", action="store_true",
                   help="phase 2: scan only discovered ports instead of all 65535")
    p.add_argument("--no-web-nse", action="store_true",
                   help="skip every NSE pass against an HTTP service, discovery "
                        "and credential brute alike. For a deployment running a "
                        "real web scanner behind this engine, where the http-* "
                        "scripts duplicate that scanner's job at a worse standard "
                        "and cost a host-timeout per web service. Off by default "
                        "so a standalone run keeps its web coverage.")
    p.add_argument("--mincvss", type=float, default=7.0)
    # Port-scan technique is TCP connect (-sT). The handshake completes, so it sees
    # ports that raw SYN reports "filtered" on paths that drop crafted packets
    # (virtual switches, L2 filtering) - the common failure where discovery finds 0
    # live hosts against a host that is plainly up.
    p.add_argument("--timing", default="-T4")
    p.add_argument("--candidates-per-service", type=int, default=5)
    p.add_argument("--stop-at-first-session", action="store_true",
                   help="stop exploit fires against a host once it holds an "
                        "exploit session (brute and access checks still run)")
    p.add_argument("--release-msfrpcd", action="store_true",
                   help="at teardown, capture read-only proof of execution in each "
                        "open session, record it, kill the session, and stop a "
                        "daemon we started even with sessions open")
    p.add_argument("--min-rank", default="good",
                   choices=sorted(RANK_VALUES, key=RANK_VALUES.get),
                   help="minimum Metasploit exploit rank to consider (default good)")
    p.add_argument("--no-product-search", action="store_true",
                   help="search Metasploit by CVE only, not by service/product "
                        "name (skips name-keyed modules like distcc_exec)")
    p.add_argument("--lhost", default="", help="pin LHOST (else derived per target)")
    p.add_argument("--retest", default="",
                   help="retest one module instead of scanning: the module to "
                        "re-fire, e.g. exploit/unix/ftp/vsftpd_234_backdoor. "
                        "Requires --retest-host, --retest-port, --retest-payload.")
    p.add_argument("--retest-host", default="", help="retest target host")
    p.add_argument("--retest-port", type=int, default=0, help="retest target port")
    p.add_argument("--retest-payload", default="",
                   help="the payload the original session used, re-fired as-is")
    p.add_argument("--max-hosts", type=int, default=65536)
    p.add_argument("--confirm-threshold", type=int, default=4096)
    p.add_argument("--yes", action="store_true", help="skip scope confirmation")
    p.add_argument("--seed-file",
                   help="JSON of already-analyzed hosts/services to attack "
                        "directly, skipping discovery and scan. Used for a "
                        "second, findings-seeded attack pass.")
    p.add_argument("--checkpoint", default="vapt_run_checkpoint.json")
    p.add_argument("--findings", default="vapt_findings.json")
    p.add_argument("--nmap-out-dir", default="",
                   help="write per-host nmap -sV/vulners XML into this directory")
    p.add_argument("--nse-catalog", default="",
                   help="path to a prebuilt NSE detection catalog for the verify "
                        "pass; empty uses the engine default location")
    p.add_argument("--resume", action="store_true",
                   help="resume from --checkpoint")
    p.add_argument("--no-tui", action="store_true", help="headless")
    p.add_argument("--nmap-path", default="nmap")
    p.add_argument("--msf-host", default=None,
                   help="address the client connects to (default 127.0.0.1)")
    p.add_argument("--msf-iface", default=None,
                   help="bind autostarted msfrpcd to this interface's IP instead of "
                        "the connect host; use when 127.0.0.1 cannot serve the RPC "
                        "listener (resolves the NIC's IPv4)")
    p.add_argument("--msf-port", type=int, default=None)
    p.add_argument("--msf-pass", default=None, help="else MSF_RPC_PASS env")
    ssl = p.add_mutually_exclusive_group()
    ssl.add_argument("--msf-ssl", dest="msf_ssl", action="store_true", default=None)
    ssl.add_argument("--no-msf-ssl", dest="msf_ssl", action="store_false")
    p.add_argument("--msfrpcd-path", default="msfrpcd",
                   help="path to msfrpcd binary for autostart")
    p.add_argument("--msf-config-dir", default="",
                   help="private Metasploit config directory for an autostarted "
                        "msfrpcd, with its database off, so loot and credentials "
                        "stay out of ~/.msf4 (default: ~/.msf4)")
    p.add_argument("--no-msf-autostart", action="store_true",
                   help="do not start msfrpcd; require an already-running daemon")
    p.add_argument("--keep-msfrpcd", action="store_true",
                   help="leave an autostarted msfrpcd running on exit even with "
                        "no open sessions (open sessions are kept either way)")
    p.add_argument("--msf-user", default=None,
                   help="run autostarted msfrpcd as this user (default: the "
                        "sudo-invoking user)")
    p.add_argument("--config-file", default=DEFAULT_CONFIG_FILE,
                   help="persisted run config (msfrpcd password), 0600")
    p.add_argument("--venv-dir", default=DEFAULT_VENV_DIR,
                   help="root-owned venv holding the runtime deps")
    p.add_argument("--no-venv", action="store_true",
                   help="do not bootstrap a venv; use the current interpreter")
    p.add_argument("--log-file", default=None)
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def _resolve_msfrpcd_path(args, cfgfile):
    """Resolve and remember the msfrpcd binary for autostart. An explicit
    --msfrpcd-path wins and is stored. Otherwise reuse a stored path that still
    exists, then search PATH and common locations, storing whatever resolves.
    Raises PreflightError if nothing usable is found."""
    if args.msfrpcd_path != "msfrpcd":
        chosen = args.msfrpcd_path
        if not (os.access(chosen, os.X_OK) or shutil.which(chosen)):
            raise PreflightError(f"--msfrpcd-path not executable: {chosen}")
        cfgfile.set_msfrpcd_path(chosen)
        return chosen
    stored = cfgfile.read_msfrpcd_path()
    if stored and os.access(stored, os.X_OK):
        return stored
    found = find_msfrpcd()
    if found:
        cfgfile.set_msfrpcd_path(found)
        logger.info("located msfrpcd at %s (stored in %s)", found, cfgfile.path)
        return found
    raise PreflightError(
        "msfrpcd not found on PATH or common locations; pass "
        "--msfrpcd-path /path/to/msfrpcd and it will be remembered")


def _startup_error(args, msg):
    """Log a fatal pre-dashboard error and, in TUI mode, also print it to stderr.
    TUI mode attaches no stderr log handler, so without this the terminal stays
    silent and the only trace is the log file."""
    logger.error(msg)
    if not args.no_tui:
        print(f"error: {msg}", file=sys.stderr)


def _run_retest(args):
    """Scoped single-module re-fire to confirm one finding on demand. Attaches to the
    already-running msfrpcd (never autostarts), re-fires the one module with the
    payload the run recorded, prints one RETEST line, and exits. No discovery, scan,
    analyze, brute, or teardown phase runs; the normal pipeline is untouched."""
    if not (args.retest_host and args.retest_port and args.retest_payload):
        print("RETEST error --retest needs --retest-host, --retest-port, and "
              "--retest-payload", flush=True)
        return 2
    mcfg = MsfConfig.from_env(host=args.msf_host, port=args.msf_port,
                              password=args.msf_pass, ssl=args.msf_ssl,
                              lhost=args.lhost or None)
    if not mcfg.password:
        mcfg.password = OrchestrationConfig(args.config_file).read_password()
    client = MsfClient(mcfg)
    try:
        client.connect()
    except Exception as e:
        print(f"RETEST error msfrpcd: {e}", flush=True)
        return 1
    status, detail = client.retest_fire(args.retest, args.retest_host,
                                        int(args.retest_port), args.retest_payload)
    print(f"RETEST {status} {detail}", flush=True)
    return 0


def main(argv=None):
    args = _parse_args(argv)
    _setup_logging(args)

    if args.retest:
        return _run_retest(args)

    specs = list(args.targets)
    if args.target_file:
        specs += _read_lines(args.target_file)
    exspecs = list(args.exclude)
    if args.exclude_file:
        exspecs += _read_lines(args.exclude_file)

    if args.seed_file:
        # Seeded pass: hosts and their services come from a prior pass's findings
        # (e.g. web-discovered CVEs and product versions). Build them straight into
        # the analyzed state and let the normal analyze->attack pipeline run.
        run = _build_seeded_run(args)
        if run is None:
            _startup_error(args, "seed file has no hosts")
            return 2
    elif args.resume and os.path.exists(args.checkpoint):
        run = RunState.load_checkpoint(args.checkpoint, mode=args.mode,
                                       findings_path=args.findings)
        run.normalize_for_resume()
        logger.info("resumed %d host(s) from %s",
                    len(run.snapshot_hosts()), args.checkpoint)
    else:
        targets = expand_targets(specs, max_hosts=args.max_hosts)
        excludes = set(expand_targets(exspecs, max_hosts=args.max_hosts))
        if not args.include_self:
            # Drop the tester's own addresses, but only those inside the scan scope,
            # so unrelated management interfaces are untouched. This is what keeps
            # the run from scanning, exploiting, and brute-forcing the box it runs on.
            selfies = _local_ips() & set(targets)
            if selfies:
                excludes |= selfies
                logger.info("self-exclude: dropping local address(es) in scope: "
                            "%s (use --include-self to test them)",
                            ", ".join(sorted(selfies)))
        targets = [ip for ip in targets if ip not in excludes]
        if not targets:
            _startup_error(args, "no targets in scope")
            return 2
        _scope_guard(targets, args)
        run = RunState(mode=args.mode, checkpoint_path=args.checkpoint,
                       findings_path=args.findings)
        run.add_hosts(targets)

    if not run.snapshot_hosts():
        _startup_error(args, "no targets in scope")
        return 2

    scfg = ScanConfig(nmap_path=args.nmap_path, discovery_top_ports=args.top_ports,
                      discovery_ports=args.ports or "", timing=args.timing,
                      mincvss=args.mincvss, full_ports=not args.no_full_ports,
                      discovery_skip_ping=args.discovery_skip_ping,
                      skip_web_nse=args.no_web_nse,
                      nmap_out_dir=args.nmap_out_dir or "")
    scanner = Scanner(scfg, on_activity=run.record_activity)
    mcfg = MsfConfig.from_env(
        host=args.msf_host, port=args.msf_port, password=args.msf_pass,
        ssl=args.msf_ssl, candidates_per_service=args.candidates_per_service,
        rank_floor=RANK_VALUES[args.min_rank],
        product_search=not args.no_product_search,
        lhost=args.lhost or "")
    cfgfile = OrchestrationConfig(args.config_file)
    msfrpcd_path = args.msfrpcd_path
    run_as = None
    bind_host = None
    try:
        # Password: --msf-pass or MSF_RPC_PASS, else the persisted credential,
        # generating one only when we will start msfrpcd ourselves.
        if not mcfg.password:
            mcfg.password = (cfgfile.read_password() if args.no_msf_autostart
                             else cfgfile.ensure_password())
        # Binary, run-as user, and bind address: only needed when we start it. The
        # user we drop to keeps msfrpcd in its own gem and ~/.msf4 environment.
        if not args.no_msf_autostart:
            msfrpcd_path = _resolve_msfrpcd_path(args, cfgfile)
            run_as = resolve_run_as(args.msf_user)
            # --msf-iface pins the daemon's bind address to a NIC's IP. If the
            # operator did not also pin --msf-host, point the client at that same IP,
            # since a daemon bound only to the NIC will not answer on loopback - the
            # usual reason for using --msf-iface in the first place. An explicit
            # --msf-host always wins (bind one address, connect another).
            if args.msf_iface:
                bind_host = resolve_iface_ip(args.msf_iface)
                if args.msf_host is None:
                    mcfg.host = bind_host
                logger.info("msfrpcd will bind %s (iface %s); client connects %s",
                            bind_host, args.msf_iface, mcfg.host)
    except PreflightError as e:
        _startup_error(args, f"preflight failed: {e}")
        return 1

    msf_client = MsfClient(mcfg, on_activity=run.record_activity)
    fw = FirewallManager()
    msfd = MsfdManager(host=mcfg.host, port=mcfg.port, password=mcfg.password,
                       ssl=mcfg.ssl, username=mcfg.username,
                       msfrpcd_path=msfrpcd_path,
                       autostart=not args.no_msf_autostart, run_as=run_as,
                       bind_host=bind_host, config_dir=args.msf_config_dir)

    try:
        warnings = preflight(args.nmap_path, msf_client, msfd)
        for w in warnings:
            logger.warning("preflight: %s", w)
    except PreflightError as e:
        _startup_error(args, f"preflight failed: {e}")
        return 1

    ocfg = OrchestratorConfig(
        workers=args.workers, fire_workers=args.fire_workers,
        chunk_size=args.chunk_size, checkpoint_interval=args.checkpoint_interval,
        discovery_batch=args.discovery_batch,
        verify_catalog_path=args.nse_catalog or "",
        keep_msfrpcd=args.keep_msfrpcd,
        stop_at_first_session=args.stop_at_first_session,
        release_msfrpcd=args.release_msfrpcd)
    orch = Orchestrator(run, scanner, msf_client, fw, msfd, ocfg, cfgfile)
    orch.seeded = bool(args.seed_file)

    display = None
    if not args.no_tui:
        try:
            from tui import Dashboard
            display = Dashboard(run)
            display.start()
        except Exception as e:
            logger.warning("TUI unavailable (%s); running headless", e)
            display = None

    orch.run_pipeline(display)

    s = run.stats()
    logger.info("done: %d live, %d compromised, %d access, %d session(s)",
                s.live, s.compromised, s.access, s.sessions)
    return 0


if __name__ == "__main__":
    sys.exit(main())
