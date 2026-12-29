#!/usr/bin/env python3
# =============================================================================
# Location    automation/state.py
# Author      Keith Pachulski
# Company     Red Cell Security LLC
# Email       keith@redcellsecurity.org
# Website     www.redcellsecurity.org
#
# License     MIT License
#
# Purpose     Shared run state, host lifecycle, stats, and checkpoint/findings
#             persistence for the orchestrator. Single source of truth read by
#             the TUI and written by the pipeline workers under one lock.
#             Checkpoint and findings writes are serialized and use a unique temp
#             file per write, so concurrent savers never collide.
#
# SECURITY NOTICE
#             This software is intended for authorized security assessment and
#             defensive operations only. Use it exclusively on systems you own or
#             are explicitly permitted to test. Unauthorized use may violate law.
#
# DISCLAIMER
#             This software is provided "as is" without warranty of any kind. The
#             author and Red Cell Security LLC accept no liability for damage or
#             misuse arising from its operation.
# =============================================================================

"""
state.py - shared run state, host lifecycle, stats, and persistence.

Single source of truth read by the TUI and written by the pipeline workers.
All access is guarded by an RLock. Persistence (checkpoint and findings) takes a
brief locked snapshot then performs file IO unlocked, so disk writes never block
a TUI repaint. Resume support rewinds in-flight states to a safe re-entry point.

Proven-impact model: a host is COMPROMISED only when it has a session, a valid
credential, or a confirmed unauthenticated/misconfiguration access. There is no
check verdict; nothing merely "potentially vulnerable" is a finding. CVEs stay on
services as context, not as findings.
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Iterable

logger = logging.getLogger(__name__)

TOOL = "Latchkey-Engine"

# Fallback version, bumped at release time. Used verbatim when git tags cannot be
# read at runtime - an exported/copied tree with no .git, no git binary on PATH, or
# a repo with no tags yet. _resolve_version() overrides it with `git describe` when
# this file lives in a tagged git checkout.
_VERSION_FALLBACK = "0.3.0"

def _resolve_version():
    """Derive the version from git tags of the checkout this file lives in, so the
    stamp in findings JSON and the TUI tracks releases instead of a stale literal.
    Runs `git describe --tags` against state.py's own directory (not the cwd, which
    the orchestrator changes on re-exec): a tagged commit yields e.g. 'v0.3.0', a
    commit past the tag 'v0.3.0-4-gabc1234', a modified tree a '-dirty' suffix.
    Any failure - no git, no .git, no tags, timeout - falls back to the literal.
    Resolved once at import; version does not change within a run."""
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        out = subprocess.run(
            ["git", "-C", here, "describe", "--tags", "--dirty", "--always"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=5, text=True)
    except (OSError, subprocess.SubprocessError):
        return _VERSION_FALLBACK
    tag = out.stdout.strip()
    if out.returncode != 0 or not tag:
        return _VERSION_FALLBACK
    return tag

VERSION = _resolve_version()


def _now() -> float:
    return time.time()


# --- enums -----------------------------------------------------------------

class HostState(str, Enum):
    QUEUED = "queued"
    DISCOVERED = "discovered"
    DOWN = "down"
    SCANNING = "scanning"
    ANALYZED = "analyzed"
    ATTACKING = "attacking"       # exploit fire, login brute, and unauth run
    COMPROMISED = "compromised"   # proven: session, credential, or access
    CLEAN = "clean"               # alive, fully attacked, nothing proven
    INCOMPLETE = "incomplete"     # testing stopped at a time limit, nothing proven
    UNREACHABLE = "unreachable"   # was live, then stopped answering mid-run
    ERROR = "error"


class Verdict(str, Enum):
    """Retained for NSE vuln-script normalization in the scanner. Not a host
    state and not a finding under the proven-impact model."""
    VULNERABLE = "vulnerable"
    LIKELY = "likely"
    SAFE = "safe"
    UNSUPPORTED = "unsupported"
    UNKNOWN = "unknown"


ACTIVE_STATES = frozenset({
    HostState.DISCOVERED, HostState.SCANNING, HostState.ANALYZED,
    HostState.ATTACKING,
})
RESULT_STATES = frozenset({HostState.COMPROMISED})
TERMINAL_STATES = frozenset({
    HostState.DOWN, HostState.COMPROMISED, HostState.CLEAN, HostState.ERROR,
    HostState.UNREACHABLE, HostState.INCOMPLETE,
})
_COMPLETED = TERMINAL_STATES

# UNREACHABLE is reachable from every live state: a host can stop answering at any
# point after discovery, including after it was already proven compromised. It is
# deliberately distinct from DOWN, which means the host never answered discovery at
# all. Collapsing the two would relabel a host the test knocked over as "never up"
# and hide both the availability impact and the coverage gap. INCOMPLETE is distinct
# from DOWN and CLEAN for the same reason: we stopped looking, so neither "nothing
# there" nor "nothing wrong" is a result the run can stand behind.
_TRANSITIONS = {
    HostState.QUEUED: frozenset({HostState.DISCOVERED, HostState.DOWN,
                                 HostState.INCOMPLETE}),
    HostState.DISCOVERED: frozenset({HostState.SCANNING, HostState.UNREACHABLE}),
    HostState.SCANNING: frozenset({HostState.ANALYZED, HostState.UNREACHABLE}),
    HostState.ANALYZED: frozenset({HostState.ATTACKING, HostState.CLEAN,
                                   HostState.INCOMPLETE, HostState.UNREACHABLE}),
    HostState.ATTACKING: frozenset({HostState.COMPROMISED, HostState.CLEAN,
                                    HostState.INCOMPLETE, HostState.UNREACHABLE}),
    HostState.DOWN: frozenset(),
    HostState.COMPROMISED: frozenset({HostState.UNREACHABLE}),
    # clean can still be upgraded to compromised when the late global brute phase
    # finds a credential on a host the per-host attack left clean.
    HostState.CLEAN: frozenset({HostState.COMPROMISED, HostState.UNREACHABLE}),
    HostState.INCOMPLETE: frozenset({HostState.COMPROMISED, HostState.UNREACHABLE}),
    HostState.UNREACHABLE: frozenset(),
    HostState.ERROR: frozenset(),
}

# States unsafe to trust after a crash; rewind to the last stable point on resume.
_RESUME_REWIND = {
    HostState.SCANNING: HostState.DISCOVERED,
    HostState.ATTACKING: HostState.ANALYZED,
}

# Old check-era states mapped forward when loading a pre-0.3 checkpoint.
_LEGACY_STATE = {
    "candidates": "analyzed",
    "no_candidates": "clean",
    "checking": "analyzed",
    "exploitable": "attacking",
    "not_exploitable": "clean",
    "exploiting": "attacking",
    "exploited": "compromised",
    "failed": "clean",
}


class InvalidTransition(Exception):
    pass


_NSE_STATE_RE = re.compile(r"state\s*[:=]\s*([a-z()\s]+)", re.IGNORECASE)


def verdict_from_nse(text: str) -> Verdict:
    """Normalize NSE vuln-script output text to a Verdict. The nmap vulns library
    prints an authoritative "State:" line (NOT VULNERABLE, VULNERABLE, VULNERABLE
    (DoS), LIKELY VULNERABLE, UNKNOWN (unable to test)), so read that first and
    trust it over any loose "VULNERABLE" token in the title. Scripts that print no
    State line fall back to the free-text token scan. Order matters in both
    branches, the more specific state is tested before the substring it contains."""
    t = (text or "").lower()
    m = _NSE_STATE_RE.search(t)
    if m:
        state = m.group(1)
        if "not vulnerable" in state:
            return Verdict.SAFE
        if "unknown" in state:
            return Verdict.UNKNOWN
        if "likely" in state:
            return Verdict.LIKELY
        if "vulnerable" in state:
            return Verdict.VULNERABLE
    if "not vulnerable" in t:
        return Verdict.SAFE
    if "likely" in t or "appears" in t:
        return Verdict.LIKELY
    if "vulnerable" in t:
        return Verdict.VULNERABLE
    return Verdict.UNKNOWN


# --- records ---------------------------------------------------------------

@dataclass
class CVE:
    cve_id: str
    cvss: float = 0.0
    exploit: bool = False          # vulners flagged a public exploit (*EXPLOIT*)
    source: str = "vulners"

    @classmethod
    def from_dict(cls, d):
        return cls(cve_id=d["cve_id"], cvss=float(d.get("cvss", 0.0)),
                   exploit=bool(d.get("exploit", False)),
                   source=d.get("source", "vulners"))


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    name: str = ""                 # nmap service name, e.g. microsoft-ds
    product: str = ""
    version: str = ""
    cpe: str = ""
    method: str = ""               # nmap service detection method: probed | table
    conf: int = 0                  # nmap confidence 0-10 for the identification
    cves: list[CVE] = field(default_factory=list)
    # every CVE id vulners attributes to the detected version, before the mincvss
    # floor; the exploit selector checks a module's own CVEs against this
    vuln_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d):
        s = cls(port=int(d["port"]), protocol=d.get("protocol", "tcp"),
                name=d.get("name", ""), product=d.get("product", ""),
                version=d.get("version", ""), cpe=d.get("cpe", ""),
                method=d.get("method", ""), conf=int(d.get("conf", 0) or 0))
        s.cves = [CVE.from_dict(x) for x in d.get("cves", [])]
        s.vuln_ids = [str(x) for x in d.get("vuln_ids", []) or []]
        return s


@dataclass
class Candidate:
    module: str                    # full msf path, or nse script id
    cve_id: str = ""               # CVE this candidate maps to, if any
    rank: str = ""                 # msf rank name (display + findings)
    port: int = 0
    source: str = "msf"            # msf | product | auxiliary | unauth | nse
    fire_status: str = ""          # "" until fired: session|no_session|blocked|error|skipped
    fire_detail: str = ""          # reason a fire blocked/failed, for review

    @classmethod
    def from_dict(cls, d):
        return cls(module=d["module"], cve_id=d.get("cve_id", ""),
                   rank=d.get("rank", ""), port=int(d.get("port", 0)),
                   source=d.get("source", "msf"),
                   fire_status=d.get("fire_status", ""),
                   fire_detail=d.get("fire_detail", ""))


@dataclass
class Session:
    session_id: str
    module: str
    payload: str = ""
    info: str = ""
    port: int = 0                  # rhost service port this session sits on
    opened_at: float = field(default_factory=_now)
    proof: str = ""                # read-only proof-of-execution output, if captured
    released_at: float = 0.0       # when the session was proved and killed; 0 if still open

    @classmethod
    def from_dict(cls, d):
        return cls(session_id=str(d["session_id"]), module=d.get("module", ""),
                   payload=d.get("payload", ""), info=d.get("info", ""),
                   port=int(d.get("port", 0)),
                   opened_at=float(d.get("opened_at", _now())),
                   proof=d.get("proof", ""),
                   released_at=float(d.get("released_at", 0.0) or 0.0))


@dataclass
class Credential:
    service: str                   # nmap service name (ssh, mysql, ...)
    port: int
    username: str
    password: str
    module: str                    # the login scanner that found it
    session_id: str = ""           # set when the login opened a session
    found_at: float = field(default_factory=_now)
    verified: bool = False         # a separate login with it succeeded
    suspect: bool = False          # matches a known false-positive pattern

    @property
    def counts(self) -> bool:
        """Whether this is evidence of access. A suspect guess is not until a login
        proves it."""
        return self.verified or bool(self.session_id) or not self.suspect

    @classmethod
    def from_dict(cls, d):
        return cls(service=d.get("service", ""), port=int(d.get("port", 0)),
                   username=d.get("username", ""), password=d.get("password", ""),
                   module=d.get("module", ""),
                   session_id=str(d.get("session_id", "")),
                   found_at=float(d.get("found_at", _now())),
                   verified=bool(d.get("verified", False)),
                   suspect=bool(d.get("suspect", False)))


@dataclass
class Access:
    """Confirmed unauthenticated or misconfiguration access, the proof produced by
    the unauth/auxiliary tier. Not a maybe: the module established or read
    something (null session, unauth Redis keys, anonymous FTP listing)."""
    service: str
    port: int
    module: str
    proof: str                     # one-line proof text
    found_at: float = field(default_factory=_now)

    @classmethod
    def from_dict(cls, d):
        return cls(service=d.get("service", ""), port=int(d.get("port", 0)),
                   module=d.get("module", ""), proof=d.get("proof", ""),
                   found_at=float(d.get("found_at", _now())))


@dataclass
class Host:
    ip: str
    hostname: str = ""
    state: HostState = HostState.QUEUED
    os_match: str = ""             # os/arch fingerprint for payload selection
    arch: str = ""
    services: list[Service] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    sessions: list[Session] = field(default_factory=list)
    credentials: list[Credential] = field(default_factory=list)
    access: list[Access] = field(default_factory=list)
    error: str = ""
    notes: str = ""
    # set when the liveness breaker trips: when the host stopped answering, and the
    # operation that was last started against it, for cause correlation.
    unreachable_at: float = 0.0
    last_op: str = ""              # description of the last operation started
    last_op_at: float = 0.0        # when that operation started
    unreachable_cause: str = ""    # last_op frozen at the moment the breaker tripped
    incomplete: str = ""           # why testing is partial, empty when it is not
    created_at: float = field(default_factory=_now)
    updated_at: float = field(default_factory=_now)

    @property
    def open_ports(self) -> int:
        return len(self.services)

    @property
    def cve_count(self) -> int:
        return sum(len(s.cves) for s in self.services)

    @property
    def exploit_cve_count(self) -> int:
        return sum(1 for s in self.services for c in s.cves if c.exploit)

    @property
    def session_count(self) -> int:
        return len(self.sessions)

    @property
    def credential_count(self) -> int:
        return len(self.credentials)

    @property
    def access_count(self) -> int:
        return len(self.access)

    @property
    def is_compromised(self) -> bool:
        """Proven impact: a session, a confirmed access, or a credential that is not
        an unproven suspect guess."""
        return bool(self.sessions or self.access
                    or any(c.counts for c in self.credentials))

    @classmethod
    def from_dict(cls, d):
        h = cls(ip=d["ip"])
        h.hostname = d.get("hostname", "")
        raw = d.get("state", "queued")
        raw = _LEGACY_STATE.get(raw, raw)
        try:
            h.state = HostState(raw)
        except ValueError:
            h.state = HostState.QUEUED
        h.os_match = d.get("os_match", "")
        h.arch = d.get("arch", "")
        h.error = d.get("error", "")
        h.notes = d.get("notes", "")
        h.unreachable_at = float(d.get("unreachable_at", 0.0) or 0.0)
        h.last_op = d.get("last_op", "")
        h.last_op_at = float(d.get("last_op_at", 0.0) or 0.0)
        h.unreachable_cause = d.get("unreachable_cause", "")
        h.incomplete = d.get("incomplete", "")
        h.created_at = float(d.get("created_at", _now()))
        h.updated_at = float(d.get("updated_at", h.created_at))
        h.services = [Service.from_dict(x) for x in d.get("services", [])]
        h.candidates = [Candidate.from_dict(x) for x in d.get("candidates", [])]
        h.sessions = [Session.from_dict(x) for x in d.get("sessions", [])]
        h.credentials = [Credential.from_dict(x)
                         for x in d.get("credentials", [])]
        h.access = [Access.from_dict(x) for x in d.get("access", [])]
        return h


@dataclass(frozen=True)
class Stats:
    total: int
    queued: int
    live: int
    down: int
    unreachable: int
    scanning: int
    analyzed: int
    attacking: int
    compromised: int
    clean: int
    errored: int
    completed: int
    sessions: int
    credentials: int
    access: int
    cves: int
    exploit_cves: int
    active_workers: int
    phase: str
    mode: str
    elapsed: float
    incomplete: int = 0            # hosts only partly tested, whatever their state


@dataclass(frozen=True)
class Activity:
    ts: float
    source: str
    text: str


# --- run state -------------------------------------------------------------

class RunState:
    def __init__(self, mode="autopwn", checkpoint_path=None, findings_path=None):
        self._lock = threading.RLock()
        # serializes checkpoint and findings writes; discovery, the main loop, and
        # workers can all save at once
        self._write_lock = threading.Lock()
        self._hosts: dict[str, Host] = {}
        self.mode = mode or "autopwn"
        self.phase = "init"
        self._active_workers = 0
        self.started_at = _now()
        self.checkpoint_path = checkpoint_path
        self.findings_path = findings_path
        self._activity = deque(maxlen=500)   # ephemeral command feed; not persisted

    # -- population --

    def add_host(self, ip):
        with self._lock:
            if ip not in self._hosts:
                self._hosts[ip] = Host(ip=ip)

    def add_hosts(self, ips: Iterable[str]):
        with self._lock:
            for ip in ips:
                if ip not in self._hosts:
                    self._hosts[ip] = Host(ip=ip)

    def has_host(self, ip) -> bool:
        with self._lock:
            return ip in self._hosts

    def get_state(self, ip) -> HostState:
        with self._lock:
            return self._hosts[ip].state

    # -- mutation --

    def transition(self, ip, new_state):
        with self._lock:
            h = self._hosts[ip]
            if new_state == HostState.CLEAN and h.incomplete:
                new_state = HostState.INCOMPLETE  # partly tested is not clean
            if new_state == h.state:
                return
            if new_state != HostState.ERROR:
                allowed = _TRANSITIONS.get(h.state, frozenset())
                if new_state not in allowed:
                    raise InvalidTransition(
                        f"{ip}: {h.state.value} -> {new_state.value}")
            h.state = new_state
            h.updated_at = _now()
        logger.debug("state %s -> %s", ip, new_state.value)

    def set_error(self, ip, msg):
        with self._lock:
            if ip in self._hosts:
                self._hosts[ip].error = str(msg)
        self.transition(ip, HostState.ERROR)

    def set_hostname(self, ip, hostname):
        with self._lock:
            h = self._hosts[ip]
            h.hostname = hostname or ""
            h.updated_at = _now()

    def set_fingerprint(self, ip, os_match="", arch=""):
        with self._lock:
            h = self._hosts[ip]
            if os_match:
                h.os_match = os_match
            if arch:
                h.arch = arch
            h.updated_at = _now()

    def add_service(self, ip, service: Service):
        with self._lock:
            h = self._hosts[ip]
            h.services.append(service)
            h.updated_at = _now()

    def set_services(self, ip, services):
        with self._lock:
            h = self._hosts[ip]
            h.services = list(services)
            h.updated_at = _now()

    def add_candidate(self, ip, candidate: Candidate):
        with self._lock:
            h = self._hosts[ip]
            h.candidates.append(candidate)
            h.updated_at = _now()

    def set_candidates(self, ip, candidates):
        with self._lock:
            h = self._hosts[ip]
            h.candidates = list(candidates)
            h.updated_at = _now()

    def update_candidate_fire(self, ip, module, status, detail=""):
        with self._lock:
            h = self._hosts[ip]
            for c in h.candidates:
                if c.module == module:
                    c.fire_status = status or ""
                    if detail:
                        c.fire_detail = detail
            h.updated_at = _now()

    def add_session(self, ip, session: Session):
        with self._lock:
            h = self._hosts[ip]
            h.sessions.append(session)
            h.updated_at = _now()

    def set_host_op(self, ip, description):
        """Record the operation just started against a host, for cause correlation
        if the host stops answering. Overwritten by each new operation, so it holds
        the most recent one; phases run concurrently, so this is the last thing
        started, not proof of what killed the host."""
        with self._lock:
            h = self._hosts.get(ip)
            if h is None:
                return
            h.last_op = description or ""
            h.last_op_at = _now()

    def mark_unreachable(self, ip):
        """Trip the liveness breaker for a host: freeze the operation that was last
        started against it as the correlated cause, stamp the time, and move it to
        UNREACHABLE so every remaining phase skips it. Returns (True, cause) when
        this call tripped it, (False, "") when the host is already unreachable or
        unknown. Never raises on an illegal transition."""
        with self._lock:
            h = self._hosts.get(ip)
            if h is None or h.state == HostState.UNREACHABLE:
                return False, ""
            h.unreachable_at = _now()
            h.unreachable_cause = h.last_op or ""
            try:
                h.state = HostState.UNREACHABLE
            except Exception:
                pass
            h.updated_at = _now()
            cause = h.unreachable_cause
        logger.warning("host %s stopped answering; marking unreachable and "
                       "skipping its remaining phases%s", ip,
                       f" (last operation: {cause})" if cause else "")
        return True, cause

    def set_session_proof(self, ip, session_id, proof, released_at):
        """Record proof-of-execution output and the release timestamp on a session,
        matched by id. Written at teardown when sessions are proved and killed
        rather than kept, so the finding carries the evidence the live session no
        longer can. No-op when the host or session id is unknown."""
        with self._lock:
            h = self._hosts.get(ip)
            if h is None:
                return
            for s in h.sessions:
                if str(s.session_id) == str(session_id):
                    s.proof = proof or ""
                    s.released_at = released_at or 0.0
                    h.updated_at = _now()
                    return

    def add_credential(self, ip, cred: Credential):
        with self._lock:
            h = self._hosts[ip]
            h.credentials.append(cred)
            h.updated_at = _now()

    def verify_credential(self, ip, cred: Credential):
        """Mark a recorded credential proven by a separate successful login."""
        with self._lock:
            for c in self._hosts[ip].credentials:
                if (c.port, c.username, c.password) == (
                        cred.port, cred.username, cred.password):
                    c.verified = True

    def set_incomplete(self, ip, reason):
        """Record that testing of this host is partial and why. The host keeps
        moving through the pipeline on what was found, but can no longer end
        CLEAN."""
        with self._lock:
            h = self._hosts[ip]
            h.incomplete = "; ".join(x for x in (h.incomplete, str(reason)) if x)
            h.updated_at = _now()

    def add_access(self, ip, acc: Access):
        with self._lock:
            h = self._hosts[ip]
            h.access.append(acc)
            h.updated_at = _now()

    def add_nse_cve(self, ip, port, cve_id, script_id=""):
        """Attach a CVE an NSE detection script confirmed to the matching service,
        so it feeds candidate selection. Deduped against CVEs already on the service
        (from vulners), and marked source 'nse' so its origin is visible. No-op when
        the service or CVE is already present."""
        with self._lock:
            h = self._hosts.get(ip)
            if h is None:
                return
            cid = (cve_id or "").upper()
            if not cid:
                return
            for svc in h.services:
                if svc.port != port:
                    continue
                if any((c.cve_id or "").upper() == cid for c in svc.cves):
                    return
                svc.cves.append(CVE(cve_id=cid, cvss=0.0, exploit=False,
                                    source="nse"))
                h.updated_at = _now()
                return

    def set_note(self, ip, note):
        with self._lock:
            h = self._hosts[ip]
            h.notes = note or ""
            h.updated_at = _now()

    def set_phase(self, phase):
        with self._lock:
            self.phase = phase
            self._activity.append(Activity(_now(), "phase", f"phase {phase}"))

    def record_activity(self, source, text):
        """Append a one-line command/operation to the ephemeral feed. Thread-safe;
        many workers call this. Bounded by the deque maxlen."""
        with self._lock:
            self._activity.append(Activity(_now(), source, text))

    def recent_activity(self, limit):
        """Most recent feed entries, oldest first, capped at limit."""
        with self._lock:
            if limit <= 0:
                return []
            return list(self._activity)[-limit:]

    @contextmanager
    def worker_slot(self):
        with self._lock:
            self._active_workers += 1
        try:
            yield
        finally:
            with self._lock:
                self._active_workers -= 1

    # -- aggregation and reads --

    def stats(self) -> Stats:
        with self._lock:
            counts = {s: 0 for s in HostState}
            sessions = cves = exploit_cves = credentials = access = 0
            incomplete = unswept = 0
            for h in self._hosts.values():
                counts[h.state] += 1
                sessions += len(h.sessions)
                credentials += sum(1 for c in h.credentials if c.counts)
                if h.incomplete:
                    incomplete += 1
                    if h.state == HostState.INCOMPLETE and not h.services:
                        unswept += 1    # never answered, so not known to be live
                access += len(h.access)
                cves += h.cve_count
                exploit_cves += h.exploit_cve_count
            total = len(self._hosts)
            completed = sum(counts[s] for s in _COMPLETED)
            queued = counts[HostState.QUEUED]
            down = counts[HostState.DOWN]
            return Stats(
                total=total,
                queued=queued,
                live=total - queued - down - unswept,
                down=down,
                unreachable=counts[HostState.UNREACHABLE],
                scanning=counts[HostState.SCANNING],
                analyzed=counts[HostState.ANALYZED],
                attacking=counts[HostState.ATTACKING],
                compromised=counts[HostState.COMPROMISED],
                clean=counts[HostState.CLEAN],
                errored=counts[HostState.ERROR],
                completed=completed,
                sessions=sessions,
                credentials=credentials,
                access=access,
                cves=cves,
                exploit_cves=exploit_cves,
                active_workers=self._active_workers,
                phase=self.phase,
                mode=self.mode,
                elapsed=_now() - self.started_at,
                incomplete=incomplete,
            )

    def _select(self, states, limit):
        # caller holds the lock. Slice before deepcopy so only shown rows copy.
        hosts = [h for h in self._hosts.values() if h.state in states]
        hosts.sort(key=lambda h: h.updated_at, reverse=True)
        if limit is not None:
            hosts = hosts[:limit]
        return [copy.deepcopy(h) for h in hosts]

    def active_hosts(self, limit=None):
        with self._lock:
            return self._select(ACTIVE_STATES, limit)

    def result_hosts(self, limit=None):
        """Hosts to show as results: those in a result state, plus any host that has
        already proven impact (a session, credential, or access) even while it keeps
        attacking other candidates, so the header count and the panel never
        disagree."""
        with self._lock:
            hosts = [h for h in self._hosts.values()
                     if h.state in RESULT_STATES or h.sessions
                     or h.credentials or h.access]
            hosts.sort(key=lambda h: h.updated_at, reverse=True)
            if limit is not None:
                hosts = hosts[:limit]
            return [copy.deepcopy(h) for h in hosts]

    def snapshot_hosts(self):
        with self._lock:
            return [copy.deepcopy(h) for h in self._hosts.values()]

    def host_copy(self, ip):
        """Deep copy of one host under lock, or None if unknown. Pipeline workers
        read a stable snapshot this way without holding the lock during scan."""
        with self._lock:
            h = self._hosts.get(ip)
            return copy.deepcopy(h) if h is not None else None

    def pending_hosts(self):
        """IPs not in a terminal state, for the pipeline to schedule."""
        with self._lock:
            return [h.ip for h in self._hosts.values()
                    if h.state not in TERMINAL_STATES]

    def live_hosts(self):
        """IPs of hosts that were scanned (have at least one service). Used by the
        post-exploitation verification pass to iterate real targets."""
        with self._lock:
            return [h.ip for h in self._hosts.values() if h.services]

    # -- resume --

    def normalize_for_resume(self):
        rewound = 0
        with self._lock:
            for h in self._hosts.values():
                target = _RESUME_REWIND.get(h.state)
                if target is not None:
                    h.state = target
                    h.updated_at = _now()
                    rewound += 1
        if rewound:
            logger.info("resume: rewound %d in-flight host(s)", rewound)
        return rewound

    # -- persistence --

    def _serialize(self) -> dict:
        with self._lock:
            return {
                "tool": TOOL,
                "version": VERSION,
                "mode": self.mode,
                "phase": self.phase,
                "started_at": self.started_at,
                "saved_at": _now(),
                "hosts": [asdict(h) for h in self._hosts.values()],
            }

    def save_checkpoint(self, path=None):
        path = path or self.checkpoint_path
        if not path:
            return
        data = self._serialize()
        with self._write_lock:
            _atomic_write_json(path, data)

    @classmethod
    def load_checkpoint(cls, path, mode=None, findings_path=None):
        with open(path) as f:
            data = json.load(f)
        rs = cls(mode=mode or data.get("mode", "autopwn"),
                 checkpoint_path=path, findings_path=findings_path)
        rs.started_at = float(data.get("started_at", _now()))
        rs.phase = data.get("phase", "init")
        hosts = {}
        for hd in data.get("hosts", []):
            h = Host.from_dict(hd)
            hosts[h.ip] = h
        rs._hosts = hosts
        return rs

    def write_findings(self, path=None):
        path = path or self.findings_path
        if not path:
            return None
        data = self._build_findings()
        with self._write_lock:
            _atomic_write_json(path, data)
        return path

    def write_nse_detections(self, detections, path=None):
        """Write the verify phase's NSE detections to verify_findings.json beside
        the findings file, for the console to classify and ingest. Raw detection
        facts only; the console owns severity and titles. No findings path or no
        detections writes nothing and returns None."""
        if not detections:
            return None
        if path is None:
            if not self.findings_path:
                return None
            path = os.path.join(os.path.dirname(self.findings_path),
                                "verify_findings.json")
        data = {
            "run": {"tool": TOOL, "version": VERSION, "mode": self.mode,
                    "finished_at": _now()},
            "detections": detections,
        }
        with self._write_lock:
            _atomic_write_json(path, data)
        return path

    def _build_findings(self) -> dict:
        """Proven findings only: one row per session, credential, and access. CVEs
        stay on services in the checkpoint as context and are not emitted here."""
        with self._lock:
            stats = self.stats()
            findings = []
            for h in self._hosts.values():
                if h.state == HostState.UNREACHABLE:
                    findings.append(_unreachable_row(h))
                for s in h.sessions:
                    findings.append(_session_row(h, s))
                for cred in h.credentials:
                    findings.append(_credential_row(h, cred))
                for acc in h.access:
                    findings.append(_access_row(h, acc))
            return {
                "run": {
                    "tool": TOOL,
                    "version": VERSION,
                    "mode": self.mode,
                    "started_at": self.started_at,
                    "finished_at": _now(),
                },
                "summary": asdict(stats),
                "findings": findings,
            }


# --- module helpers --------------------------------------------------------

def _session_row(host, s):
    return {
        "ip": host.ip,
        "hostname": host.hostname or None,
        "host_state": host.state.value,
        "finding_type": "session",
        "module": s.module or None,
        "payload": s.payload or None,
        "port": s.port or None,
        "session_id": s.session_id,
        "info": s.info or None,
        "proof": s.proof or None,
        "released_at": s.released_at or None,
        "exploited": True,
    }


def _unreachable_row(host):
    """A host that was live and then stopped answering during testing. Reported as
    an availability impact in its own right: the target was taken off the network by
    the activity against it. cause is the operation last started against this host
    before it dropped, with the seconds between that start and the drop, so the
    operator can correlate. Phases run concurrently, so this is correlation and not
    proof of causation."""
    delta = None
    if host.unreachable_at and host.last_op_at:
        delta = round(host.unreachable_at - host.last_op_at, 1)
    return {
        "ip": host.ip,
        "hostname": host.hostname or None,
        "host_state": host.state.value,
        "finding_type": "unreachable",
        "unreachable_at": host.unreachable_at or None,
        "cause": host.unreachable_cause or None,
        "seconds_after_cause": delta,
        "open_ports": len(host.services),
        "exploited": False,
    }


def _credential_row(host, cred):
    return {
        "ip": host.ip,
        "hostname": host.hostname or None,
        "host_state": host.state.value,
        "finding_type": "credential",
        "port": cred.port or None,
        "protocol": "tcp",
        "service": cred.service or None,
        "module": cred.module or None,
        "username": cred.username,
        "password": cred.password,
        "exploited": bool(cred.session_id),
        "session_id": cred.session_id or None,
        "verified": cred.verified or bool(cred.session_id),
        "suspect": cred.suspect,
    }


def _access_row(host, acc):
    return {
        "ip": host.ip,
        "hostname": host.hostname or None,
        "host_state": host.state.value,
        "finding_type": "access",
        "port": acc.port or None,
        "protocol": "tcp",
        "service": acc.service or None,
        "module": acc.module or None,
        "proof": acc.proof or None,
        "exploited": True,
    }


def _hand_to_invoker(path):
    """Give a run artifact to the user who invoked sudo.

    The engine runs as root, and tempfile.mkstemp creates its temp file mode 0600
    owned by root no matter what the umask is. os.replace preserves that, so every
    JSON artifact lands readable only by root while run.log, written through a
    plain FileHandler, stays world-readable. The non-root console or operator that
    launched the run can then read the log but not the findings, which silently
    costs the run every session, credential and access it proved.

    Ownership moves to the invoking user; the mode stays 0600 because findings
    carry recovered credentials in clear text. No-op when not root or not under
    sudo, where the file already belongs to whoever is running."""
    try:
        if os.geteuid() != 0:
            return
    except AttributeError:
        return                              # non-POSIX; nothing to hand over
    uid = os.environ.get("SUDO_UID")
    if not uid:
        return                              # root login, not sudo: leave it alone
    gid = os.environ.get("SUDO_GID")
    try:
        os.chown(path, int(uid), int(gid) if gid else -1)
    except (OSError, ValueError) as e:
        logger.warning("could not hand %s to the invoking user (uid %s): %s; "
                       "a non-root console will not be able to read it",
                       path, uid, e)


def _atomic_write_json(path, data):
    """Write JSON to path atomically, then hand it to the sudo invoker so a non-root
    reader can use it. The temp file is unique per call (mkstemp in the target dir),
    so concurrent writers from different threads can never share or remove each
    other's temp file; the last rename wins."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp",
                               dir=d)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2, sort_keys=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _hand_to_invoker(path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


__all__ = [
    "HostState", "Verdict", "CVE", "Service", "Candidate", "Session",
    "Credential", "Access", "Host", "Stats", "Activity", "RunState",
    "InvalidTransition", "ACTIVE_STATES", "RESULT_STATES", "TERMINAL_STATES",
    "verdict_from_nse", "TOOL", "VERSION",
]
