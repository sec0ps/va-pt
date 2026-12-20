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
# Purpose: Runtime managers for the darkweb recon subsystem: the managed Tor
#          supervisor, which bootstraps in the background with retry and backoff
#          so the console serves at once, and the console's Tailscale TLS
#          identity, which makes the running user the tailscale operator when
#          needed, issues the node certificate with tailscale cert and renews it.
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

"""Runtime managers: the managed Tor process and the console's Tailscale TLS identity.

TorManager launches and supervises the managed tor process for every fetch.

TailscaleTLS gives the console an HTTPS identity on the tailnet. It reads the
node's state from ``tailscale status --json`` (backend state, MagicDNS name,
Tailscale IPv4), waits a bounded time for the node to come up, and has
tailscaled issue the node's Let's Encrypt certificate with ``tailscale cert``
into ``data/tls`` (directory 0700, key 0600). ``tailscale cert`` reuses its
cached certificate until renewal is due, so calling it again is cheap; the
console calls it twice a day and reloads the TLS context when the files change.

``tailscale cert`` needs root or the tailscale operator. When it is refused for
a non-root user and no other operator is set, the console makes the running user
the operator with ``sudo tailscale set --operator=<user>`` (prompting when run
in a terminal) and retries once. An operator that is already a different user is
never replaced. Other failures carry the exact fix, such as HTTPS certificates
being disabled for the tailnet.
"""

import os
import pwd
import json
import shutil
import hashlib
import logging
import threading
import subprocess
import time

from torctl import TorController, TorError, _privileged

log = logging.getLogger("recon.tor")
tls_log = logging.getLogger("recon.tls")


class TorManager:
    """Owns the managed tor for the console's lifetime.

    start_async() bootstraps in a background thread so the console binds and
    serves immediately; jobs block in wait_ready() for up to job_tor_wait. A
    failed bootstrap is retried with backoff (30s doubling to 5 minutes) until it
    succeeds or stop() is called, and every failure is logged with tor's
    progress and last warning so a stall explains itself.
    """

    RETRY_MIN = 30
    RETRY_MAX = 300

    def __init__(self, config):
        self.config = config
        self.controller = TorController(config)
        self._ready = threading.Event()
        self._stopping = threading.Event()
        self._error = None
        self._attempts = 0

    def start(self):
        self._attempt()
        if not self._ready.is_set():
            raise TorError(self._error or "tor failed to start")

    def start_async(self):
        thread = threading.Thread(target=self._loop, name="tor-boot", daemon=True)
        thread.start()

    def _attempt(self):
        self._attempts += 1
        done = threading.Event()
        started = time.time()

        def progress():
            while not done.wait(30):
                log.info("tor still bootstrapping after %ds at %d%% (%s)",
                         time.time() - started, self.controller.bootstrap_percent,
                         self.controller.bootstrap_summary or "no progress reported")

        threading.Thread(target=progress, name="tor-progress", daemon=True).start()
        try:
            log.info("tor bootstrap starting (attempt %d, timeout %ss)", self._attempts,
                     self.config.tor_bootstrap_timeout)
            self.controller.start()
            self._error = None
            self._ready.set()
            log.info("tor bootstrap complete")
        except Exception as exc:
            self._error = str(exc)
            try:
                self.controller.stop()
            except Exception:
                pass
            if self._stopping.is_set():
                return  # shutting down, the interrupted bootstrap is not a failure
            log.error("tor bootstrap failed: %s", exc)
        finally:
            done.set()

    def _loop(self):
        delay = self.RETRY_MIN
        while not self._stopping.is_set():
            self._attempt()
            if self._ready.is_set() or self._stopping.is_set():
                return
            log.info("retrying tor bootstrap in %ds", delay)
            if self._stopping.wait(delay):
                return
            delay = min(self.RETRY_MAX, delay * 2)

    def wait_ready(self, timeout):
        if self._ready.wait(timeout):
            # A console idle for a day lets tor go dormant; wake it before a run.
            self.controller.wake()
            return
        if self._error:
            raise TorError("tor not ready: %s" % self._error)
        raise TorError("tor still bootstrapping (%d%%) after %s seconds"
                       % (self.controller.bootstrap_percent, timeout))

    def is_ready(self):
        return self._ready.is_set()

    def status(self):
        if self._ready.is_set():
            return "ready"
        if self._error:
            return "retrying"
        return "bootstrapping %d%%" % self.controller.bootstrap_percent

    def stop(self):
        self._stopping.set()
        self.controller.stop()
        # A bootstrap still in progress has no process handle yet; end it too.
        from torctl import _tor_pids_on, _reap_pid
        for pid in _tor_pids_on(self.config.tor_data_dir):
            _reap_pid(pid)


class TailscaleError(Exception):
    pass


class TailscaleTLS:
    def __init__(self, config):
        self.config = config
        self.binary = shutil.which("tailscale")
        self.cert_dir = os.path.join(config.data_dir, "tls")
        self.dns_name = None
        self.ipv4 = None

    def _run(self, args, timeout=60):
        if self.binary is None:
            raise TailscaleError("tailscale binary not found on PATH; install Tailscale, "
                                 "or set console_tls to off or files")
        try:
            proc = subprocess.run([self.binary] + args, capture_output=True, text=True,
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            raise TailscaleError("tailscale %s timed out after %ss" % (args[0], timeout))
        return proc

    def refresh_status(self):
        proc = self._run(["status", "--json"], timeout=20)
        if proc.returncode != 0 and not proc.stdout.strip():
            raise TailscaleError("tailscale status failed: %s" % (proc.stderr.strip() or proc.returncode))
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            raise TailscaleError("tailscale status returned unreadable output")
        me = data.get("Self") or {}
        self.dns_name = (me.get("DNSName") or "").rstrip(".") or None
        self.ipv4 = next((ip for ip in me.get("TailscaleIPs") or [] if "." in ip), None)
        return data.get("BackendState") or "Unknown"

    def wait_ready(self, timeout):
        """Block until the node is Running with a MagicDNS name and an IPv4."""
        deadline = time.time() + timeout
        state = "Unknown"
        while True:
            try:
                state = self.refresh_status()
                if state == "Running" and self.dns_name and self.ipv4:
                    return
            except TailscaleError as exc:
                if self.binary is None or time.time() >= deadline:
                    raise
                tls_log.info("waiting for tailscale: %s", exc)
            if time.time() >= deadline:
                if state == "Running":
                    raise TailscaleError("tailscale is running but has no MagicDNS name or IPv4; "
                                         "enable MagicDNS for the tailnet")
                raise TailscaleError("tailscale not running after %ss (state %s); bring it up with "
                                     "'sudo tailscale up'" % (timeout, state))
            time.sleep(3)

    @property
    def cert_file(self):
        return os.path.join(self.cert_dir, "%s.crt" % self.dns_name)

    @property
    def key_file(self):
        return os.path.join(self.cert_dir, "%s.key" % self.dns_name)

    def _fingerprint(self):
        digest = hashlib.sha256()
        for path in (self.cert_file, self.key_file):
            try:
                with open(path, "rb") as fh:
                    digest.update(fh.read())
            except OSError:
                return None
        return digest.hexdigest()

    def _cert(self):
        return self._run(["cert", "--cert-file", self.cert_file, "--key-file", self.key_file,
                          self.dns_name], timeout=180)

    @staticmethod
    def _denied(proc):
        low = (proc.stderr + proc.stdout).lower()
        return "access denied" in low or "permission" in low or "operator" in low

    def _current_operator(self):
        proc = self._run(["debug", "prefs"], timeout=20)
        if proc.returncode != 0:
            return None
        try:
            return json.loads(proc.stdout).get("OperatorUser") or ""
        except ValueError:
            return None

    def grant_operator(self):
        """Make the running user the tailscale operator so it can request the node
        certificate without root. Never replaces a different existing operator."""
        user = pwd.getpwuid(os.getuid()).pw_name
        current = self._current_operator()
        if current and current != user:
            raise TailscaleError("tailscale cert is refused for %s and the tailscale operator is "
                                 "already %s; run the console as %s, or change the operator with "
                                 "'sudo tailscale set --operator=%s'" % (user, current, current, user))
        tls_log.warning("allowing %s to request the tailscale certificate: sudo tailscale set "
                    "--operator=%s", user, user)
        try:
            proc = subprocess.run(_privileged([self.binary, "set", "--operator=%s" % user]),
                                  capture_output=True, text=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise TailscaleError("could not set the tailscale operator: %s" % exc)
        if proc.returncode != 0:
            raise TailscaleError("could not make %s the tailscale operator (%s); run once: "
                                 "sudo tailscale set --operator=%s"
                                 % (user, (proc.stderr or proc.stdout).strip() or "sudo refused", user))

    def ensure_cert(self):
        """Fetch or renew the node certificate. Returns True when the files changed."""
        if not self.dns_name:
            self.refresh_status()
        os.makedirs(self.cert_dir, exist_ok=True)
        os.chmod(self.cert_dir, 0o700)
        before = self._fingerprint()
        proc = self._cert()
        if proc.returncode != 0 and self._denied(proc) and os.geteuid() != 0:
            self.grant_operator()
            proc = self._cert()
        if proc.returncode != 0:
            raise TailscaleError(self._explain(proc.stderr.strip() or proc.stdout.strip()))
        if os.path.exists(self.key_file):
            os.chmod(self.key_file, 0o600)
        changed = self._fingerprint() != before
        if changed:
            tls_log.info("tailscale certificate for %s written to %s", self.dns_name, self.cert_dir)
        return changed

    @staticmethod
    def _explain(message):
        low = message.lower()
        first = message.splitlines()[0] if message else "no output"
        if "access denied" in low or "permission" in low or "operator" in low:
            return ("tailscale cert was refused for this user (%s); allow it once with "
                    "'sudo tailscale set --operator=$USER'" % first)
        if "https" in low or "not support" in low or "not enabled" in low:
            return ("tailscale cert failed (%s); enable HTTPS certificates for the tailnet in the "
                    "Tailscale admin console under DNS" % first)
        return "tailscale cert failed: %s" % first
