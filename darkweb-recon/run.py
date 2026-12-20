#!/usr/bin/env python3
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
# Purpose: Console daemon entry point for the darkweb recon subsystem. Bootstraps
#          the venv, migrates the database, resolves the console listener (HTTPS
#          on the Tailscale IP with the node certificate by default, failing
#          closed), serves the console at once while Tor bootstraps in the
#          background, and tears everything down on signal.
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

"""Console daemon entrypoint that starts tor, worker pool, scheduler, and web console."""

import os
import sys

# Build or refresh the venv when needed, then continue under it (install.py).
import install  # noqa: E402  stdlib-only

install.bootstrap(system_deps=True)

import logging
import signal
import threading

import db
import intel
from config import Config
from runtime import TorManager, TailscaleTLS, TailscaleError
from fetch import TorFetcher
from sources.registry import SourceRegistry
from worker import Worker
from scheduler import Scheduler
from console.app import create_app, split_bind, TLSServer, PlainServer, PortInUse
from console.auth import hash_password

log = logging.getLogger("recon")


def seed_admin(config):
    if db.count_users() > 0:
        return
    if config.admin_user and config.admin_password:
        db.create_user(config.admin_user, hash_password(config.admin_password), "admin")
        log.info("seeded admin user %s from environment", config.admin_user)
    else:
        log.warning("no users exist, create one with manage.py create-admin")


RENEW_INTERVAL = 12 * 3600


def resolve_listener(config):
    """Decide where and how the console listens, before anything else starts.

    tailscale (default): bind only the node's Tailscale IPv4 on the console_bind
    port and serve the node's own certificate. files: console_bind with the
    configured certificate and key. off: plain HTTP on console_bind. Fails
    closed: when HTTPS is configured and cannot be set up, the console does not
    fall back to plain HTTP on another interface.
    """
    mode = config.console_tls
    host, port = split_bind(config.console_bind)
    if mode == "off":
        log.warning("console_tls is off, serving plain http on %s:%d", host, port)
        return {"mode": mode, "host": host, "port": port, "url": "http://%s:%d" % (host, port)}
    if mode == "files":
        for path in (config.tls_cert_file, config.tls_key_file):
            if not path or not os.path.isfile(path):
                raise SystemExit("console_tls is files but %r is not a readable file; set "
                                 "tls_cert_file and tls_key_file" % path)
        return {"mode": mode, "host": host, "port": port, "cert": config.tls_cert_file,
                "key": config.tls_key_file, "url": "https://%s:%d" % (host, port)}
    ts = TailscaleTLS(config)
    try:
        ts.wait_ready(config.tailscale_wait)
        ts.ensure_cert()
    except TailscaleError as exc:
        raise SystemExit("console https via tailscale unavailable: %s. To run without it set "
                         "CONSOLE_TLS=off (plain http) or CONSOLE_TLS=files." % exc)
    return {"mode": mode, "host": ts.ipv4, "port": port, "cert": ts.cert_file,
            "key": ts.key_file, "tailscale": ts,
            "url": "https://%s:%d" % (ts.dns_name, port)}


def start_renewal(listener, server, stop_event):
    """Re-run tailscale cert twice a day; reload the live context on change."""
    ts = listener.get("tailscale")
    if ts is None:
        return

    def loop():
        while not stop_event.wait(RENEW_INTERVAL):
            try:
                if ts.ensure_cert():
                    server.reload()
            except Exception as exc:  # renewal must never take the console down
                log.error("certificate renewal failed, keeping the current one: %s", exc)

    threading.Thread(target=loop, name="tls-renew", daemon=True).start()


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("stem").setLevel(logging.WARNING)
    config = Config()
    config.ensure_dirs()
    db.init_db()
    db.fail_stale_jobs()
    scored = intel.backfill()
    if scored:
        log.info("scored %d findings from before the intel layer", scored)
    config.refresh()
    seed_admin(config)
    listener = resolve_listener(config)

    # Tor bootstraps in the background so the console is reachable at once;
    # runs wait for it (job_tor_wait) and the overview shows its progress.
    tor = TorManager(config)
    tor.start_async()
    fetcher = TorFetcher(tor.controller, config)
    registry = SourceRegistry(config)
    worker = Worker(config, tor, fetcher, registry)
    scheduler = Scheduler(worker)
    scheduler.start()

    secure = listener["mode"] != "off"
    app = create_app(config, worker, scheduler, secure=secure)
    stop_event = threading.Event()
    if secure:
        server = TLSServer(app, listener["host"], listener["port"],
                           listener["cert"], listener["key"])
    else:
        server = PlainServer(app, listener["host"], listener["port"])
    try:
        server.bind()  # bind before reporting, so "listening" is only logged when true
    except PortInUse as exc:
        scheduler.shutdown()
        worker.shutdown()
        tor.stop()
        raise SystemExit("console not started: %s" % exc)
    if secure:
        start_renewal(listener, server, stop_event)

    def handle_stop(signum, frame):
        log.info("received signal %s, shutting down", signum)
        stop_event.set()
        scheduler.shutdown()
        worker.shutdown()
        tor.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)

    log.info("console listening on %s (bound to %s port %d)", listener["url"],
             listener["host"], listener["port"])
    try:
        server.run()
    finally:
        stop_event.set()
        scheduler.shutdown()
        worker.shutdown()
        tor.stop()


if __name__ == "__main__":
    main()
