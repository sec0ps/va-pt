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
# Purpose: Console daemon entry point for the darkweb recon subsystem.
#          Initializes and migrates the database, closes jobs interrupted by a
#          restart, scores findings that predate the intel layer, then starts
#          Tor, the worker pool, the scheduler and the waitress-served console,
#          and tears them down on signal.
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

_venv_base = os.environ.get("VA_PT_VENV") or os.path.join(
    os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
    "va-pt", "venvs")
_venv_dir = os.path.join(_venv_base, "darkweb-recon")
_venv_python = os.path.join(_venv_dir, "bin", "python")
if os.path.exists(_venv_python) and os.path.abspath(sys.prefix) != os.path.abspath(_venv_dir):
    os.execv(_venv_python, [_venv_python] + sys.argv)

import logging
import signal

import db
import intel
from config import Config
from runtime import TorManager
from fetch import TorFetcher
from sources.registry import SourceRegistry
from worker import Worker
from scheduler import Scheduler
from console.app import create_app, serve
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


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    config = Config()
    config.ensure_dirs()
    db.init_db()
    db.fail_stale_jobs()
    scored = intel.backfill()
    if scored:
        log.info("scored %d findings from before the intel layer", scored)
    config.refresh()
    seed_admin(config)

    tor = TorManager(config)
    tor.start()
    fetcher = TorFetcher(tor.controller, config)
    registry = SourceRegistry(config)
    worker = Worker(config, tor, fetcher, registry)
    scheduler = Scheduler(worker)
    scheduler.start()

    app = create_app(config, worker, scheduler)

    def handle_stop(signum, frame):
        log.info("received signal %s, shutting down", signum)
        scheduler.shutdown()
        worker.shutdown()
        tor.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, handle_stop)
    signal.signal(signal.SIGINT, handle_stop)

    log.info("console listening on %s", config.console_bind)
    try:
        serve(app, config.console_bind)
    finally:
        scheduler.shutdown()
        worker.shutdown()
        tor.stop()


if __name__ == "__main__":
    main()
