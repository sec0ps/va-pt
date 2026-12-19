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
# Purpose: Flask app factory and console server for the darkweb recon subsystem.
#          Injects the signed-in user and visible workspaces into every page,
#          serves plain HTTP with waitress or HTTPS with cheroot on a TLS 1.2+
#          context that reloads renewed certificates live, and sets Secure
#          session cookies and HSTS under TLS.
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

"""Flask app factory and the console HTTP/HTTPS server.

The context processor gives every page the signed-in user and the workspaces
they can see (with open/high counts) for the sidebar.

Plain HTTP is served by waitress. HTTPS is served by cheroot with a stdlib
TLS context (TLS 1.2 minimum) built from the certificate and key on disk;
``TLSServer.reload()`` loads renewed files into the live context so new
connections pick up a renewed certificate without a restart. With TLS on, the
session cookie is marked Secure and responses carry HSTS.
"""

import os
import ssl
import logging

from flask import Flask

import db
from console import auth
from console.routes import ui


log = logging.getLogger("recon.console")


def create_app(config, worker, scheduler, secure=False):
    base = os.path.dirname(__file__)
    app = Flask(
        __name__,
        template_folder=os.path.join(base, "templates"),
        static_folder=os.path.join(base, "static"),
    )
    app.secret_key = config.console_secret()
    app.config["APP_CONFIG"] = config
    app.config["WORKER"] = worker
    app.config["SCHEDULER"] = scheduler
    app.register_blueprint(ui)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    if secure:
        app.config["SESSION_COOKIE_SECURE"] = True

        @app.after_request
        def strict_transport(resp):
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
            return resp

    @app.context_processor
    def inject_user():
        user = auth.current_user()
        nav = []
        if user is not None:
            nav = db.list_workspaces() if user["role"] == "admin" else db.list_workspaces_for_user(user["id"])
            counts = db.workspace_open_counts()
            for w in nav:
                w["open"] = counts.get(w["id"], {"new": 0, "hot": 0})
        return {"current_user": user, "nav_workspaces": nav}

    return app


def split_bind(bind):
    host, _, port = (bind or "").rpartition(":")
    if not port.isdigit():
        host, port = bind, ""
    return host or "0.0.0.0", int(port or "8080")


def serve(app, bind):
    """Plain HTTP with waitress (console_tls off)."""
    from waitress import serve as waitress_serve

    host, port = split_bind(bind)
    waitress_serve(app, host=host, port=port)


class TLSServer:
    """HTTPS with cheroot. Blocks in run() until stop() or a signal."""

    def __init__(self, app, host, port, cert_file, key_file, threads=16):
        from cheroot import wsgi
        from cheroot.ssl.builtin import BuiltinSSLAdapter

        self.cert_file = cert_file
        self.key_file = key_file
        self.server = wsgi.Server((host, port), app, numthreads=threads,
                                  server_name="darkweb-recon")
        adapter = BuiltinSSLAdapter(cert_file, key_file)
        adapter.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.server.ssl_adapter = adapter

    def reload(self):
        self.server.ssl_adapter.context.load_cert_chain(self.cert_file, self.key_file)
        log.info("console certificate reloaded")

    def run(self):
        try:
            self.server.start()
        except (KeyboardInterrupt, SystemExit):
            self.stop()
            raise

    def stop(self):
        try:
            self.server.stop()
        except Exception:
            pass
