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
# Purpose: Flask app factory and waitress serve helper for the darkweb recon
#          console. Registers routes and injects the signed-in user and their
#          visible workspaces, with open and high-severity counts, into every
#          page for the sidebar.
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

"""Flask app factory and waitress serve helper.

The context processor gives every page the signed-in user and the workspaces
they can see (with open/high counts) for the sidebar.
"""

import os

from flask import Flask

import db
from console import auth
from console.routes import ui


def create_app(config, worker, scheduler):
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


def serve(app, bind):
    from waitress import serve as waitress_serve

    host, _, port = bind.partition(":")
    waitress_serve(app, host=host or "0.0.0.0", port=int(port or "8080"))
