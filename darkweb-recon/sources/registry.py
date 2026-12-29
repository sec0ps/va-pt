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
# Purpose: Source registry for the darkweb recon subsystem. Imports every plugin
#          under sources/, builds configured instances from sources table rows
#          (built-in, preset, and operator-created instances, with secrets
#          decoded from auth_blob), and describes the rows to seed on first
#          start.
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

"""Source registry: builds live plugin instances from ``sources`` table rows.

Importing this module imports every module under ``sources/`` so each plugin's
``@register`` decorator runs; the registry then maps a row to its plugin by the
row's ``config_json["plugin"]`` (instance rows) or its name (built-in rows).
Secrets are decoded from ``auth_blob`` and handed to the instance, never to the
console. ``seed_rows()`` describes the rows the database should hold on first
start -- built-ins enabled, the ransomware.live row and template presets
disabled -- so a new plugin needs no edit here or in ``db.py``.
"""

from __future__ import annotations

import json
import logging
import importlib
import pkgutil

import db
import sources
from sources.base import PLUGINS

log = logging.getLogger("recon.registry")

_SKIP = {"base", "registry", "__init__"}
for _mod in pkgutil.iter_modules(sources.__path__):
    if _mod.name not in _SKIP:
        try:
            importlib.import_module("sources.%s" % _mod.name)
        except Exception as exc:  # one broken plugin must not take the service down
            log.error("source plugin %s failed to import: %s", _mod.name, exc)


def load_json(raw):
    try:
        value = json.loads(raw or "{}")
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def plugin_for(row):
    cfg = load_json(row.get("config_json"))
    return PLUGINS.get(cfg.get("plugin") or row["name"])


def build(row):
    """Return a configured plugin instance for a sources row, or None."""
    cls = plugin_for(row)
    if cls is None:
        log.warning("no plugin implementation for source %s, skipping", row["name"])
        return None
    cfg = load_json(row.get("config_json"))
    secrets = load_json(row.get("auth_blob"))
    try:
        return cls(cfg, secrets, instance_name=row["name"])
    except Exception as exc:
        log.error("source %s failed to build: %s", row["name"], exc)
        return None


def seed_rows():
    """(name, kind, enabled, config) tuples the database should hold at first start."""
    from sources.generic import PRESETS
    rows = []
    for name, cls in sorted(PLUGINS.items()):
        if cls.builtin:
            enabled = name != "ransomwarelive"
            rows.append((name, cls.kind, enabled, {}))
    for preset in PRESETS:
        cfg = dict(preset["cfg"], plugin="template", label=preset["label"])
        rows.append((preset["name"], "search", False, cfg))
    return rows


class SourceRegistry:
    def __init__(self, config):
        self.config = config

    def _rows(self, subset):
        rows = db.list_enabled_sources()
        if subset:
            rows = [r for r in rows if r["name"] in subset]
        return rows

    def search_sources(self, subset=None):
        out = []
        for row in self._rows(subset):
            if row["kind"] == "search":
                src = build(row)
                if src is not None:
                    out.append(src)
        return out

    def monitor_sources(self, subset=None):
        out = []
        for row in self._rows(subset):
            if row["kind"] == "monitor":
                src = build(row)
                if src is not None:
                    out.append(src)
        return out
