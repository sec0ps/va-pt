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
# Purpose: Source plugin base classes, the normalized Hit record, the @register
#          plugin registry, and the shared onion-extraction and text-healing
#          helpers every search and monitor source uses. A plugin declares its
#          own label, kind, default endpoint, console config fields and secrets,
#          so adding a source is one file.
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

"""Source plugin interfaces, the normalized hit record, and the plugin registry.

Every source is a class registered with ``@register``. A plugin declares its own
metadata -- display label, kind, default endpoint, the console config fields it
accepts and which of those are secrets -- so adding a source is one file under
``sources/``: no registry if-chain, no database seed edit, no config default.

Two kinds exist. A ``search`` source takes a query term and returns hits (onion
search engines, the ransomware.live API, a forum's own site search). A ``monitor``
source takes no query: it fetches a fixed set of pages each run and returns them
whole, and the worker keeps only pages that match a watch term.

A database row in ``sources`` is an *instance* of a plugin. Built-in plugins have
one row named after the plugin. Instantiable plugins (``template``, ``urlwatch``,
``ransomwarelive``) can have many rows, each carrying ``{"plugin": "<name>"}`` in
its config so the registry knows which class to build. Non-secret settings live
in ``config_json``; secrets (session cookies, API keys) live in ``auth_blob`` and
are never echoed back to the console.

The parsing helpers here are shared by every engine so onion extraction,
redirect unwrapping, and highlight-tag healing behave identically everywhere.
"""

from __future__ import annotations

import os
import re
import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs, unquote

from bs4 import BeautifulSoup

ONION_HOST = r"(?:[a-z2-7]{56}|[a-z2-7]{16})\.onion"
ONION_RE = re.compile(r"(?:https?://)?" + ONION_HOST + r"[^\s\"'<>]*", re.IGNORECASE)
REDIRECT_KEYS = ("redirect_url", "url", "u", "r", "q", "target", "link", "to")
INLINE_TAGS = ("b", "strong", "em", "i", "mark", "u", "span", "font", "small")

PLUGINS: dict[str, type] = {}


def register(cls):
    """Class decorator: add a source plugin to the registry under ``cls.name``."""
    PLUGINS[cls.name] = cls
    return cls


@dataclass
class Hit:
    source: str
    url: str
    title: str
    snippet: str
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    content_hash: str = ""
    category_hint: str = ""
    meta: dict = field(default_factory=dict)
    body: str = ""

    def finalize(self):
        if not self.content_hash:
            basis = "%s|%s|%s" % (self.source, self.url, self.title)
            self.content_hash = hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()
        return self

    def as_dict(self):
        return {
            "source": self.source,
            "url": self.url,
            "title": self.title,
            "snippet": self.snippet,
            "discovered_at": self.discovered_at,
            "content_hash": self.content_hash,
            "category_hint": self.category_hint,
            "meta": self.meta,
        }


class BaseSource(ABC):
    name = "base"
    kind = "search"
    label = ""
    description = ""
    default_base_url = ""
    builtin = False        # seeded as a single row named after the plugin
    instantiable = False   # operator can add more rows of this plugin from the console
    category_hint = ""     # default intel category for hits from this source
    via_tor_default = True  # route over Tor unless the instance sets via_tor false
    fetch_bodies = True    # worker may fetch result pages for body matching
    # Console config fields: {"name", "label", "type": text|textarea|bool|select,
    # "secret": bool, "options": [...], "placeholder", "help"}.
    config_fields: list = [
        {"name": "base_url", "label": "base url", "type": "text",
         "placeholder": "blank uses the plugin default"},
    ]

    def __init__(self, cfg=None, secrets=None, instance_name=None):
        self.cfg = cfg or {}
        self.secrets = secrets or {}
        self.instance = instance_name or self.name
        env_key = "%s_BASE_URL" % self.instance.upper().replace("-", "_")
        self.base_url = (self.cfg.get("base_url") or os.environ.get(env_key)
                         or self.default_base_url or "").rstrip("/")

    # helpers available to every plugin ------------------------------------

    def opt(self, key, default=None):
        value = self.cfg.get(key)
        return default if value in (None, "") else value

    def flag(self, key, default=False):
        value = self.cfg.get(key)
        if value is None or value == "":
            return default
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")

    def request_headers(self):
        headers = {}
        cookie = self.secrets.get("cookie")
        if cookie:
            headers["Cookie"] = cookie
        return headers

    @property
    def uses_tor(self):
        return self.flag("via_tor", self.via_tor_default)

    @property
    def probe_url(self):
        return self.base_url + "/"


class SearchSource(BaseSource):
    kind = "search"

    @abstractmethod
    def search(self, term, fetcher, isolation="default", limit=50):
        raise NotImplementedError


class MonitorSource(BaseSource):
    kind = "monitor"

    @abstractmethod
    def crawl(self, fetcher, isolation="default"):
        """Return a list of Hit records whose ``body`` holds the page text."""
        raise NotImplementedError


# shared parsing helpers ---------------------------------------------------

def clean(text):
    return " ".join((text or "").split())


def text_of(node):
    """Visible text of a node with inline highlight tags unwrapped first, so a
    term an engine wrapped in <b>/<mark> (``<b>Hack</b>ers``) heals to one word."""
    if node is None:
        return ""
    frag = BeautifulSoup(str(node), "lxml")
    for tag in frag.find_all(INLINE_TAGS):
        tag.unwrap()
    frag = BeautifulSoup(str(frag), "lxml")
    return clean(frag.get_text(" "))


def normalize_url(value):
    value = (value or "").strip()
    if not value.lower().startswith(("http://", "https://")):
        value = "http://" + value
    return value


def extract_onion(href, node=None):
    """Return the target onion url behind href: unwraps redirect wrappers, then
    a literal onion in the href, then an onion shown as text in a <cite>."""
    href = href or ""
    params = parse_qs(urlparse(href).query)
    for key in REDIRECT_KEYS:
        if key in params and params[key]:
            candidate = unquote(params[key][0])
            match = ONION_RE.search(candidate)
            if match:
                return normalize_url(match.group(0))
    if ".onion" in href:
        match = ONION_RE.search(href)
        if match:
            return normalize_url(match.group(0))
    if node is not None and hasattr(node, "find"):
        cite = node.find("cite")
        if cite is not None:
            match = ONION_RE.search(cite.get_text())
            if match:
                return normalize_url(match.group(0))
    return None


def nearby_text(link, cap=500):
    parent = link.find_parent(["li", "div", "article", "p", "td"]) or link.parent
    if parent is None:
        return ""
    text = text_of(parent)
    title = text_of(link)
    if title and text.startswith(title):
        text = text[len(title):].strip()
    return text[:cap]


def scan_onion_anchors(soup, source_name, limit, seen=None, exclude_host=None, hint=""):
    """Markup-drift fallback: every onion-bearing anchor becomes a hit, so an
    upstream markup change lowers recall instead of raising."""
    seen = seen if seen is not None else set()
    hits = []
    for link in soup.find_all("a", href=True):
        onion = extract_onion(link["href"], link)
        if onion is None or onion in seen:
            continue
        if exclude_host and (urlparse(onion).hostname or "") == exclude_host:
            continue
        seen.add(onion)
        hits.append(Hit(source=source_name, url=onion, title=text_of(link) or onion,
                        snippet=nearby_text(link), category_hint=hint).finalize())
        if len(hits) >= limit:
            break
    return hits
