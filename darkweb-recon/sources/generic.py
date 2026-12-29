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
# Purpose: Template search source configured entirely from the console: any onion
#          search engine, or a forum, paste site, market or board's own search,
#          defined by a search URL template, optional POST fields and CSS
#          selectors, onion or same-site result targeting, and an optional
#          operator session cookie. Ships disabled presets for additional onion
#          engines.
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

"""Template search source: a search engine or site search defined entirely by config.

This is how new engines and boards are added without writing a plugin. An
instance is a ``sources`` row with ``{"plugin": "template", ...}`` in its config,
created and edited from the console's sources page. The operator supplies:

- ``search_url`` -- the query URL with placeholders: ``{base}`` (the base url),
  ``{q}`` (the term, query-string encoded), ``{q_path}`` (path-segment encoded),
  and ``{q_raw}`` (unencoded). Example: ``{base}/search?q={q}``.
- ``method`` -- GET, or POST with ``post_fields`` given as ``name=value`` lines
  that may carry the same placeholders.
- ``warmup`` -- fetch the base url first so the engine can set its session cookie
  (the fetcher's session keeps cookies per host).
- optional CSS selectors -- ``result_selector`` for one result container, and
  inside it ``link_selector``, ``title_selector``, ``snippet_selector``. Leave
  them blank and parsing falls back to heuristics, which is usually enough for an
  onion search engine.
- ``target`` -- ``onion`` for a search engine whose results point at other
  onions (redirect wrappers are unwrapped), or ``site`` for a forum, paste site,
  or board's own search, whose results are threads/posts on the same host.
  Site-mode fallback keeps same-host links whose path matches ``site_link_pattern``.
- secrets -- a ``cookie`` (the operator's own logged-in session for a board that
  requires an account) and an optional extra ``header`` line. Both are stored in
  ``auth_blob`` and never rendered back to the console.

Shipped presets for additional onion engines are seeded disabled: onion
addresses and markup move, so each one is enabled only after it passes a probe.
"""

from __future__ import annotations

import re
import logging
from urllib.parse import quote, quote_plus, urljoin, urlparse

from bs4 import BeautifulSoup

from sources.base import (SearchSource, Hit, register, extract_onion, text_of,
                          nearby_text, scan_onion_anchors)
from fetch import FetchError

log = logging.getLogger("recon.template")

CATEGORY_OPTIONS = ["", "engine", "forum", "market", "paste", "leak_site",
                    "credential_dump", "access_broker"]
DEFAULT_SITE_PATTERN = r"(thread|topic|post|viewtopic|showthread|/t/|/d/|paste|leak|item|listing)"

# Additional onion search engines, seeded disabled. Addresses and query paths are
# taken from public 2026 directories; verify each with the console's probe before
# enabling. Fallback parsing handles their markup without selectors.
PRESETS = [
    {"name": "haystak", "label": "Haystak",
     "cfg": {"base_url": "http://haystak5njsmn2hqkewecpaxetahtwhsbsa64jom2k22z5afxhnpxfid.onion",
             "search_url": "{base}/?q={q}", "target": "onion", "category_hint": "engine"}},
    {"name": "onionland", "label": "OnionLand Search",
     "cfg": {"base_url": "http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion",
             "search_url": "{base}/search?q={q}", "target": "onion", "category_hint": "engine"}},
    {"name": "tordex", "label": "TorDex",
     "cfg": {"base_url": "http://tordexu73joywapk2txdr54jed4imqledpcvcuf75qsas2gwdgksvnyd.onion",
             "search_url": "{base}/search?query={q}", "target": "onion", "category_hint": "engine"}},
    {"name": "torch-alt", "label": "Torch (xmh57 mirror)",
     "cfg": {"base_url": "http://xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion",
             "search_url": "{base}/search?query={q}&action=search", "target": "onion",
             "category_hint": "engine"}},
    {"name": "ahmia-onion", "label": "Ahmia (onion service)",
     "cfg": {"base_url": "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion",
             "search_url": "{base}/search/?q={q}", "warmup": True, "target": "onion",
             "result_selector": "li.result", "snippet_selector": "p",
             "category_hint": "engine"}},
]


@register
class TemplateSource(SearchSource):
    name = "template"
    label = "Template engine / site search"
    description = ("Any onion search engine, or a forum/board/paste site's own search, "
                   "defined by a search URL and optional CSS selectors.")
    instantiable = True
    config_fields = [
        {"name": "base_url", "label": "base url", "type": "text",
         "placeholder": "http://xxxxxxxx.onion"},
        {"name": "search_url", "label": "search url template", "type": "text",
         "placeholder": "{base}/search?q={q}",
         "help": "placeholders: {base} {q} (query-encoded) {q_path} (path-encoded) {q_raw}"},
        {"name": "method", "label": "method", "type": "select", "options": ["GET", "POST"]},
        {"name": "post_fields", "label": "POST fields", "type": "textarea",
         "placeholder": "s={q_raw}\naction=search", "help": "one name=value per line, POST only"},
        {"name": "warmup", "label": "fetch base url first (seed session cookie)", "type": "bool"},
        {"name": "target", "label": "result target", "type": "select", "options": ["onion", "site"],
         "help": "onion: engine results point at other onions. site: forum/paste/board "
                 "search, results are pages on this host"},
        {"name": "result_selector", "label": "result container selector", "type": "text",
         "placeholder": "div.result (optional)"},
        {"name": "link_selector", "label": "link selector (in result)", "type": "text",
         "placeholder": "a[href] (optional)"},
        {"name": "title_selector", "label": "title selector (in result)", "type": "text",
         "placeholder": "optional, defaults to link text"},
        {"name": "snippet_selector", "label": "snippet selector (in result)", "type": "text",
         "placeholder": "optional, defaults to container text"},
        {"name": "site_link_pattern", "label": "site-mode link pattern (regex)", "type": "text",
         "placeholder": DEFAULT_SITE_PATTERN},
        {"name": "category_hint", "label": "intel category for hits", "type": "select",
         "options": CATEGORY_OPTIONS},
        {"name": "via_tor", "label": "route over Tor", "type": "bool", "default": True},
        {"name": "cookie", "label": "session cookie", "type": "text", "secret": True,
         "placeholder": "name=value; name2=value2",
         "help": "your own logged-in session for a board that requires an account"},
        {"name": "header", "label": "extra header", "type": "text", "secret": True,
         "placeholder": "Authorization: Bearer ..."},
    ]

    def __init__(self, cfg=None, secrets=None, instance_name=None):
        super().__init__(cfg, secrets, instance_name)
        self.name = self.instance
        self.category_hint = self.opt("category_hint", "")

    def request_headers(self):
        headers = super().request_headers()
        line = self.secrets.get("header") or ""
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip()] = value.strip()
        return headers

    def _fill(self, template, term):
        return (template.replace("{base}", self.base_url)
                .replace("{q_path}", quote(term, safe=""))
                .replace("{q_raw}", term)
                .replace("{q}", quote_plus(term)))

    def search(self, term, fetcher, isolation="default", limit=50):
        template = self.opt("search_url")
        if not template:
            raise FetchError("template source %s has no search url configured" % self.name)
        direct = not self.uses_tor
        headers = self.request_headers()
        if self.flag("warmup"):
            fetcher.get_with_retry(self.base_url + "/", isolation=isolation,
                                   headers=headers, direct=direct)
        url = self._fill(template, term)
        if (self.opt("method", "GET") or "GET").upper() == "POST":
            data = {}
            for line in (self.opt("post_fields", "") or "").splitlines():
                if "=" in line:
                    key, _, value = line.partition("=")
                    data[key.strip()] = self._fill(value.strip(), term)
            result = fetcher.post_with_retry(url, data, isolation=isolation,
                                             headers=headers, direct=direct)
        else:
            result = fetcher.get_with_retry(url, isolation=isolation,
                                            headers=headers, direct=direct)
        return self.parse(result["text"], url, limit)

    # parsing --------------------------------------------------------------

    def parse(self, html, page_url, limit):
        soup = BeautifulSoup(html, "lxml")
        site_mode = (self.opt("target", "onion") or "onion") == "site"
        own_host = urlparse(self.base_url).hostname or ""
        hits, seen = [], set()
        selector = self.opt("result_selector")
        if selector:
            try:
                nodes = soup.select(selector)
            except Exception as exc:  # bad selector from the console: degrade, don't fail
                log.warning("%s result selector %r invalid: %s", self.name, selector, exc)
                nodes = []
            for node in nodes:
                hit = self._from_node(node, page_url, site_mode, own_host)
                if hit is None or hit.url in seen:
                    continue
                seen.add(hit.url)
                hits.append(hit.finalize())
                if len(hits) >= limit:
                    return hits
            if hits:
                return hits
            log.warning("%s result selector matched nothing usable, using heuristics", self.name)
        if site_mode:
            return self._site_fallback(soup, page_url, own_host, limit, seen)
        return scan_onion_anchors(soup, self.name, limit, seen, exclude_host=own_host,
                                  hint=self.category_hint)

    def _select_one(self, node, key):
        sel = self.opt(key)
        if not sel:
            return None
        try:
            return node.select_one(sel)
        except Exception:
            return None

    def _from_node(self, node, page_url, site_mode, own_host):
        link = self._select_one(node, "link_selector") or node.find("a", href=True)
        if link is None or not link.get("href"):
            return None
        if site_mode:
            url = urljoin(page_url, link["href"])
        else:
            url = extract_onion(link["href"], node)
            if url is None or (urlparse(url).hostname or "") == own_host:
                return None
        title_node = self._select_one(node, "title_selector")
        snippet_node = self._select_one(node, "snippet_selector")
        title = text_of(title_node) if title_node is not None else text_of(link)
        snippet = text_of(snippet_node) if snippet_node is not None else text_of(node)
        if title and snippet.startswith(title):
            snippet = snippet[len(title):].strip()
        return Hit(source=self.name, url=url, title=title or url, snippet=snippet[:1000],
                   category_hint=self.category_hint)

    def _site_fallback(self, soup, page_url, own_host, limit, seen):
        try:
            pattern = re.compile(self.opt("site_link_pattern", DEFAULT_SITE_PATTERN), re.IGNORECASE)
        except re.error:
            pattern = re.compile(DEFAULT_SITE_PATTERN, re.IGNORECASE)
        hits = []
        for link in soup.find_all("a", href=True):
            url = urljoin(page_url, link["href"])
            if (urlparse(url).hostname or "") != own_host or url in seen or url == page_url:
                continue
            if not pattern.search(urlparse(url).path + "?" + urlparse(url).query):
                continue
            title = text_of(link)
            if len(title) < 4:
                continue
            seen.add(url)
            hits.append(Hit(source=self.name, url=url, title=title, snippet=nearby_text(link),
                            category_hint=self.category_hint).finalize())
            if len(hits) >= limit:
                break
        return hits
