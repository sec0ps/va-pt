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
# Purpose: URL-watch monitor source. Fetches a fixed list of pages each run
#          (leak-site victim lists, board new-thread pages, paste feeds, vendor
#          listings), optionally follows matching same-host links one level deep,
#          and returns page text so the worker keeps only pages that match a
#          watch term.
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

"""URL-watch monitor source: fetch a fixed list of pages each run and match them.

Search engines rarely index the pages that matter most -- a ransomware group's
victim list, a paste site's recent feed, a board's newest-threads page, a market
vendor's listings -- and boards that require an account are not indexed at all.
A URL-watch instance points at those pages directly. Each job fetches every
listed URL, optionally follows same-host links matching ``follow_pattern`` one
level deep (e.g. individual victim posts off a leak-site index), and hands each
page's visible text to the worker, which keeps a page as a finding only when a
watch term matches it. Fetches are bounded by ``max_pages`` and spaced by
``delay``; one dead URL never stops the rest. The operator's own session cookie
can be supplied for pages behind a login.
"""

from __future__ import annotations

import re
import time
import logging
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from sources.base import MonitorSource, Hit, register, clean
from fetch import FetchError

log = logging.getLogger("recon.urlwatch")

STRIP = ("script", "style", "noscript", "iframe", "svg", "head")


@register
class UrlWatchSource(MonitorSource):
    name = "urlwatch"
    label = "URL watch (leak sites, boards, pastes)"
    description = ("Fetches a fixed list of pages every run and keeps those that match a "
                   "watch term. Use for leak-site victim lists, board new-thread pages, "
                   "paste feeds, vendor listings.")
    instantiable = True
    config_fields = [
        {"name": "urls", "label": "urls to watch", "type": "textarea",
         "placeholder": "http://xxxxxxxx.onion/victims\nhttp://yyyyyyyy.onion/forum/new",
         "help": "one per line"},
        {"name": "follow_pattern", "label": "follow links matching (regex)", "type": "text",
         "placeholder": "/post/|/leak/|viewtopic", "help": "same-host links, one level deep; blank to disable"},
        {"name": "max_pages", "label": "max pages per run", "type": "text", "placeholder": "25"},
        {"name": "delay", "label": "seconds between fetches", "type": "text", "placeholder": "2"},
        {"name": "category_hint", "label": "intel category for matches", "type": "select",
         "options": ["", "leak_site", "forum", "market", "paste", "credential_dump", "access_broker"]},
        {"name": "via_tor", "label": "route over Tor", "type": "bool", "default": True},
        {"name": "cookie", "label": "session cookie", "type": "text", "secret": True,
         "placeholder": "name=value; name2=value2"},
    ]

    def __init__(self, cfg=None, secrets=None, instance_name=None):
        super().__init__(cfg, secrets, instance_name)
        self.name = self.instance
        self.category_hint = self.opt("category_hint", "")
        self.errors = []

    @property
    def urls(self):
        return [u.strip() for u in (self.opt("urls", "") or "").splitlines()
                if u.strip() and not u.strip().startswith("#")]

    @property
    def probe_url(self):
        urls = self.urls
        return urls[0] if urls else ""

    def _int(self, key, default, lo, hi):
        try:
            return max(lo, min(hi, int(self.opt(key, default))))
        except (TypeError, ValueError):
            return default

    def crawl(self, fetcher, isolation="default"):
        max_pages = self._int("max_pages", 25, 1, 500)
        delay = self._int("delay", 2, 0, 120)
        direct = not self.uses_tor
        headers = self.request_headers()
        follow = None
        if self.opt("follow_pattern"):
            try:
                follow = re.compile(self.opt("follow_pattern"), re.IGNORECASE)
            except re.error as exc:
                self.errors.append("bad follow_pattern: %s" % exc)
        queue = [(u, 0) for u in self.urls]
        seen, pages = set(), []
        while queue and len(pages) < max_pages:
            url, depth = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            try:
                result = fetcher.get_with_retry(url, isolation=isolation, headers=headers,
                                                direct=direct)
            except FetchError as exc:
                self.errors.append("%s: %s" % (url, exc))
                log.warning("urlwatch %s fetch failed for %s: %s", self.name, url, exc)
                continue
            soup = BeautifulSoup(result["text"] or "", "lxml")
            title_el = soup.find("title")
            title = clean(title_el.get_text()) if title_el else url
            links = []
            if follow is not None and depth == 0:
                host = urlparse(url).hostname
                for a in soup.find_all("a", href=True):
                    target = urljoin(url, a["href"])
                    if urlparse(target).hostname == host and follow.search(target):
                        links.append(target)
            for tag in soup(list(STRIP)):
                tag.decompose()
            text = clean(soup.get_text(" "))
            pages.append(Hit(source=self.name, url=url, title=title or url, snippet="",
                             body=text, category_hint=self.category_hint).finalize())
            queue.extend((link, 1) for link in links if link not in seen)
            if delay and queue:
                time.sleep(delay)
        return pages
