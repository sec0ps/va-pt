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
# Purpose: Ahmia search-engine source queried over Tor. Reads the landing page's
#          search form to carry its per-session hidden fields, submits the term,
#          and parses li.result nodes, unwrapping redirect wrappers and cite-
#          rendered onions; degrades to scanning onion anchors on markup drift.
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

"""Ahmia search-engine source, queried over Tor.

Ahmia guards its search endpoint with a per-session hidden form field, so search()
reads the landing page first, copies every hidden input from the search form,
then submits the term through the form's own action and query field. Each
``li.result`` carries the target onion either in a ``<cite>`` or behind a
``redirect_url`` wrapper on the anchor; both are unwrapped. If the result markup
drifts, parsing degrades to scanning onion-bearing anchors.
"""

from __future__ import annotations

import logging
from urllib.parse import urlencode, urlparse

from bs4 import BeautifulSoup

from sources.base import SearchSource, Hit, register, extract_onion, text_of, scan_onion_anchors
from fetch import FetchError

log = logging.getLogger("recon.ahmia")


@register
class AhmiaSource(SearchSource):
    name = "ahmia"
    label = "Ahmia"
    description = "Filtered onion index (clearnet front end, routed through Tor)."
    default_base_url = "https://ahmia.fi"
    builtin = True
    category_hint = ""

    def search(self, term, fetcher, isolation="default", limit=50):
        home = fetcher.get_with_retry(self.base_url + "/", isolation=isolation)
        action, fields, query_field = self._read_search_form(home["text"])
        fields[query_field] = term
        url = "%s?%s" % (self._resolve(action), urlencode(fields))
        result = fetcher.get_with_retry(url, isolation=isolation)
        return self._parse(result["text"], limit)

    def _read_search_form(self, html):
        soup = BeautifulSoup(html, "lxml")
        form = soup.find("form", id="searchForm") or soup.find("form")
        if form is None:
            raise FetchError("ahmia landing page had no search form, markup may have changed")
        action = form.get("action") or "/search/"
        fields = {}
        query_field = "q"
        for field in form.find_all("input"):
            name = field.get("name")
            if not name:
                continue
            itype = (field.get("type") or "").lower()
            if itype == "submit":
                continue
            if itype == "hidden":
                fields[name] = field.get("value") or ""
            else:
                query_field = name
        return action, fields, query_field

    def _resolve(self, action):
        if action.startswith(("http://", "https://")):
            return action
        return self.base_url + ("" if action.startswith("/") else "/") + action

    def _parse(self, html, limit):
        soup = BeautifulSoup(html, "lxml")
        hits, seen = [], set()
        for node in soup.select("li.result"):
            link = node.find("a", href=True)
            if link is None:
                continue
            onion = extract_onion(link["href"], node)
            if onion is None or onion in seen:
                continue
            seen.add(onion)
            desc = node.find("p")
            hits.append(Hit(source=self.name, url=onion, title=text_of(link) or onion,
                            snippet=text_of(desc)).finalize())
            if len(hits) >= limit:
                return hits
        if hits:
            return hits
        log.warning("ahmia li.result markup not matched, scanning onion links")
        return scan_onion_anchors(soup, self.name, limit, seen,
                                  exclude_host=urlparse(self.base_url).hostname)
