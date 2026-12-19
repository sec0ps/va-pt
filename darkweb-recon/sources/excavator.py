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
# Purpose: Excavator onion search-engine source queried over Tor. Discovers the
#          search form from the landing page at runtime, falling back to
#          /search?q=, and parses div.mx-auto result rows while skipping the page
#          header; degrades to scanning onion anchors on markup drift.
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

"""Excavator onion search-engine source queried over Tor.

The engine's exact query interface is discovered at runtime rather than
hardcoded: search() reads the landing page, locates the search form, and submits
the term through the form's own action and field name. If no form is found it
falls back to the conventional ``/search?q=`` path. Result rows are
``div.mx-auto`` blocks holding an onion anchor and a ``<p>`` description; the page
header shares the class but carries ``pricing-header`` and no ``<p>``, so it is
skipped. Parsing degrades to scanning every onion-bearing anchor if that markup
changes, lowering recall instead of raising. Hits are deduplicated by url.
"""

from __future__ import annotations

import re
import logging
from urllib.parse import urlencode, urlparse

from bs4 import BeautifulSoup

from sources.base import (SearchSource, Hit, register, extract_onion, text_of,
                          nearby_text, scan_onion_anchors)

log = logging.getLogger("recon.excavator")


@register
class ExcavatorSource(SearchSource):
    name = "excavator"
    label = "Excavator"
    description = "Excavator onion index (form discovered at runtime)."
    default_base_url = "http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion"
    builtin = True

    def search(self, term, fetcher, isolation="default", limit=50):
        home = fetcher.get_with_retry(self.base_url + "/", isolation=isolation)
        result = fetcher.get_with_retry(self._query_url(home["text"], term), isolation=isolation)
        return self._parse(result["text"], limit)

    def _query_url(self, html, term):
        soup = BeautifulSoup(html, "lxml")
        form = (soup.find("form", id=re.compile(r"search", re.IGNORECASE))
                or soup.find("form", attrs={"role": "search"}) or soup.find("form"))
        if form is None:
            return "%s/search?%s" % (self.base_url, urlencode({"q": term}))
        action = form.get("action") or "/search/"
        fields, query_field = {}, "q"
        for field in form.find_all("input"):
            fname = field.get("name")
            itype = (field.get("type") or "").lower()
            if not fname or itype in ("submit", "button", "image", "reset"):
                continue
            if itype == "hidden":
                fields[fname] = field.get("value") or ""
            elif itype in ("search", "text", ""):
                query_field = fname
        fields[query_field] = term
        if not action.startswith(("http://", "https://")):
            action = self.base_url + ("" if action.startswith("/") else "/") + action
        return "%s?%s" % (action, urlencode(fields))

    def _parse(self, html, limit):
        soup = BeautifulSoup(html, "lxml")
        hits, seen = [], set()
        for node in soup.select("div.mx-auto"):
            if "pricing-header" in (node.get("class") or []) or node.find("p") is None:
                continue
            link = node.find("a", href=True)
            if link is None:
                continue
            onion = extract_onion(link["href"], node)
            if onion is None or onion in seen:
                continue
            seen.add(onion)
            snippet = text_of(node.find("p")) or nearby_text(link)
            hits.append(Hit(source=self.name, url=onion, title=text_of(link) or onion,
                            snippet=snippet).finalize())
            if len(hits) >= limit:
                return hits
        if hits:
            return hits
        log.warning("excavator result container not matched, scanning onion links")
        return scan_onion_anchors(soup, self.name, limit, seen,
                                  exclude_host=urlparse(self.base_url).hostname)
