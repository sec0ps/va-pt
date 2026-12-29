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
# Purpose: Tor66 onion search-engine source queried over Tor. Submits the term as
#          a direct GET to /search?q= and parses div.result-block results,
#          keeping deep links distinct and stripping advertisement markdown from
#          snippets; degrades to scanning onion anchors on markup drift.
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

"""Tor66 onion search-engine source queried over Tor.

Tor66 serves results server-side from a plain GET on ``/search?q=<term>`` -- no
landing-page form to discover, no ajax nonce, and no session cookie to seed, so
search() issues the query directly. Each result is a ``div.result-block``: the
target onion is the anchor ``href`` (a full deep link, kept as-is so the same
onion under different paths stays a distinct finding), the display title is the
``div.title`` anchor text, and the snippet is ``p#desc`` -- whose repeated,
invalid ``id`` is read per block, with advertisement image-markdown stripped so
it neither pollutes the snippet nor gets scanned as page content. If the
result-block markup ever changes, parsing degrades to scanning onion-bearing
anchors, lowering recall instead of raising. Hits are deduplicated by url.
"""

from __future__ import annotations

import re
import logging
from urllib.parse import urlencode

from bs4 import BeautifulSoup

from sources.base import SearchSource, Hit, register, extract_onion, clean, text_of, scan_onion_anchors

log = logging.getLogger("recon.tor66")

AD_MARKDOWN_RE = re.compile(r"!\[[^\]]*\]\([^)]*\)")


@register
class Tor66Source(SearchSource):
    name = "tor66"
    label = "Tor66"
    description = "Tor66 Deep Search (server-rendered GET)."
    default_base_url = "https://tor66.org"
    builtin = True

    def search(self, term, fetcher, isolation="default", limit=50):
        url = "%s/search?%s" % (self.base_url, urlencode({"q": term}))
        result = fetcher.get_with_retry(url, isolation=isolation)
        return self._parse(result["text"], limit)

    def _parse(self, html, limit):
        soup = BeautifulSoup(html, "lxml")
        hits, seen = [], set()
        for block in soup.select("div.result-block"):
            link = (block.select_one("div.title a[href]")
                    or block.select_one('a[data-category="text-result"][href]'))
            if link is None:
                continue
            onion = extract_onion(link["href"])
            if onion is None or onion in seen:
                continue
            seen.add(onion)
            hits.append(Hit(source=self.name, url=onion,
                            title=text_of(link) or link.get("title") or onion,
                            snippet=self._snippet(block)).finalize())
            if len(hits) >= limit:
                return hits
        if hits:
            return hits
        log.warning("tor66 result-block markup not matched, scanning onion links")
        return scan_onion_anchors(soup, self.name, limit, seen)

    @staticmethod
    def _snippet(block):
        desc = block.find("p", id="desc")
        if desc is not None:
            text = clean(AD_MARKDOWN_RE.sub("", desc.get_text(" ")))
            if text:
                return text
        crumb = block.select_one("div.sbreadcrub")
        return clean(crumb.get_text(" ")) if crumb is not None else ""
