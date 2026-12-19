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
# Purpose: onion.live Deep Search onion search-engine source queried over Tor.
#          Issues a direct GET to result.php with the engine's own host echoed in
#          the url field, and parses the flat sibling result markup by anchoring
#          on each a.title and walking to its description; degrades to scanning
#          onion anchors on markup drift.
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

"""onion.live "Deep Search" onion search-engine source queried over Tor.

The engine serves results from a plain GET on ``result.php?search=<term>&url=<host>``
where the hidden ``url`` field the form carries is the engine's own onion host;
it is derived from the base url, so no landing-page fetch and no session cookie
are required. Results are not wrapped in per-result containers -- they are a flat
sequence of sibling nodes inside one cell (``a.link``, ``a.title``,
``div.description``, ``div.date``, repeating). Parsing therefore anchors on each
``a.title`` (one per result), takes the onion from its href, and walks forward
siblings to that result's ``div.description``, stopping at the next result's
boundary. Matched-term highlight tags are unwrapped before text extraction. If
the markup changes, parsing degrades to scanning onion-bearing anchors.
"""

from __future__ import annotations

import logging
from urllib.parse import urlencode, urlparse

from bs4 import BeautifulSoup

from sources.base import SearchSource, Hit, register, extract_onion, text_of, scan_onion_anchors

log = logging.getLogger("recon.onionlive")


@register
class OnionLiveSource(SearchSource):
    name = "onionlive"
    label = "onion.live Deep Search"
    description = "onion.live Deep Search (flat sibling markup)."
    default_base_url = "http://search7tdrcvri22rieiwgi5g46qnwsesvnubqav2xakhezv4hjzkkad.onion"
    builtin = True

    def search(self, term, fetcher, isolation="default", limit=50):
        host = urlparse(self.base_url).hostname or self.base_url
        url = "%s/result.php?%s" % (self.base_url, urlencode({"search": term, "url": host}))
        result = fetcher.get_with_retry(url, isolation=isolation)
        return self._parse(result["text"], limit)

    def _parse(self, html, limit):
        soup = BeautifulSoup(html, "lxml")
        hits, seen = [], set()
        for title_a in soup.select("a.title[href]"):
            onion = extract_onion(title_a.get("href", ""))
            if onion is None or onion in seen:
                continue
            seen.add(onion)
            hits.append(Hit(source=self.name, url=onion, title=text_of(title_a) or onion,
                            snippet=self._snippet_for(title_a)).finalize())
            if len(hits) >= limit:
                return hits
        if hits:
            return hits
        log.warning("onionlive result markup not matched, scanning onion links")
        return scan_onion_anchors(soup, self.name, limit, seen,
                                  exclude_host=urlparse(self.base_url).hostname)

    @staticmethod
    def _snippet_for(title_a):
        node = title_a.next_sibling
        while node is not None:
            name = getattr(node, "name", None)
            if name:
                classes = node.get("class") or []
                if name == "a" and ("title" in classes or "link" in classes):
                    break
                if name == "div" and "description" in classes:
                    return text_of(node)
            node = node.next_sibling
        return ""
