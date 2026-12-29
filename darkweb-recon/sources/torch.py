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
# Purpose: Torch onion search source queried over Tor through the engine's Ivory
#          Search ajax endpoint. Reads the ajax nonce, endpoint and form id from
#          the landing page, POSTs the term, and parses LINK-tagged onions from
#          each result description; degrades to scanning onion anchors on markup
#          drift.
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

"""Torch onion search source over Tor, via the engine's Ivory Search ajax endpoint.

Torch runs WordPress with the Ivory Search plugin. search() reads the landing page
for the ajax nonce, the admin-ajax url, and the search form id, then POSTs the
term to the ajax endpoint exactly as the browser widget does. Each result is a
``div.is-ajax-search-post`` whose description carries the target as ``LINK: <onion>``;
any onion in the description or anchor is accepted as a fallback.
"""

from __future__ import annotations

import logging
import re

from bs4 import BeautifulSoup

from sources.base import (SearchSource, Hit, register, ONION_RE, normalize_url,
                          text_of, scan_onion_anchors)
from fetch import FetchError

log = logging.getLogger("recon.torch")

LINK_RE = re.compile(r"LINK\s*:\s*(" + ONION_RE.pattern + r")", re.IGNORECASE)
NONCE_RE = re.compile(r'"ajax_nonce"\s*:\s*"([a-f0-9]+)"', re.IGNORECASE)
AJAXURL_RE = re.compile(r'"ajaxurl"\s*:\s*"([^"]+)"', re.IGNORECASE)


@register
class TorchSource(SearchSource):
    name = "torch"
    label = "Torch"
    description = "Unfiltered onion index (Ivory Search ajax)."
    default_base_url = "http://rz6wxogwwbqdadlncnp2q26kbgcbbaqnitzueohj73fzmlx3mt467wqd.onion"
    builtin = True

    def search(self, term, fetcher, isolation="default", limit=50):
        home = fetcher.get_with_retry(self.base_url + "/", isolation=isolation)
        nonce, ajax_url, form_id = self._read_home(home["text"])
        data = {"s": term, "action": "is_ajax_load_posts", "page": "1",
                "security": nonce, "id": form_id}
        result = fetcher.post_with_retry(ajax_url, data, isolation=isolation)
        return self._parse(result["text"], limit)

    def _read_home(self, html):
        nonce_match = NONCE_RE.search(html)
        if not nonce_match:
            raise FetchError("torch home page had no ajax nonce, markup may have changed")
        ajax_match = AJAXURL_RE.search(html)
        ajax_url = (ajax_match.group(1).replace("\\/", "/") if ajax_match
                    else self.base_url + "/wp-admin/admin-ajax.php")
        return nonce_match.group(1), ajax_url, self._form_id(html)

    def _form_id(self, html):
        soup = BeautifulSoup(html, "lxml")
        form = soup.find("form", attrs={"data-form-id": True})
        if form is not None:
            return str(form.get("data-form-id"))
        form = soup.find("form", class_=re.compile(r"is-form-id-\d+"))
        if form is not None:
            match = re.search(r"is-form-id-(\d+)", " ".join(form.get("class", [])))
            if match:
                return match.group(1)
        return "16"

    def _parse(self, html, limit):
        soup = BeautifulSoup(html, "lxml")
        hits, seen = [], set()
        for node in soup.select("div.is-ajax-search-post"):
            desc = text_of(node.select_one(".is-ajax-result-description"))
            onion = self._extract(desc, node)
            if not onion or onion in seen:
                continue
            seen.add(onion)
            hits.append(Hit(source=self.name, url=onion,
                            title=text_of(node.select_one(".is-title")) or onion,
                            snippet=desc).finalize())
            if len(hits) >= limit:
                return hits
        if hits:
            return hits
        log.warning("torch result markup not matched, scanning onion links")
        return scan_onion_anchors(soup, self.name, limit, seen)

    @staticmethod
    def _extract(desc, node):
        match = LINK_RE.search(desc) or ONION_RE.search(desc)
        if match:
            return normalize_url(match.group(1) if match.re is LINK_RE else match.group(0))
        link = node.find("a", href=True)
        if link and ".onion" in link["href"]:
            return normalize_url(link["href"])
        return None
