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
# Purpose: ransomware.live leak-site tracking source. Searches victim claims
#          scraped from ransomware and extortion data-leak sites through the PRO
#          API (X-API-KEY, business use) or the keyless v2 API, paces calls to
#          the rate limit, and normalizes each victim into a leak_site hit
#          pointing at the claim.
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

"""ransomware.live leak-site tracking source.

ransomware.live scrapes the data-leak sites of several hundred ransomware and
extortion groups and normalizes each victim claim. Querying it is far more
reliable for "has this client been posted to a leak site" than hoping a generic
onion search engine indexed a victim post, so it runs as an ordinary search
source: each watch-term query becomes a victim search.

Two API tiers are supported:

- **PRO** (``api-pro.ransomware.live``, ``X-API-KEY`` header) -- free with a key
  from my.ransomware.live and permitted for business use. Used whenever an API
  key is set. The search path and query parameter are configurable because the
  PRO surface is still evolving (defaults ``/victims/search`` and ``q``).
- **v2** (``api.ransomware.live/v2/searchvictims/<keyword>``) -- keyless, rate
  limited to roughly one request per minute per endpoint, and documented as
  personal-use only. Used only when no key is set; calls are spaced by
  ``min_interval`` so a multi-term job does not trip the limiter.

The response schema is read defensively: a bare list or a dict wrapping
``victims``/``data``/``results``, with several known spellings per field. Each
victim becomes a hit whose url is the leak-site post when the API gives one, so
a "view page" or analysis goes straight to the claim. The API is clearnet and
authenticated, so it is fetched directly by default (Tor exits are frequently
challenged by its CDN); set ``via_tor`` to route it over Tor anyway.
"""

from __future__ import annotations

import json
import time
import logging
import threading
from urllib.parse import quote, urlencode

from sources.base import SearchSource, Hit, register, clean
from fetch import FetchError

log = logging.getLogger("recon.ransomwarelive")

V2_BASE = "https://api.ransomware.live/v2"


def _first(rec, *keys):
    for key in keys:
        value = rec.get(key)
        if value not in (None, "", [], {}):
            return value
    return ""


@register
class RansomwareLiveSource(SearchSource):
    name = "ransomwarelive"
    label = "ransomware.live (leak-site tracker)"
    description = ("Victim claims scraped from ransomware/extortion data-leak sites. "
                   "Set a free PRO API key from my.ransomware.live for business use.")
    default_base_url = "https://api-pro.ransomware.live"
    builtin = True
    category_hint = "leak_site"
    via_tor_default = False
    fetch_bodies = False
    config_fields = [
        {"name": "base_url", "label": "PRO api base url", "type": "text",
         "placeholder": "https://api-pro.ransomware.live"},
        {"name": "search_path", "label": "PRO search path", "type": "text",
         "placeholder": "/victims/search"},
        {"name": "query_param", "label": "PRO query parameter", "type": "text", "placeholder": "q"},
        {"name": "min_interval", "label": "seconds between calls", "type": "text",
         "placeholder": "0 with a key, 61 keyless"},
        {"name": "via_tor", "label": "route over Tor", "type": "bool", "default": False},
        {"name": "api_key", "label": "PRO API key", "type": "text", "secret": True,
         "help": "blank falls back to the keyless v2 API (personal use, ~1 req/min)"},
    ]

    _lock = threading.Lock()
    _last_call = 0.0

    @property
    def probe_url(self):
        return (self.base_url + "/validate") if self.secrets.get("api_key") else V2_BASE + "/info"

    def request_headers(self):
        headers = {"Accept": "application/json"}
        if self.secrets.get("api_key"):
            headers["X-API-KEY"] = self.secrets["api_key"]
        return headers

    def _pace(self, keyed):
        try:
            interval = float(self.opt("min_interval", 0 if keyed else 61))
        except (TypeError, ValueError):
            interval = 0 if keyed else 61
        with RansomwareLiveSource._lock:
            wait = RansomwareLiveSource._last_call + interval - time.time()
            if wait > 0:
                time.sleep(wait)
            RansomwareLiveSource._last_call = time.time()

    def search(self, term, fetcher, isolation="default", limit=50):
        term = term.strip().strip('"')
        keyed = bool(self.secrets.get("api_key"))
        if keyed:
            path = self.opt("search_path", "/victims/search")
            param = self.opt("query_param", "q")
            url = "%s%s?%s" % (self.base_url, path, urlencode({param: term}))
        else:
            url = "%s/searchvictims/%s" % (V2_BASE, quote(term, safe=""))
        self._pace(keyed)
        result = fetcher.get_with_retry(url, isolation=isolation, headers=self.request_headers(),
                                        direct=not self.uses_tor, retries=1)
        status = result.get("status")
        if status in (401, 403):
            raise FetchError("ransomware.live rejected the request (%s), check the API key" % status)
        if status == 429:
            raise FetchError("ransomware.live rate limit hit, raise min_interval or set a PRO key")
        if status == 404:
            return []
        try:
            payload = json.loads(result["text"] or "null")
        except ValueError:
            raise FetchError("ransomware.live returned non-JSON (status %s)" % status)
        return self.parse(payload, limit)

    def parse(self, payload, limit):
        if isinstance(payload, dict):
            records = (payload.get("victims") or payload.get("data")
                       or payload.get("results") or [])
        else:
            records = payload or []
        hits, seen = [], set()
        for rec in records:
            if not isinstance(rec, dict):
                continue
            victim = clean(str(_first(rec, "victim", "post_title", "name", "company", "title")))
            group = clean(str(_first(rec, "group", "group_name", "gang")))
            if not victim:
                continue
            discovered = str(_first(rec, "discovered", "attackdate", "published", "date"))[:10]
            website = str(_first(rec, "website", "domain"))
            post = str(_first(rec, "post_url", "claim_url", "leak_url"))
            permalink = str(_first(rec, "permalink", "url"))
            url = post or permalink or "https://www.ransomware.live/group/%s#%s" % (
                quote(group or "unknown"), quote(victim))
            if url in seen:
                continue
            seen.add(url)
            parts = []
            if discovered:
                parts.append("claimed %s" % discovered)
            if website:
                parts.append("site %s" % website)
            country = _first(rec, "country")
            if country:
                parts.append("country %s" % country)
            if rec.get("infostealer"):
                parts.append("infostealer data present")
            desc = clean(str(_first(rec, "description", "summary")))
            snippet = " | ".join(parts) + (" -- " + desc if desc else "")
            hits.append(Hit(
                source=self.name, url=url,
                title="[%s] %s" % (group or "unknown group", victim),
                snippet=snippet[:1500], category_hint="leak_site",
                meta={"group": group, "victim": victim, "discovered": discovered,
                      "website": website, "country": country, "post_url": post,
                      "permalink": permalink,
                      "screenshot": str(_first(rec, "screenshot"))}).finalize())
            if len(hits) >= limit:
                break
        return hits
