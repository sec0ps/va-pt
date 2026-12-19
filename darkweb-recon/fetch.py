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
# Purpose: SOCKS-over-Tor HTTP fetcher for the darkweb recon subsystem with per-
#          stream circuit isolation, content-type and size guards, no redirect
#          following, NEWNYM retry, per-thread sessions for parallel sources,
#          caller-supplied headers, and a direct mode for authenticated clearnet
#          APIs.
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

"""SOCKS-over-Tor HTTP fetcher with hostile-content safeguards and per-stream isolation.

Every request is routed through the managed Tor SOCKS port with a SOCKS username
derived from an isolation tag, so Tor builds a separate circuit per workspace,
engine, or analysis. Responses are streamed and refused past ``fetch_max_bytes``
or when the content type is outside the allow list, and redirects are never
followed. A failed request is retried on a fresh isolation tag after a NEWNYM.

``direct=True`` bypasses Tor for the narrow case of an authenticated clearnet
API (ransomware.live PRO) or the operator's own alert webhook, where anonymity
is moot and Tor exits are routinely challenged; the same size and type guards
still apply. Callers may pass extra request headers (session cookie, API key).
"""

from __future__ import annotations

import threading

import requests

from config import Config


class FetchError(Exception):
    pass


class ContentRejected(FetchError):
    pass


class TorFetcher:
    def __init__(self, tor_controller, config=None):
        self.tor = tor_controller
        self.config = config or Config()
        self._local = threading.local()

    def _session(self, direct):
        # requests.Session is not thread-safe; the worker runs engines in parallel,
        # so each thread keeps its own Tor and direct session (cookies persist per
        # thread, which is what a warmup-then-search engine needs).
        key = "direct" if direct else "tor"
        sess = getattr(self._local, key, None)
        if sess is None:
            sess = requests.Session()
            if direct:
                sess.trust_env = True
            setattr(self._local, key, sess)
        return sess

    def _proxies(self, isolation):
        auth = "%s:%s" % (isolation, isolation)
        url = "socks5h://%s@127.0.0.1:%d" % (auth, self.config.tor_socks_port)
        return {"http": url, "https": url}

    def _request(self, method, url, isolation, data=None, headers=None, direct=False):
        hdrs = {"User-Agent": self.config.fetch_user_agent}
        if data is not None:
            hdrs["X-Requested-With"] = "XMLHttpRequest"
        if headers:
            hdrs.update(headers)
        timeout = (self.config.fetch_connect_timeout, self.config.fetch_read_timeout)
        try:
            resp = self._session(direct).request(
                method, url, data=data,
                proxies=None if direct else self._proxies(isolation),
                headers=hdrs, timeout=timeout, stream=True, allow_redirects=False)
        except requests.RequestException as exc:
            raise FetchError("request failed: %s" % exc)
        try:
            self._check_content_type(resp)
            body = self._read_capped(resp)
        finally:
            resp.close()
        return {
            "url": url,
            "status": resp.status_code,
            "final_url": resp.headers.get("Location", url),
            "text": body,
        }

    def get(self, url, isolation="default", headers=None, direct=False):
        return self._request("GET", url, isolation, headers=headers, direct=direct)

    def post(self, url, data, isolation="default", headers=None, direct=False):
        return self._request("POST", url, isolation, data=data, headers=headers, direct=direct)

    def get_with_retry(self, url, isolation="default", retries=2, headers=None, direct=False):
        return self._with_retry("GET", url, None, isolation, retries, headers, direct)

    def post_with_retry(self, url, data, isolation="default", retries=2, headers=None, direct=False):
        return self._with_retry("POST", url, data, isolation, retries, headers, direct)

    def _with_retry(self, method, url, data, isolation, retries, headers, direct):
        last_exc = None
        for attempt in range(retries + 1):
            tag = isolation if attempt == 0 else "%s-%d" % (isolation, attempt)
            try:
                return self._request(method, url, tag, data=data, headers=headers, direct=direct)
            except ContentRejected:
                raise
            except FetchError as exc:
                last_exc = exc
                if attempt < retries and self.tor is not None and not direct:
                    self.tor.new_identity()
        raise last_exc

    def _check_content_type(self, resp):
        base = resp.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if base and base not in self.config.fetch_allowed_content_types:
            raise ContentRejected("rejected content-type: %s" % base)

    def _read_capped(self, resp):
        max_bytes = self.config.fetch_max_bytes
        chunks, total = [], 0
        for chunk in resp.iter_content(chunk_size=8192):
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                raise ContentRejected("response exceeded %d bytes" % max_bytes)
            chunks.append(chunk)
        raw = b"".join(chunks)
        try:
            return raw.decode(resp.encoding or "utf-8", errors="replace")
        except LookupError:
            return raw.decode("utf-8", errors="replace")
