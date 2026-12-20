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
# Purpose: Bounded worker pool for the darkweb recon subsystem. Runs full, hunt
#          and single-term search jobs with sources queried in parallel on
#          isolated circuits, matches watch terms, scores and alerts, captures
#          hashed and timestamped evidence with screenshots when findings gain
#          matches, re-verifies findings through site analysis, and runs source
#          probes and inert snapshots.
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

"""Bounded worker pool that executes search jobs, runs matching, scores, and alerts.

A job is either a full workspace run (manual or scheduled: every enabled watch
term against every selected source) or a targeted run carrying ``adhoc_json``: a
hunt query typed into the console, or one watch term run on its own. Targeted
runs query only their own terms, but every enabled workspace term still matches
against the results, so a hunt for a domain also surfaces the credential and
email extractors already configured.

Sources run in parallel, ``engine_parallelism`` at a time, each on its own Tor
isolation tag so engines get separate circuits; within one source, queries run
sequentially so no engine is hammered. A source that fails a query is counted
and skipped; nothing aborts the job. Monitor (URL-watch) sources are crawled once
per job and only pages that match a watch term become findings. Progress is
written to the job row as it goes so the console's job page updates live.

Every result is linked to the job (``job_findings``) as well as upserted into the
workspace's deduplicated findings, so a run's own result set is always
reconstructable. After ingestion each touched finding is re-scored by intel.py
and new findings at or above the alert threshold are posted to the webhook.
Provenance (which engine returned a URL for which query) stays separate from
content matches (which watch terms actually appear on the page).
"""

from __future__ import annotations

import os
import re
import json
import shutil
import sqlite3
import time
import hashlib
import logging
import threading
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

import db
import intel
import matching
from analyzer import (Analyzer, inert_snapshot, visible_text, mark_values, render_screenshot,
                      mask_credential_pairs)
from fetch import FetchError
from torctl import TorError
from sources import registry as source_registry

log = logging.getLogger("recon.worker")

BODY_KEEP = 20000


class _JobState:
    """Mutable per-job counters and caches shared by the per-source threads."""

    def __init__(self, job_id, budget, total_sources):
        self.job_id = job_id
        self.lock = threading.Lock()
        self.budget = budget
        self.fetched = set()
        self.bodies = {}
        self.touched = set()
        self.new_ids = set()
        self.new_match_ids = set()
        self.stats = {"sources_total": total_sources, "sources_done": 0, "terms_queried": 0,
                      "hits": 0, "findings_new": 0, "findings_seen": 0, "matches_added": 0,
                      "bodies_fetched": 0, "monitor_pages": 0, "source_errors": 0,
                      "errors": [], "per_source": {}}
        self._last_flush = 0.0

    def bump(self, key, n=1):
        with self.lock:
            self.stats[key] += n

    def error(self, message):
        with self.lock:
            self.stats["source_errors"] += 1
            if len(self.stats["errors"]) < 50:
                self.stats["errors"].append(message[:300])

    def source_hits(self, name, n):
        with self.lock:
            self.stats["per_source"][name] = self.stats["per_source"].get(name, 0) + n

    def flush(self, force=False):
        now = time.time()
        if not force and now - self._last_flush < 2:
            return
        self._last_flush = now
        with self.lock:
            snapshot = json.loads(json.dumps(self.stats))
        db.set_job_progress(self.job_id, snapshot)


class Worker:
    def __init__(self, config, tor_manager, fetcher, registry):
        self.config = config
        self.tor = tor_manager
        self.fetcher = fetcher
        self.registry = registry
        self.analyzer = Analyzer(config)
        self._executor = ThreadPoolExecutor(
            max_workers=config.worker_pool_size, thread_name_prefix="job")

    # submission -----------------------------------------------------------

    def submit_job(self, workspace_id, trigger, source_subset, created_by, adhoc=None, label=None):
        job_id = db.create_job(workspace_id, trigger, source_subset, created_by, adhoc, label)
        self._executor.submit(self._run_job, job_id)
        return job_id

    def submit_probe(self, source_id, term):
        self._executor.submit(self._run_probe, source_id, term)

    def _run_job(self, job_id):
        try:
            self.execute_job(job_id)
        except Exception as exc:
            log.exception("job %s crashed", job_id)
            db.mark_job_finished(job_id, "failed", None, str(exc))

    # job execution --------------------------------------------------------

    def _usable_sources(self, subset, include_monitors):
        sources = self.registry.search_sources(subset)
        if include_monitors:
            sources += self.registry.monitor_sources(subset)
        if not any(s.uses_tor for s in sources):
            return sources, None
        try:
            self.tor.wait_ready(self.config.job_tor_wait)
            return sources, None
        except TorError as exc:
            direct = [s for s in sources if not s.uses_tor]
            return direct, "tor not available: %s" % exc

    def execute_job(self, job_id):
        job = db.get_job(job_id)
        if job is None:
            return
        self.config.refresh()
        db.mark_job_running(job_id)
        workspace_id = job["workspace_id"]
        subset = json.loads(job["source_subset"]) if job["source_subset"] else None
        adhoc = json.loads(job["adhoc_json"]) if job.get("adhoc_json") else None

        ws_terms = db.list_enabled_watch_terms(workspace_id)
        if adhoc:
            query_terms = matching.queryable_terms(adhoc.get("terms", []))
            known = {t["id"] for t in ws_terms}
            match_terms = ws_terms + [t for t in adhoc.get("terms", []) if t.get("id") not in known]
            include_monitors = bool(subset)  # a hunt crawls monitors only when picked
        else:
            query_terms = matching.queryable_terms(ws_terms)
            match_terms = ws_terms
            include_monitors = True

        if not match_terms:
            db.mark_job_finished(job_id, "completed", {"note": "no enabled watch terms"}, None)
            return

        sources, tor_problem = self._usable_sources(subset, include_monitors)
        if not sources:
            db.mark_job_finished(job_id, "failed", None,
                                 tor_problem or "no enabled sources match this run")
            return

        matchers = matching.build_matchers(match_terms, self.config)
        budget = self.config.body_match_cap if self.config.body_match else 0
        state = _JobState(job_id, budget, len(sources))
        if tor_problem:
            state.error(tor_problem + " -- ran direct (non-Tor) sources only")
        state.flush(force=True)

        workers = max(1, min(self.config.engine_parallelism, len(sources)))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="job%d" % job_id) as pool:
            futures = [pool.submit(self._run_source, source, query_terms, matchers,
                                   workspace_id, state) for source in sources]
            for future in futures:
                try:
                    future.result()
                except Exception as exc:  # a plugin bug must not sink the job
                    log.exception("source thread crashed in job %s", job_id)
                    state.error("source crashed: %s" % exc)

        self._score_and_alert(workspace_id, state)
        state.flush(force=True)
        db.mark_job_finished(job_id, "completed", state.stats, None)

    def _run_source(self, source, query_terms, matchers, workspace_id, state):
        isolation = "ws%d-%s" % (workspace_id, source.name)
        try:
            if source.kind == "monitor":
                self._run_monitor(source, matchers, workspace_id, isolation, state)
            else:
                for term in query_terms:
                    state.bump("terms_queried")
                    try:
                        hits = source.search(
                            matching.query_for_term(term), self.fetcher, isolation=isolation,
                            limit=self.config.match_per_term_cap * 4)
                    except (FetchError, TorError) as exc:
                        state.error("%s / %s: %s" % (source.name, term["term"], exc))
                        log.warning("source %s term %r failed: %s", source.name, term["term"], exc)
                        continue
                    state.source_hits(source.name, len(hits))
                    self._ingest(workspace_id, hits, term["term"], matchers, source,
                                 isolation, state)
                    state.flush()
        finally:
            state.bump("sources_done")
            state.flush(force=True)

    def _run_monitor(self, source, matchers, workspace_id, isolation, state):
        pages = source.crawl(self.fetcher, isolation=isolation)
        for message in getattr(source, "errors", []):
            state.error("%s: %s" % (source.name, message))
        state.bump("monitor_pages", len(pages))
        matched = 0
        for page in pages:
            found = matching.scan_text("%s %s" % (page.title, page.body), matchers)
            if not found:
                continue
            matched += 1
            page.snippet = matching.context(page.body, found[0]["value"])
            self._store(workspace_id, page, "(monitor)", source.name, found,
                        page.body, state)
        state.source_hits(source.name, matched)

    def _ingest(self, workspace_id, hits, query, matchers, source, isolation, state):
        for hit in hits:
            state.bump("hits")
            blob = "%s %s" % (hit.title or "", hit.snippet or "")
            body = hit.body or ""
            if not body and source.fetch_bodies:
                body = self._maybe_body(hit.url, source, isolation, state)
            if body:
                blob = "%s %s" % (blob, body)
            found = matching.scan_text(blob, matchers)
            self._store(workspace_id, hit, query, source.name, found, body, state)

    def _maybe_body(self, url, source, isolation, state):
        with state.lock:
            if state.budget <= 0 or url in state.fetched:
                return state.bodies.get(url, "")
            state.fetched.add(url)
            state.budget -= 1
            state.stats["bodies_fetched"] += 1
        body = self.analyzer.page_text(url, self.fetcher, isolation=isolation,
                                       headers=source.request_headers(),
                                       direct=not source.uses_tor)
        with state.lock:
            state.bodies[url] = body
        if self.config.body_match_delay:
            time.sleep(self.config.body_match_delay)
        return body

    def _store(self, workspace_id, hit, query, source_name, found, body, state):
        record = hit.as_dict()
        finding_id, is_new = db.upsert_finding(
            workspace_id, state.job_id, record, self.config.snippet_max_chars)
        db.record_finding_source(finding_id, source_name, query)
        db.link_job_finding(state.job_id, finding_id, source_name, query, is_new)
        added = 0
        for match in found:
            if db.add_finding_match(finding_id, match["term_id"], match["term_type"], match["value"]):
                added += 1
        intel.recompute(finding_id, body[:BODY_KEEP] if body else "")  # live score for the job page
        with state.lock:
            state.stats["findings_new" if is_new else "findings_seen"] += 1
            state.stats["matches_added"] += len(found)
            state.touched.add(finding_id)
            if is_new:
                state.new_ids.add(finding_id)
            if added:
                state.new_match_ids.add(finding_id)
            if body and finding_id not in state.bodies:
                state.bodies[finding_id] = body[:BODY_KEEP]

    def _score_and_alert(self, workspace_id, state):
        workspace = db.get_workspace(workspace_id)
        alerts = 0
        for finding_id in state.touched:
            finding = intel.recompute(finding_id, state.bodies.get(finding_id, ""))
            if finding is not None and finding_id in state.new_ids and workspace is not None:
                if intel.maybe_alert(self.config, workspace, finding):
                    alerts += 1
        state.stats["alerts_sent"] = alerts
        if self.config.evidence_capture and state.new_match_ids:
            queued = 0
            for finding_id in sorted(state.new_match_ids):
                if queued >= self.config.evidence_per_job:
                    break
                self._executor.submit(self._run_capture, finding_id, "run %d" % state.job_id)
                queued += 1
            state.stats["evidence_queued"] = queued

    # probes ---------------------------------------------------------------

    def _run_probe(self, source_id, term):
        from engine_probe import probe_engine
        row = db.get_source(source_id)
        if row is None:
            return
        db.set_source_probe(source_id, {"status": "running", "term": term,
                                        "at": time.strftime("%Y-%m-%d %H:%M:%S")})
        source = source_registry.build(row)
        if source is None:
            db.set_source_probe(source_id, {"status": "done", "verdict": "plugin missing"})
            return
        try:
            if source.uses_tor:
                self.tor.wait_ready(self.config.job_tor_wait)
            result = probe_engine(row["name"], source, self.fetcher, term, 10,
                                  "probe-%s" % row["name"])
        except Exception as exc:
            result = {"reachable": False, "verdict": "probe failed: %s" % exc}
        result.update(status="done", term=term, at=time.strftime("%Y-%m-%d %H:%M:%S"))
        result["hits"] = result.get("hits", [])[:5]
        db.set_source_probe(source_id, result)

    # evidence ---------------------------------------------------------------

    def submit_capture(self, finding_id, trigger):
        self._executor.submit(self._run_capture, finding_id, trigger)

    def _run_capture(self, finding_id, trigger):
        try:
            self.capture_evidence(finding_id, trigger)
        except Exception:
            log.exception("evidence capture crashed for finding %s", finding_id)

    @staticmethod
    def _presence(text, matches):
        """For each matched value: is it on the captured page right now?"""
        low = (text or "").lower()
        out = []
        for m in matches:
            value = m["matched_value"] or ""
            if m["term_type"] == "credential" and ":" in value:
                user = value.rsplit(":", 1)[0]
                found = re.search(re.escape(user) + r"\s*[:|]", text or "", re.IGNORECASE) is not None
                needle = user
            elif m["term_type"] == "card" and "*" in value:
                head, tail = value[:6], value[-4:]
                found = any(re.sub(r"\D", "", c).startswith(head) and re.sub(r"\D", "", c).endswith(tail)
                            for c in matching.CARD_CANDIDATE_RE.findall(text or ""))
                needle = None
            else:
                found = value.lower() in low
                needle = value
            out.append({"type": m["term_type"], "value": value, "on_page": found,
                        "needle": needle})
        return out

    def evidence_dir(self, workspace_id, finding_id=None):
        path = os.path.join(self.config.data_dir, "evidence", "ws%d" % workspace_id)
        return os.path.join(path, "f%d" % finding_id) if finding_id is not None else path

    def capture_evidence(self, finding_id, trigger):
        """Fetch the finding's page now and keep a dated, hashed record of it.

        Stores the raw response (never rendered, the record the hash anchors),
        its visible text, an inert snapshot with every matched value highlighted
        and credential secrets masked (CREDENTIAL_MASK), and a PNG rendered from
        that snapshot, under data/evidence/ws<id>/f<id>/<UTC stamp>/ with
        sha256 digests in the evidence row. Each matched value is recorded as
        present or absent on the page at capture time. A failed fetch is stored
        too, as evidence that the page was unreachable at that moment.
        """
        finding = db.get_finding(finding_id)
        if finding is None:
            return None
        now = datetime.now(timezone.utc)
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        row = {"finding_id": finding_id, "workspace_id": finding["workspace_id"],
               "captured_at": now.isoformat(), "trigger": trigger, "url": finding["url"]}
        source = self._source_for_finding(finding)
        headers = source.request_headers() if source else None
        direct = bool(source) and not source.uses_tor
        try:
            if not direct:
                self.tor.wait_ready(self.config.job_tor_wait)
            result = self.fetcher.get_with_retry(finding["url"], isolation="ev%d" % finding_id,
                                                 headers=headers, direct=direct)
        except (FetchError, TorError) as exc:
            row["error"] = "page not retrievable at capture time: %s" % exc
            try:
                return db.add_evidence(row)
            except sqlite3.IntegrityError:
                return None

        raw = result["text"] or ""
        text = visible_text(raw)
        presence = self._presence(text, db.list_matches_for_finding(finding_id))
        folder = os.path.join(self.evidence_dir(finding["workspace_id"], finding_id), stamp)
        os.makedirs(folder, mode=0o700, exist_ok=True)

        def write(name, data):
            blob = data.encode("utf-8", "replace") if isinstance(data, str) else data
            with open(os.path.join(folder, name), "wb") as fh:
                fh.write(blob)
            os.chmod(os.path.join(folder, name), 0o600)
            return hashlib.sha256(blob).hexdigest()

        row.update(dir=folder, http_status=result.get("status"),
                   raw_sha256=write("raw.html.txt", raw), text_sha256=write("page.txt", text))
        on_page = [p for p in presence if p["on_page"]]
        banner = ("EVIDENCE  captured %s UTC  via %s\n%s  HTTP %s\nraw sha256 %s\n"
                  "matched values on page: %d of %d%s" % (
                      now.strftime("%Y-%m-%d %H:%M:%S"), "direct" if direct else "Tor",
                      finding["url"], result.get("status"), row["raw_sha256"],
                      len(on_page), len(presence),
                      "" if presence else " (no matches recorded)"))
        snapshot = inert_snapshot(raw)
        if self.config.credential_mask:
            snapshot = mask_credential_pairs(snapshot)
        snapshot = mark_values(snapshot, [p["needle"] for p in on_page], banner)
        write("snapshot.html", snapshot)
        if self.config.evidence_screenshots:
            png = os.path.join(folder, "screenshot.png")
            note = render_screenshot(snapshot, png)
            if note is None and os.path.exists(png):
                os.chmod(png, 0o600)
                with open(png, "rb") as fh:
                    row["png_sha256"] = hashlib.sha256(fh.read()).hexdigest()
                row["has_screenshot"] = 1
            else:
                row["screenshot_note"] = note
                log.warning("evidence screenshot skipped for finding %s: %s", finding_id, note)
        row["presence_json"] = json.dumps([{k: p[k] for k in ("type", "value", "on_page")}
                                           for p in presence])
        meta = dict(row)
        meta.pop("dir", None)
        write("evidence.json", json.dumps(meta, indent=2))
        try:
            evidence_id = db.add_evidence(row)
        except sqlite3.IntegrityError:
            # the finding was purged or its workspace deleted while capturing
            shutil.rmtree(folder, ignore_errors=True)
            return None
        log.info("evidence %s captured for finding %s (%d of %d matched values on page)",
                 evidence_id, finding_id, len(on_page), len(presence))
        return evidence_id

    # snapshots and analyses -----------------------------------------------

    def _source_for_finding(self, finding):
        row = db.get_source_by_name(finding["source"]) if finding else None
        return source_registry.build(row) if row else None

    def snapshot_page(self, url, isolation="snapshot", finding=None):
        """Fetch one page over Tor (with the surfacing source's session cookie, if
        any) and return a sanitized, inert HTML snapshot. Raises TorError/FetchError."""
        source = self._source_for_finding(finding)
        headers = source.request_headers() if source else None
        direct = bool(source) and not source.uses_tor
        if not direct:
            self.tor.wait_ready(self.config.job_tor_wait)
        result = self.fetcher.get_with_retry(url, isolation=isolation, headers=headers,
                                             direct=direct)
        return inert_snapshot(result["text"])

    def shutdown(self):
        self._executor.shutdown(wait=False, cancel_futures=True)

    def submit_analysis(self, finding_id, workspace_id, root_url, created_by):
        analysis_id = db.create_analysis(finding_id, workspace_id, root_url, created_by)
        self._executor.submit(self._run_analysis, analysis_id)
        return analysis_id

    def _run_analysis(self, analysis_id):
        try:
            self.execute_analysis(analysis_id)
        except Exception as exc:
            log.exception("analysis %s crashed", analysis_id)
            db.mark_analysis_finished(analysis_id, "failed", None, str(exc))

    def execute_analysis(self, analysis_id):
        analysis = db.get_analysis(analysis_id)
        if analysis is None:
            return
        self.config.refresh()
        db.mark_analysis_running(analysis_id)
        finding = db.get_finding(analysis["finding_id"])
        source = self._source_for_finding(finding)
        headers = source.request_headers() if source else None
        direct = bool(source) and not source.uses_tor
        if not direct:
            try:
                self.tor.wait_ready(self.config.job_tor_wait)
            except TorError as exc:
                db.mark_analysis_finished(analysis_id, "failed", None, "tor not available: %s" % exc)
                return
        try:
            pages = self.analyzer.crawl(analysis["root_url"], self.fetcher,
                                        isolation="an%d" % analysis_id,
                                        headers=headers, direct=direct)
        except (FetchError, TorError) as exc:
            db.mark_analysis_finished(analysis_id, "failed", None, str(exc))
            return

        onion_links = set()
        body = []
        for page in pages:
            db.add_analysis_page(analysis_id, page["url"], page["title"], page["text"], page["links"])
            body.append(page["text"])
            for link in page["links"]:
                if link["is_onion"]:
                    onion_links.add(link["url"])

        # The crawl reads more of the site than a job does. Re-verify the finding
        # against what is there now: its watch-term matches are replaced with the
        # ones found in the title, snippet and crawled text (hunt matches stay),
        # it is re-scored, and fresh evidence of the root page is captured.
        if finding is not None:
            text = "\n".join(body)
            terms = db.list_enabled_watch_terms(finding["workspace_id"])
            blob = "%s %s\n%s" % (finding["title"] or "", finding["snippet"] or "", text)
            db.delete_term_matches_for_finding(finding["id"])
            for match in matching.scan_text(blob, matching.build_matchers(terms, self.config)):
                db.add_finding_match(finding["id"], match["term_id"], match["term_type"], match["value"])
            intel.recompute(finding["id"], text[:BODY_KEEP])
            if self.config.evidence_capture:
                self.submit_capture(finding["id"], "analysis %d" % analysis_id)

        stats = {"pages_fetched": len(pages), "onion_links_found": len(onion_links)}
        db.mark_analysis_finished(analysis_id, "completed", stats, None)
