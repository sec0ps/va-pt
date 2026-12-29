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
# Purpose: Finding intelligence for the darkweb recon subsystem: classifies
#          findings, scores them into severity bands, supplies recommended
#          actions, prunes stale matches at start, exports CSV, JSON and
#          DefectDojo JSON with the latest evidence hashes, and posts webhook
#          alerts for new findings above a threshold.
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

"""Finding intelligence: classification, severity scoring, recommended actions,
exports, and alerting.

A raw finding is just "an engine returned this URL for this query." This module
turns it into something an analyst can act on:

**Category.** Each finding is classified by what kind of place it is: a
ransomware/extortion ``leak_site``, an ``access_broker`` offer, a
``credential_dump`` (combolists, stealer logs, database dumps), a ``market``
listing, a ``forum`` thread, a ``paste``, or ``other``. A category hint from the
source (ransomware.live is always a leak site; a template or URL-watch instance
can declare its own) wins; otherwise keyword evidence in the title, snippet, and
any fetched body decides, with the strongest category taking precedence.

**Score and severity.** 0-100, built from three things. *What matched*: a
credential pair or card number counts most, a client email next, then the
client's name/domain; a match on an extract-all term (no value -- "any email on
the page") counts for half, because it is not evidence about the client.
*Where*: leak sites and access brokers add the most. *Corroboration*: each extra
engine that independently returned the URL adds a little. A finding with no
content match is capped low -- it is provenance only (an engine returned it for
the query; nothing shows the term is on the page). Severity bands are
critical >= 80, high >= 60, medium >= 40, low >= 20, info below. A
client-specific match on a leak site or access-broker offer is always critical.

**Actions.** Per-category and per-match-type response steps, shown on the
finding and carried into every export as the mitigation text.

**Exports.** CSV and JSON for analysts, and DefectDojo Generic Findings Import
JSON for pipeline ingestion (the toolkit's deliverable contract).

**Alerts.** A webhook post (Slack/Teams-compatible ``text`` plus structured
fields) for each new finding at or above the configured severity, sent once per
finding, directly rather than over Tor because it is the operator's own endpoint.
Alerting never raises into a job.
"""

from __future__ import annotations

import csv
import io
import re
import json
import logging

import requests

import db

log = logging.getLogger("recon.intel")

SEVERITIES = ("critical", "high", "medium", "low", "info")
CATEGORIES = ("leak_site", "access_broker", "credential_dump", "market", "forum", "paste", "other")
CATEGORY_LABELS = {
    "leak_site": "leak site", "access_broker": "access broker",
    "credential_dump": "credential dump", "market": "market", "forum": "forum",
    "paste": "paste", "other": "other", "engine": "other",
}

# Ordered strongest first: the first category with enough evidence wins.
_CATEGORY_PATTERNS = [
    ("leak_site", 2, r"\b(ransomware|data ?leak|leak(ed)? data|leaks? site|victims?|published|"
                     r"countdown|timer|exfiltrated|negotiat|ransom|extortion|deadline|"
                     r"files? (will be|are) (published|released)|\bdls\b)\b"),
    ("access_broker", 1, r"\b(initial access|rdp access|vpn access|citrix access|domain admin|"
                         r"\bda\b access|shell access|webshell|network access|corp(orate)? access|"
                         r"access for sale|selling access|\biab\b|revenue \$|esxi access)\b"),
    ("credential_dump", 1, r"\b(combo ?list|combolist|stealer|logs? (cloud|shop|for sale)|"
                           r"redline|lumma|raccoon|vidar|fullz|database dump|db dump|sql dump|"
                           r"credentials? (dump|leak)|email:pass|user:pass|cookies? logs?|"
                           r"breach(ed)? database)\b"),
    ("market", 2, r"\b(vendor|escrow|listing|in stock|add to cart|price|btc|xmr|monero|"
                  r"shipping|feedback|buy now|market(place)?)\b"),
    ("forum", 2, r"\b(thread|topic|reply|replies|posted by|forum|board|members?|"
                 r"joined|reputation|viewtopic|showthread|subforum)\b"),
    ("paste", 1, r"\b(paste(bin)?|raw paste|syntax highlighting|expires?:|unlisted paste)\b"),
]
_COMPILED = [(c, n, re.compile(p, re.IGNORECASE)) for c, n, p in _CATEGORY_PATTERNS]

MATCH_WEIGHT = {
    "credential": 45, "card": 45, "email": 30, "domain": 22, "literal": 22,
    "any": 12, "regex": 18, "ipv4": 14, "ipv6": 14, "hash": 10, "btc": 8, "eth": 8,
}
CATEGORY_WEIGHT = {
    "leak_site": 40, "access_broker": 40, "credential_dump": 30, "market": 15,
    "forum": 12, "paste": 12, "other": 0,
}

CATEGORY_ACTIONS = {
    "leak_site": [
        "Verify the claim: compare the victim name, website and any sample files against the client before escalating.",
        "Engage incident response and legal/outside counsel; a leak-site post usually means exfiltration already happened.",
        "Preserve the post (inert snapshot, analysis report) and record the group, claim date and any countdown.",
        "Check breach-notification obligations (state AG, HIPAA, GDPR, contractual) against what the sample shows.",
    ],
    "access_broker": [
        "Treat as an active intrusion until disproven: identify the access type (VPN, RDP, Citrix, webshell) and revenue/geo descriptors that tie it to the client.",
        "Force credential resets and revoke sessions for remote-access accounts; confirm MFA is enforced on every external entry point.",
        "Hunt VPN/RDP/Citrix logs for logins from unfamiliar ASNs and for new local or domain admin accounts.",
        "Patch or isolate the edge device class named in the listing.",
    ],
    "credential_dump": [
        "Extract the affected accounts and force password resets; invalidate sessions and API tokens.",
        "For stealer logs, find the infected endpoint (log metadata often carries hostname/IP) and reimage it.",
        "Check whether the exposed credentials are reused on SSO, VPN or email and whether MFA covers them.",
    ],
    "market": [
        "Identify what is offered (data, access, documents, counterfeit brand goods) and whether samples tie it to the client.",
        "Preserve the listing and vendor handle; track the vendor across other markets for re-listings.",
    ],
    "forum": [
        "Read the thread in context (analysis report) to separate a real offer or plan from chatter.",
        "Record the author handle and date; watch the thread with a URL-watch source for follow-up posts.",
    ],
    "paste": [
        "Pull the full paste through analysis and determine whether it contains live credentials, internal data or config.",
        "Request takedown from the paste host where one is operated, after preserving a copy.",
    ],
    "other": [
        "Review the page through analysis or the inert snapshot to decide whether it concerns the client; dismiss if not.",
    ],
}
MATCH_ACTIONS = {
    "credential": "Credential pairs matched: reset the affected accounts and check for reuse.",
    "card": "Card numbers matched: notify the acquiring bank/processor and follow the PCI DSS incident response plan.",
    "email": "Client email addresses matched: check those mailboxes for compromise and expect targeted phishing.",
    "domain": "Client domain matched: look for lookalike-domain registrations and exposed subdomains referenced on the page.",
    "hash": "Hashes matched: check whether they are password hashes for client accounts or file hashes of client data.",
}


def classify(title, snippet, body="", hint=""):
    if hint in CATEGORIES:
        return hint
    text = " ".join(x for x in (title, snippet, (body or "")[:20000]) if x)
    for category, needed, pattern in _COMPILED:
        if len(set(m.group(0).lower() for m in pattern.finditer(text))) >= needed:
            return category
    return "other"


def severity_for(score):
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def score(matches, category, engine_count):
    types = {}
    for m in matches:
        weight = MATCH_WEIGHT.get(m["term_type"], 10)
        if not (m.get("term_value") or "").strip():
            weight //= 2  # extract-all match: not evidence about the client
        types[m["term_type"]] = max(types.get(m["term_type"], 0), weight)
    corroboration = min(10, 5 * max(0, engine_count - 1))
    if not types:
        return min(19, CATEGORY_WEIGHT.get(category, 0) // 2 + corroboration)
    ranked = sorted(types.values(), reverse=True)
    total = ranked[0] + sum(min(8, w // 3) for w in ranked[1:])
    total += CATEGORY_WEIGHT.get(category, 0) + corroboration
    valued = any((m.get("term_value") or "").strip() for m in matches)
    if valued and category in ("leak_site", "access_broker"):
        total = max(total, 80)  # the client, named, on a leak site or in an access sale
    return max(0, min(100, total))


def actions_for(category, matches):
    steps = list(CATEGORY_ACTIONS.get(category, CATEGORY_ACTIONS["other"]))
    for term_type in sorted({m["term_type"] for m in matches}):
        if term_type in MATCH_ACTIONS:
            steps.append(MATCH_ACTIONS[term_type])
    return steps


def recompute(finding_id, body=""):
    """Re-derive category/score/severity for one finding from its current matches
    and provenance. Returns the updated finding dict, or None."""
    finding = db.get_finding(finding_id)
    if finding is None:
        return None
    matches = db.list_matches_for_finding(finding_id)
    engines = len(db.list_finding_sources(finding_id)) or 1
    category = classify(finding["title"] or "", finding["snippet"] or "", body,
                        finding.get("category_hint") or "")
    value = score(matches, category, engines)
    sev = severity_for(value)
    db.update_finding_intel(finding_id, category, value, sev)
    finding.update(category=category, score=value, severity=sev)
    return finding


def prune_invalid_matches():
    """Delete stored matches the current matchers could not have produced (left
    by older matcher versions) and re-score the findings they belonged to.
    Runs at service start. Returns the number of matches removed."""
    import matching
    touched, removed = set(), 0
    for m in db.list_all_matches():
        term_value = m["term_value"] if m["term_id"] is not None else None
        if matching.match_still_valid(m["term_type"], term_value, m["matched_value"]):
            continue
        db.delete_match(m["id"])
        touched.add(m["finding_id"])
        removed += 1
    for finding_id in touched:
        recompute(finding_id)
    return removed


def backfill():
    """Score findings created before intel existed (or never touched since).
    Runs once at service start; cheap enough for tens of thousands of rows."""
    count = 0
    for finding_id in db.list_unscored_finding_ids():
        recompute(finding_id)
        count += 1
    return count


# exports ------------------------------------------------------------------

def _match_summary(f):
    return "; ".join("%s=%s" % (m["term_type"], m["matched_value"]) for m in f["matches"])


def _evidence_summary(ev):
    if not ev:
        return None
    presence = json.loads(ev["presence_json"]) if ev.get("presence_json") else []
    return {"captured_at": ev["captured_at"], "url": ev["url"], "http_status": ev["http_status"],
            "raw_sha256": ev["raw_sha256"], "screenshot_sha256": ev["png_sha256"],
            "matched_values_on_page": [p["value"] for p in presence if p["on_page"]],
            "matched_values_not_on_page": [p["value"] for p in presence if not p["on_page"]],
            "error": ev["error"]}


def _evidence_line(ev):
    e = _evidence_summary(ev)
    if not e:
        return "Evidence: none captured"
    if e["error"]:
        return "Evidence: %s at %s" % (e["error"], e["captured_at"][:19])
    return ("Evidence: captured %s UTC, raw sha256 %s%s, matched values on page %d of %d" % (
        e["captured_at"][:19], e["raw_sha256"],
        ", screenshot sha256 %s" % e["screenshot_sha256"] if e["screenshot_sha256"] else "",
        len(e["matched_values_on_page"]),
        len(e["matched_values_on_page"]) + len(e["matched_values_not_on_page"])))


def export_csv(findings):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "severity", "score", "category", "status", "title", "url",
                     "engines", "matches", "first_seen", "last_seen", "snippet", "notes",
                     "evidence"])
    for f in findings:
        writer.writerow([f["id"], f["severity"], f["score"], f["category"], f["status"],
                         f["title"] or "", f["url"],
                         ", ".join(s["source"] for s in f["sources"]) or f["source"],
                         _match_summary(f), f["first_seen"], f["last_seen"],
                         f["snippet"] or "", f.get("notes") or "",
                         _evidence_line(f.get("evidence"))])
    return buf.getvalue()


def export_json(workspace, findings):
    out = []
    for f in findings:
        out.append({
            "id": f["id"], "severity": f["severity"], "score": f["score"],
            "category": f["category"], "status": f["status"], "title": f["title"],
            "url": f["url"], "snippet": f["snippet"], "notes": f.get("notes"),
            "first_seen": f["first_seen"], "last_seen": f["last_seen"],
            "engines": [{"source": s["source"], "query": s["query"]} for s in f["sources"]],
            "matches": [{"type": m["term_type"], "value": m["matched_value"],
                         "term": m.get("term_value")} for m in f["matches"]],
            "recommended_actions": actions_for(f["category"], f["matches"]),
            "evidence": _evidence_summary(f.get("evidence")),
            "meta": json.loads(f["meta_json"]) if f.get("meta_json") else {},
        })
    return json.dumps({"workspace": workspace["name"], "client": workspace.get("client"),
                       "findings": out}, indent=2)


def export_defectdojo(workspace, findings):
    """DefectDojo Generic Findings Import JSON."""
    out = []
    for f in findings:
        if f["severity"] == "info" and not f["matches"]:
            continue  # provenance-only noise does not belong in the pipeline
        engines = ", ".join(s["source"] for s in f["sources"]) or f["source"]
        description = "\n".join([
            "Dark web exposure observed for %s." % (workspace.get("client") or workspace["name"]),
            "",
            "URL: %s" % f["url"],
            "Category: %s" % CATEGORY_LABELS.get(f["category"], f["category"]),
            "Surfaced by: %s" % engines,
            "First seen: %s  Last seen: %s" % (f["first_seen"][:19], f["last_seen"][:19]),
            "Matches: %s" % (_match_summary(f) or "none (provenance only)"),
            "",
            "Snippet: %s" % (f["snippet"] or ""),
            "",
            _evidence_line(f.get("evidence")),
        ] + (["", "Analyst notes: %s" % f["notes"]] if f.get("notes") else []))
        out.append({
            "title": "Dark web %s: %s" % (CATEGORY_LABELS.get(f["category"], "exposure"),
                                          (f["title"] or f["url"])[:150]),
            "severity": f["severity"].capitalize(),
            "description": description,
            "mitigation": "\n".join("- " + s for s in actions_for(f["category"], f["matches"])),
            "impact": "Client data, credentials or access may be exposed to or traded by threat actors.",
            "references": f["url"],
            "date": f["first_seen"][:10],
            "active": f["status"] != "dismissed",
            "verified": f["status"] == "confirmed",
            "false_p": f["status"] == "dismissed",
            "unique_id_from_tool": "darkweb-recon-%s" % f["content_hash"][:32],
            "vuln_id_from_tool": f["category"],
        })
    return json.dumps({"findings": out}, indent=2)


# alerts -------------------------------------------------------------------

def maybe_alert(config, workspace, finding):
    url = (getattr(config, "alert_webhook_url", "") or "").strip()
    if not url or finding.get("alerted_at") or finding.get("status") == "dismissed":
        return False
    threshold = getattr(config, "alert_min_severity", "high")
    if threshold not in SEVERITIES:
        threshold = "high"
    if SEVERITIES.index(finding["severity"]) > SEVERITIES.index(threshold):
        return False
    text = "[%s] %s dark web finding in %s: %s\n%s" % (
        finding["severity"].upper(), CATEGORY_LABELS.get(finding["category"], finding["category"]),
        workspace["name"], finding["title"] or "(no title)", finding["url"])
    payload = {"text": text, "severity": finding["severity"], "score": finding["score"],
               "category": finding["category"], "workspace": workspace["name"],
               "client": workspace.get("client"), "finding_id": finding["id"],
               "url": finding["url"], "title": finding["title"]}
    try:
        resp = requests.post(url, json=payload, timeout=10)
        if resp.status_code >= 300:
            log.warning("alert webhook returned %s for finding %s", resp.status_code, finding["id"])
            return False
    except requests.RequestException as exc:
        log.warning("alert webhook failed for finding %s: %s", finding["id"], exc)
        return False
    db.mark_finding_alerted(finding["id"])
    return True
