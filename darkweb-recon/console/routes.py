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
# Purpose: Flask console HTTP routes for the darkweb recon subsystem:
#          authentication, overview, workspace findings with filtering and bulk
#          triage, hunts and term runs, profile seeding, terms, schedules,
#          exports, purge and delete, finding notes, analysis and evidence
#          capture with screenshot, snapshot and download views, live job
#          results, sources, users and settings.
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

"""All console HTTP routes.

Workspace pages are scoped by ``auth.can_access_workspace``; admin pages by
``admin_required``. Long work (search jobs, hunts, analyses, source probes) is
always handed to the worker pool and the route redirects to a page that refreshes
itself while the work runs, so no request blocks on Tor except the inert
"view page" snapshot, which is a single bounded fetch.
"""

import re
import json
import os
import shutil

from flask import (Blueprint, render_template, request, redirect, url_for,
                   flash, abort, g, session, current_app, make_response, send_file)
from markupsafe import escape
from apscheduler.triggers.cron import CronTrigger

import config
import db
import intel
import matching
from fetch import FetchError
from torctl import TorError
from console import auth
from console.auth import login_required, admin_required
from sources import registry as source_registry
from sources.base import PLUGINS

ui = Blueprint("ui", __name__)

PAGE_SIZES = (10, 25, 50, 100)
TABS = ("findings", "terms", "schedules", "jobs", "manage")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")


def _worker():
    return current_app.config["WORKER"]


def _sched():
    return current_app.config["SCHEDULER"]


def _workspace_or_abort(wid):
    ws = db.get_workspace(wid)
    if ws is None:
        abort(404)
    if not auth.can_access_workspace(g.user, wid):
        abort(403)
    return ws


def _term_or_abort(tid):
    term = db.get_watch_term(tid)
    if term is None:
        abort(404)
    if not auth.can_access_workspace(g.user, term["workspace_id"]):
        abort(403)
    return term


def _finding_or_abort(fid):
    finding = db.get_finding(fid)
    if finding is None:
        abort(404)
    if not auth.can_access_workspace(g.user, finding["workspace_id"]):
        abort(403)
    return finding


def _ws_url(wid, tab=None, **kw):
    return url_for("ui.workspace_detail", wid=wid, tab=tab, **kw)


@ui.app_template_filter("sevclass")
def sevclass(value):
    return "sev-%s" % (value or "info")


@ui.app_template_filter("catlabel")
def catlabel(value):
    return intel.CATEGORY_LABELS.get(value or "other", value or "other")


@ui.app_template_filter("fromjson")
def fromjson(value):
    try:
        return json.loads(value) if value else {}
    except (TypeError, ValueError):
        return {}


@ui.app_template_filter("ts")
def ts(value):
    return (value or "")[:19].replace("T", " ")


# auth

@ui.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = db.get_user_by_username(username)
        if user and user["active"] and auth.verify_password(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            return redirect(url_for("ui.dashboard"))
        flash("invalid credentials", "error")
    return render_template("login.html")


@ui.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("ui.login"))


@ui.route("/help")
@login_required
def help_page():
    return render_template("help.html")


# dashboard

def _system_status():
    worker = _worker()
    scheduler = _sched()
    cfg = current_app.config["APP_CONFIG"]
    tor = getattr(worker, "tor", None)
    tor_state = tor.status() if tor is not None and hasattr(tor, "status") else "unknown"
    sched = scheduler.status() if hasattr(scheduler, "status") else {"running": False, "jobs": 0}
    enabled = db.list_enabled_sources()
    return {
        "tor": tor_state,
        "pool_size": getattr(cfg, "worker_pool_size", 0),
        "running_jobs": db.count_running(),
        "scheduler_running": sched["running"],
        "scheduler_jobs": sched["jobs"],
        "sources_enabled": len(enabled),
        "alerts": bool((getattr(cfg, "alert_webhook_url", "") or "").strip()),
    }


@ui.route("/")
@login_required
def dashboard():
    user = g.user
    workspaces = db.list_workspaces() if user["role"] == "admin" else db.list_workspaces_for_user(user["id"])
    ids = [w["id"] for w in workspaces]
    sev = db.count_findings_by(ids, "severity")
    cat = db.count_findings_by(ids, "category")
    status = db.findings_status_counts(ids)
    open_counts = db.workspace_open_counts()
    term_counts = db.workspace_term_counts()
    for w in workspaces:
        w["open"] = open_counts.get(w["id"], {"new": 0, "hot": 0})
        w["terms"] = term_counts.get(w["id"], 0)
    severity_bars = [{"label": s, "value": sev.get(s, 0), "cls": "sev-" + s} for s in intel.SEVERITIES]
    category_bars = sorted(({"label": intel.CATEGORY_LABELS[c], "value": cat.get(c, 0)}
                            for c in intel.CATEGORIES if cat.get(c)), key=lambda b: -b["value"])
    source_bars = [{"label": r["source"], "value": r["c"]} for r in db.findings_source_counts(ids)][:8]
    return render_template(
        "dashboard.html",
        workspaces=workspaces,
        recent=db.list_recent_jobs_for_workspaces(ids, 10),
        top=db.top_findings(ids, 10),
        severity_bars=severity_bars,
        category_bars=category_bars,
        source_bars=source_bars,
        totals={"new": status.get("new", 0), "confirmed": status.get("confirmed", 0),
                "hot": sev.get("critical", 0) + sev.get("high", 0)},
        system=_system_status() if user["role"] == "admin" else None,
    )


@ui.route("/workspaces", methods=["POST"])
@admin_required
def create_workspace():
    name = request.form.get("name", "").strip()
    client = request.form.get("client", "").strip()
    if not name:
        flash("workspace name required", "error")
        return redirect(url_for("ui.dashboard"))
    if db.get_workspace_by_name(name):
        flash("workspace already exists", "error")
        return redirect(url_for("ui.dashboard"))
    wid = db.create_workspace(name, client, g.user["id"])
    flash("workspace created -- seed it from a client profile or add watch terms", "ok")
    return redirect(_ws_url(wid, "terms"))


# workspace

@ui.route("/workspaces/<int:wid>")
@login_required
def workspace_detail(wid):
    ws = _workspace_or_abort(wid)
    tab = request.args.get("tab") or "findings"
    if tab not in TABS:
        tab = "findings"
    f = {
        "status": request.args.get("status") or "open",
        "matched": request.args.get("matched") in ("1", "true", "yes", "on"),
        "severity": request.args.get("severity") or None,
        "category": request.args.get("category") or None,
        "q": (request.args.get("q") or "").strip() or None,
        "sort": request.args.get("sort") or "score",
    }
    try:
        edit_id = int(request.args.get("edit", "0")) or None
    except ValueError:
        edit_id = None
    try:
        per_page = int(request.args.get("per_page", "25"))
    except ValueError:
        per_page = 25
    if per_page not in PAGE_SIZES:
        per_page = 25
    total = db.count_findings(wid, f["status"], f["matched"], f["severity"], f["category"], f["q"])
    pages = max(1, (total + per_page - 1) // per_page)
    try:
        page = int(request.args.get("page", "1"))
    except ValueError:
        page = 1
    page = max(1, min(page, pages))
    findings = db.list_findings(wid, f["status"], per_page, (page - 1) * per_page, f["matched"],
                                f["severity"], f["category"], f["q"], f["sort"])
    ids = [x["id"] for x in findings]
    # query args that keep the current filter when paging / changing one control
    keep = {k: v for k, v in (("status", f["status"] if f["status"] != "open" else None),
                              ("severity", f["severity"]),
                              ("category", f["category"]), ("q", f["q"]),
                              ("sort", f["sort"] if f["sort"] != "score" else None),
                              ("matched", 1 if f["matched"] else None),
                              ("per_page", per_page if per_page != 25 else None)) if v}
    return render_template(
        "workspace.html",
        ws=ws, tab=tab, f=f, keep=keep,
        terms=db.list_watch_terms(wid),
        schedules=db.list_schedules(wid),
        jobs=db.list_jobs(wid, 25),
        findings=findings,
        source_map=db.finding_sources_map(ids),
        match_map=db.match_count_map(ids),
        counts=db.count_findings_by_status(wid),
        sev_counts=db.count_findings_by([wid], "severity"),
        sources=db.list_enabled_sources(),
        term_types=matching.TERM_TYPES,
        severities=intel.SEVERITIES,
        categories=intel.CATEGORIES,
        edit_id=edit_id, per_page=per_page, page=page, pages=pages, total=total,
        page_sizes=PAGE_SIZES,
    )


# hunts and runs

@ui.route("/workspaces/<int:wid>/hunt", methods=["POST"])
@login_required
def hunt(wid):
    _workspace_or_abort(wid)
    value = request.form.get("q", "").strip()
    term_type = request.form.get("term_type", "literal").strip()
    subset = request.form.getlist("sources") or None
    if not value:
        flash("enter something to hunt for", "error")
        return redirect(_ws_url(wid))
    if term_type not in matching.TERM_TYPES:
        flash("invalid term type", "error")
        return redirect(_ws_url(wid))
    if term_type == "regex":
        flash("regex terms only match results, they are never sent to engines -- hunt with "
              "literal or any, and add the regex as a watch term", "error")
        return redirect(_ws_url(wid))
    term = matching.adhoc_term(value, term_type)
    if request.form.get("save"):
        existing = db.find_watch_term(wid, value, term_type)
        tid = existing["id"] if existing else db.create_watch_term(wid, value, term_type)
        term = dict(db.get_watch_term(tid))
    job_id = _worker().submit_job(wid, "hunt", subset, g.user["id"],
                                  adhoc={"terms": [term]}, label="hunt: %s" % value)
    return redirect(url_for("ui.job_detail", jid=job_id))


@ui.route("/workspaces/<int:wid>/run", methods=["POST"])
@login_required
def run_now(wid):
    _workspace_or_abort(wid)
    subset = request.form.getlist("sources") or None
    job_id = _worker().submit_job(wid, "manual", subset, g.user["id"], label="full run")
    return redirect(url_for("ui.job_detail", jid=job_id))


@ui.route("/terms/<int:tid>/run", methods=["POST"])
@login_required
def run_term(tid):
    term = _term_or_abort(tid)
    if term["term_type"] == "regex" or not (term["term"] or "").strip():
        flash("only valued, non-regex terms can be run on their own", "error")
        return redirect(_ws_url(term["workspace_id"], "terms"))
    job_id = _worker().submit_job(term["workspace_id"], "term", None, g.user["id"],
                                  adhoc={"terms": [dict(term)]},
                                  label="term: %s" % term["term"])
    return redirect(url_for("ui.job_detail", jid=job_id))


def _split(raw):
    return [v.strip() for v in re.split(r"[,\n]", raw or "") if v.strip()]


@ui.route("/workspaces/<int:wid>/seed", methods=["POST"])
@login_required
def seed_profile(wid):
    """Turn a client (or personal) profile into a coherent set of watch terms."""
    _workspace_or_abort(wid)
    plan = []
    for name in _split(request.form.get("names")):
        plan.append((name, "literal"))
    for domain in _split(request.form.get("domains")):
        domain = domain.lower().lstrip("@").replace("https://", "").replace("http://", "").strip("/")
        plan += [(domain, "domain"), ("@" + domain, "email"), ("@" + domain, "credential")]
    for email in _split(request.form.get("emails")):
        plan += [(email.lower(), "email"), (email.lower(), "credential")]
    for handle in _split(request.form.get("handles")):
        plan.append((handle, "literal"))
    for person in _split(request.form.get("people")):
        plan.append((person, "literal"))
    for word in _split(request.form.get("keywords")):
        plan.append((word, "literal"))
    for ip in _split(request.form.get("ips")):
        plan.append((ip, "ipv6" if ":" in ip else "ipv4"))
    for bin_ in _split(request.form.get("bins")):
        plan.append((re.sub(r"\D", "", bin_), "card"))
    if request.form.get("extractors"):
        plan += [("", "credential"), ("", "email")]
    added = 0
    for value, term_type in plan:
        if term_type in ("literal", "any", "regex") and not value:
            continue
        if db.find_watch_term(wid, value, term_type):
            continue
        db.create_watch_term(wid, value, term_type)
        added += 1
    flash("%d watch terms added (%d already present)" % (added, len(plan) - added), "ok")
    return redirect(_ws_url(wid, "terms"))


# watch terms

@ui.route("/workspaces/<int:wid>/terms", methods=["POST"])
@login_required
def add_term(wid):
    _workspace_or_abort(wid)
    term = request.form.get("term", "").strip()
    term_type = request.form.get("term_type", "").strip()
    if term_type not in matching.TERM_TYPES:
        flash("invalid term type", "error")
    elif term_type in ("literal", "any", "regex") and not term:
        flash("literal, any, and regex terms require a value", "error")
    elif db.find_watch_term(wid, term, term_type):
        flash("that term already exists", "error")
    else:
        if term_type == "regex":
            try:
                re.compile(term)
            except re.error as exc:
                flash("invalid regex: %s" % exc, "error")
                return redirect(_ws_url(wid, "terms"))
        db.create_watch_term(wid, term, term_type)
        flash("term added", "ok")
    return redirect(_ws_url(wid, "terms"))


@ui.route("/terms/<int:tid>/toggle", methods=["POST"])
@login_required
def toggle_term(tid):
    term = _term_or_abort(tid)
    db.set_watch_term_enabled(tid, not term["enabled"])
    return redirect(_ws_url(term["workspace_id"], "terms"))


@ui.route("/terms/<int:tid>/delete", methods=["POST"])
@login_required
def delete_term(tid):
    term = _term_or_abort(tid)
    db.delete_watch_term(tid)
    flash("term removed", "ok")
    return redirect(_ws_url(term["workspace_id"], "terms"))


@ui.route("/terms/<int:tid>/edit", methods=["POST"])
@login_required
def edit_term(tid):
    term = _term_or_abort(tid)
    value = request.form.get("term", "").strip()
    term_type = request.form.get("term_type", "").strip()
    if term_type not in matching.TERM_TYPES:
        flash("invalid term type", "error")
        return redirect(_ws_url(term["workspace_id"], "terms"))
    if term_type in ("literal", "any", "regex") and not value:
        flash("literal, any, and regex terms require a value", "error")
        return redirect(_ws_url(term["workspace_id"], "terms", edit=tid))
    db.update_watch_term(tid, value, term_type)
    flash("term updated", "ok")
    return redirect(_ws_url(term["workspace_id"], "terms"))


# schedules

@ui.route("/workspaces/<int:wid>/schedules", methods=["POST"])
@login_required
def add_schedule(wid):
    _workspace_or_abort(wid)
    back = _ws_url(wid, "schedules")
    name = request.form.get("name", "").strip()
    frequency = request.form.get("frequency", "").strip()
    subset = request.form.getlist("sources") or None
    interval_seconds = None
    cron = None
    if frequency in ("hourly", "daily", "weekly", "monthly"):
        kind = frequency
    elif frequency == "other":
        custom_kind = request.form.get("custom_kind", "").strip()
        if custom_kind == "interval":
            kind = "interval"
            try:
                interval_seconds = int(request.form.get("interval_seconds", "0"))
            except ValueError:
                interval_seconds = 0
            if interval_seconds < 60:
                flash("interval must be at least 60 seconds", "error")
                return redirect(back)
        elif custom_kind == "cron":
            kind = "cron"
            cron = request.form.get("cron", "").strip()
            try:
                CronTrigger.from_crontab(cron)
            except Exception:
                flash("invalid cron expression", "error")
                return redirect(back)
        else:
            flash("choose interval or cron for a custom schedule", "error")
            return redirect(back)
    else:
        flash("choose a frequency", "error")
        return redirect(back)
    sid = db.create_schedule(wid, name, kind, interval_seconds, cron, subset, g.user["id"])
    _sched().add_schedule(db.get_schedule(sid))
    flash("schedule created", "ok")
    return redirect(back)


def _schedule_or_abort(sid):
    sch = db.get_schedule(sid)
    if sch is None:
        abort(404)
    if not auth.can_access_workspace(g.user, sch["workspace_id"]):
        abort(403)
    return sch


@ui.route("/schedules/<int:sid>/toggle", methods=["POST"])
@login_required
def toggle_schedule(sid):
    sch = _schedule_or_abort(sid)
    new_state = not sch["enabled"]
    db.set_schedule_enabled(sid, new_state)
    if new_state:
        _sched().add_schedule(db.get_schedule(sid))
    else:
        _sched().remove_schedule(sid)
    return redirect(_ws_url(sch["workspace_id"], "schedules"))


@ui.route("/schedules/<int:sid>/delete", methods=["POST"])
@login_required
def delete_schedule(sid):
    sch = _schedule_or_abort(sid)
    _sched().remove_schedule(sid)
    db.delete_schedule(sid)
    flash("schedule removed", "ok")
    return redirect(_ws_url(sch["workspace_id"], "schedules"))


# workspace maintenance and export

@ui.route("/workspaces/<int:wid>/purge", methods=["POST"])
@admin_required
def purge_workspace(wid):
    ws = db.get_workspace(wid)
    if ws is None:
        abort(404)
    if request.form.get("confirm", "").strip() != (ws["name"] or ""):
        flash("type the workspace name exactly to confirm the purge", "error")
        return redirect(_ws_url(wid, "manage"))
    removed = db.delete_findings_for_workspace(wid)
    shutil.rmtree(_worker().evidence_dir(wid), ignore_errors=True)
    flash("purged %d findings; terms and schedules kept" % removed, "ok")
    return redirect(_ws_url(wid))


@ui.route("/workspaces/<int:wid>/delete", methods=["POST"])
@admin_required
def delete_workspace(wid):
    ws = db.get_workspace(wid)
    if ws is None:
        abort(404)
    if request.form.get("confirm", "").strip() != (ws["name"] or ""):
        flash("type the workspace name exactly to confirm deletion", "error")
        return redirect(_ws_url(wid, "manage"))
    # Cancel live scheduler jobs first so a scheduled run cannot fire against a
    # workspace that no longer exists.
    for sch in db.list_schedules(wid):
        _sched().remove_schedule(sch["id"])
    db.delete_workspace(wid)
    shutil.rmtree(_worker().evidence_dir(wid), ignore_errors=True)
    flash("workspace '%s' deleted" % ws["name"], "ok")
    return redirect(url_for("ui.dashboard"))


@ui.route("/workspaces/<int:wid>/export/<fmt>")
@login_required
def export_workspace(wid, fmt):
    ws = _workspace_or_abort(wid)
    findings = db.list_findings_for_export(wid, request.args.get("dismissed") == "1")
    latest = db.latest_evidence_map(f["id"] for f in findings)
    for f in findings:
        f["evidence"] = latest.get(f["id"])
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", ws["name"])
    if fmt == "csv":
        body, mime, ext = intel.export_csv(findings), "text/csv", "csv"
    elif fmt == "json":
        body, mime, ext = intel.export_json(ws, findings), "application/json", "json"
    elif fmt == "defectdojo":
        body, mime, ext = intel.export_defectdojo(ws, findings), "application/json", "defectdojo.json"
    else:
        abort(404)
    resp = make_response(body)
    resp.headers["Content-Type"] = "%s; charset=utf-8" % mime
    resp.headers["Content-Disposition"] = 'attachment; filename="darkweb-%s.%s"' % (safe, ext)
    return resp


@ui.route("/workspaces/<int:wid>/findings/bulk", methods=["POST"])
@login_required
def bulk_status(wid):
    _workspace_or_abort(wid)
    status = request.form.get("status", "")
    ids = [int(i) for i in request.form.getlist("ids") if i.isdigit()]
    if status not in ("new", "confirmed", "dismissed") or not ids:
        flash("select findings and an action", "error")
    else:
        changed = 0
        for fid in ids:
            finding = db.get_finding(fid)
            if finding and finding["workspace_id"] == wid:
                db.set_finding_status(fid, status)
                changed += 1
        if status == "dismissed":
            flash("%d findings dismissed and hidden; they stay out of the list and exports and "
                  "will not come back as new. See them under status: dismissed." % changed, "ok")
        else:
            flash("%d findings marked %s" % (changed, status), "ok")
    return redirect(request.form.get("next") or _ws_url(wid))


# findings and jobs

@ui.route("/findings/<int:fid>")
@login_required
def finding_detail(fid):
    finding = _finding_or_abort(fid)
    matches = db.list_matches_for_finding(fid)
    meta = {}
    if finding.get("meta_json"):
        try:
            meta = json.loads(finding["meta_json"])
        except ValueError:
            meta = {}
    evidence = db.list_evidence(fid)
    for ev in evidence:
        ev["presence"] = json.loads(ev["presence_json"]) if ev.get("presence_json") else []
    return render_template(
        "finding.html", f=finding, ws=db.get_workspace(finding["workspace_id"]),
        evidence=evidence,
        matches=matches, meta=meta,
        analyses=db.list_analyses_for_finding(fid),
        finding_sources=db.list_finding_sources(fid),
        actions=intel.actions_for(finding["category"], matches))


@ui.route("/findings/<int:fid>/page")
@login_required
def finding_page(fid):
    finding = _finding_or_abort(fid)
    try:
        html = _worker().snapshot_page(finding["url"], isolation="snap%d" % fid, finding=finding)
    except (FetchError, TorError) as exc:
        html = ("<!doctype html><meta charset=utf-8>"
                "<body style=\"font:14px sans-serif;color:#d7dde4;background:#0e1114;padding:2rem\">"
                "could not fetch this page: %s</body>" % escape(str(exc)))
    resp = make_response(html)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    # Sandbox the snapshot: opaque origin (no access to the console session),
    # nothing executes, and no external resource can load even if one survived
    # sanitization. Inline styles are allowed so layout renders.
    resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@ui.route("/findings/<int:fid>/status", methods=["POST"])
@login_required
def finding_status(fid):
    finding = _finding_or_abort(fid)
    status = request.form.get("status", "").strip()
    if status not in ("new", "confirmed", "dismissed"):
        flash("invalid status", "error")
    else:
        db.set_finding_status(fid, status)
        if status == "dismissed":
            flash("finding dismissed and hidden from the list; see it under status: dismissed",
                  "ok")
    nxt = request.form.get("next") or ""
    if status == "dismissed" and nxt.startswith(url_for("ui.finding_detail", fid=fid)):
        nxt = ""  # nothing left to look at on a dismissed finding's own page
    return redirect(nxt or _ws_url(finding["workspace_id"]))


@ui.route("/findings/<int:fid>/notes", methods=["POST"])
@login_required
def finding_notes(fid):
    _finding_or_abort(fid)
    db.set_finding_notes(fid, request.form.get("notes", "").strip()[:5000] or None)
    flash("notes saved", "ok")
    return redirect(url_for("ui.finding_detail", fid=fid))


@ui.route("/findings/<int:fid>/evidence", methods=["POST"])
@login_required
def capture_evidence(fid):
    _finding_or_abort(fid)
    _worker().submit_capture(fid, "manual by %s" % g.user["username"])
    flash("evidence capture queued; it appears here once the page has been fetched", "ok")
    return redirect(url_for("ui.finding_detail", fid=fid, _anchor="evidence"))


def _evidence_or_abort(eid):
    ev = db.get_evidence(eid)
    if ev is None or not ev.get("dir"):
        abort(404)
    if not auth.can_access_workspace(g.user, ev["workspace_id"]):
        abort(403)
    return ev


def _evidence_file(ev, name):
    path = os.path.realpath(os.path.join(ev["dir"], name))
    root = os.path.realpath(os.path.join(current_app.config["APP_CONFIG"].data_dir, "evidence"))
    if not path.startswith(root + os.sep) or not os.path.isfile(path):
        abort(404)
    return path


@ui.route("/evidence/<int:eid>/screenshot.png")
@login_required
def evidence_screenshot(eid):
    resp = send_file(_evidence_file(_evidence_or_abort(eid), "screenshot.png"), mimetype="image/png")
    resp.headers["Cache-Control"] = "no-store"
    return resp


@ui.route("/evidence/<int:eid>/snapshot")
@login_required
def evidence_snapshot(eid):
    with open(_evidence_file(_evidence_or_abort(eid), "snapshot.html"), encoding="utf-8",
              errors="replace") as fh:
        resp = make_response(fh.read())
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@ui.route("/evidence/<int:eid>/<kind>")
@login_required
def evidence_download(eid, kind):
    names = {"text": "page.txt", "raw": "raw.html.txt", "meta": "evidence.json"}
    if kind not in names:
        abort(404)
    ev = _evidence_or_abort(eid)
    resp = send_file(_evidence_file(ev, names[kind]), mimetype="text/plain", as_attachment=True,
                     download_name="finding%d-evidence%d-%s" % (ev["finding_id"], eid, names[kind]))
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@ui.route("/findings/<int:fid>/rescore", methods=["POST"])
@login_required
def finding_rescore(fid):
    _finding_or_abort(fid)
    intel.recompute(fid)
    flash("finding re-scored", "ok")
    return redirect(url_for("ui.finding_detail", fid=fid))


@ui.route("/findings/<int:fid>/analyze", methods=["POST"])
@login_required
def analyze_finding(fid):
    finding = _finding_or_abort(fid)
    analysis_id = _worker().submit_analysis(fid, finding["workspace_id"], finding["url"], g.user["id"])
    return redirect(url_for("ui.analysis_report", aid=analysis_id))


@ui.route("/analyses/<int:aid>")
@login_required
def analysis_report(aid):
    analysis = db.get_analysis(aid)
    if analysis is None:
        abort(404)
    if not auth.can_access_workspace(g.user, analysis["workspace_id"]):
        abort(403)
    finding = db.get_finding(analysis["finding_id"])
    stats = json.loads(analysis["stats_json"]) if analysis["stats_json"] else {}
    pages = db.list_analysis_pages(aid) if analysis["status"] == "completed" else []
    onion_links, seen = [], set()
    for page in pages:
        page["links"] = json.loads(page["links_json"]) if page["links_json"] else []
        for link in page["links"]:
            if link.get("is_onion") and link["url"] not in seen:
                seen.add(link["url"])
                onion_links.append(link["url"])
    return render_template("report.html", analysis=analysis, finding=finding,
                           pages=pages, stats=stats, onion_links=onion_links)


@ui.route("/jobs/<int:jid>")
@login_required
def job_detail(jid):
    job = db.get_job(jid)
    if job is None:
        abort(404)
    if not auth.can_access_workspace(g.user, job["workspace_id"]):
        abort(403)
    stats = json.loads(job["stats_json"]) if job["stats_json"] else {}
    adhoc = json.loads(job["adhoc_json"]) if job.get("adhoc_json") else None
    results = db.list_job_findings(jid)
    return render_template("job.html", job=job, stats=stats, adhoc=adhoc, results=results,
                           ws=db.get_workspace(job["workspace_id"]),
                           subset=json.loads(job["source_subset"]) if job["source_subset"] else None)


# admin users

@ui.route("/admin/users")
@admin_required
def admin_users():
    users = db.list_users()
    workspaces = db.list_workspaces()
    membership = {u["id"]: [w["id"] for w in db.list_workspaces_for_user(u["id"])] for u in users}
    return render_template("users.html", users=users, workspaces=workspaces, membership=membership)


@ui.route("/admin/users", methods=["POST"])
@admin_required
def create_user():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "operator").strip()
    if not username or not password:
        flash("username and password required", "error")
        return redirect(url_for("ui.admin_users"))
    if role not in ("admin", "operator"):
        flash("invalid role", "error")
        return redirect(url_for("ui.admin_users"))
    if db.get_user_by_username(username):
        flash("user already exists", "error")
        return redirect(url_for("ui.admin_users"))
    db.create_user(username, auth.hash_password(password), role)
    flash("user created", "ok")
    return redirect(url_for("ui.admin_users"))


@ui.route("/admin/users/<int:uid>/toggle", methods=["POST"])
@admin_required
def toggle_user(uid):
    user = db.get_user(uid)
    if user is None:
        abort(404)
    db.set_user_active(uid, not user["active"])
    return redirect(url_for("ui.admin_users"))


@ui.route("/admin/users/<int:uid>/workspaces", methods=["POST"])
@admin_required
def assign_workspaces(uid):
    user = db.get_user(uid)
    if user is None:
        abort(404)
    selected = set(request.form.getlist("workspaces"))
    current = set(str(w["id"]) for w in db.list_workspaces_for_user(uid))
    for wid in selected - current:
        db.add_membership(uid, int(wid))
    for wid in current - selected:
        db.remove_membership(uid, int(wid))
    flash("memberships updated", "ok")
    return redirect(url_for("ui.admin_users"))


# admin sources

def _plugin_fields(cls):
    return [dict(f) for f in getattr(cls, "config_fields", [])]


@ui.route("/admin/sources")
@admin_required
def admin_sources():
    rows = db.list_sources()
    for row in rows:
        cls = source_registry.plugin_for(row)
        cfg = source_registry.load_json(row["config_json"])
        secrets = source_registry.load_json(row.get("auth_blob"))
        row["plugin"] = cls.name if cls else "?"
        row["label"] = cfg.get("label") or (cls.label if cls else row["name"])
        row["description"] = cls.description if cls else "no plugin installed for this row"
        row["builtin"] = bool(cls and cls.builtin and cls.name == row["name"])
        row["cfg"] = cfg
        row["fields"] = _plugin_fields(cls) if cls else []
        row["secret_set"] = {k: bool(v) for k, v in secrets.items()}
        row["probe"] = source_registry.load_json(row.get("last_probe_json"))
        inst = source_registry.build(row)
        row["effective_url"] = inst.probe_url if inst else ""
        row["uses_tor"] = inst.uses_tor if inst else True
    rows.sort(key=lambda r: (not r["enabled"], r["kind"], r["name"]))
    creatable = [cls for cls in PLUGINS.values() if cls.instantiable]
    probing = any(r["probe"].get("status") in ("queued", "running") for r in rows)
    return render_template("sources.html", sources=rows, creatable=creatable, probing=probing)


@ui.route("/admin/sources/new", methods=["POST"])
@admin_required
def create_source():
    name = request.form.get("name", "").strip().lower()
    plugin = request.form.get("plugin", "").strip()
    cls = PLUGINS.get(plugin)
    if cls is None or not cls.instantiable:
        flash("choose a source type", "error")
    elif not NAME_RE.match(name):
        flash("name must be 2-32 chars: lowercase letters, digits, - or _", "error")
    elif db.get_source_by_name(name) or name in PLUGINS:
        flash("a source with that name already exists", "error")
    else:
        label = request.form.get("label", "").strip() or name
        db.create_source(name, cls.kind, False, {"plugin": plugin, "label": label})
        flash("source %s created disabled -- configure it, probe it, then enable it" % name, "ok")
        return redirect(url_for("ui.admin_sources", _anchor="src-" + name))
    return redirect(url_for("ui.admin_sources"))


@ui.route("/admin/sources/<int:sid>/toggle", methods=["POST"])
@admin_required
def toggle_source(sid):
    source = db.get_source(sid)
    if source is None:
        abort(404)
    db.set_source_enabled(sid, not source["enabled"])
    return redirect(url_for("ui.admin_sources", _anchor="src-" + source["name"]))


@ui.route("/admin/sources/<int:sid>/delete", methods=["POST"])
@admin_required
def delete_source(sid):
    source = db.get_source(sid)
    if source is None:
        abort(404)
    cls = source_registry.plugin_for(source)
    if cls is not None and cls.builtin and cls.name == source["name"]:
        flash("built-in sources can be disabled but not deleted", "error")
    else:
        db.delete_source(sid)
        flash("source %s deleted" % source["name"], "ok")
    return redirect(url_for("ui.admin_sources"))


@ui.route("/admin/sources/<int:sid>/config", methods=["POST"])
@admin_required
def source_config(sid):
    source = db.get_source(sid)
    if source is None:
        abort(404)
    cls = source_registry.plugin_for(source)
    cfg = source_registry.load_json(source["config_json"])
    secrets = source_registry.load_json(source.get("auth_blob"))
    label = request.form.get("label", "").strip()
    if label:
        cfg["label"] = label
    for field in _plugin_fields(cls) if cls else []:
        key = field["name"]
        if field.get("secret"):
            # Secrets are write-only: blank keeps the stored value, "clear" removes it.
            if request.form.get("clear_" + key):
                secrets.pop(key, None)
            elif request.form.get(key, "").strip():
                secrets[key] = request.form.get(key, "").strip()
            continue
        if field["type"] == "bool":
            cfg[key] = bool(request.form.get(key))
            continue
        value = request.form.get(key, "")
        value = value.replace("\r\n", "\n").strip() if field["type"] == "textarea" else value.strip()
        if value:
            cfg[key] = value
        else:
            cfg.pop(key, None)
    for key in ("result_selector", "link_selector", "title_selector", "snippet_selector"):
        if cfg.get(key):
            try:
                from bs4 import BeautifulSoup
                BeautifulSoup("<p></p>", "lxml").select(cfg[key])
            except Exception as exc:
                flash("%s is not a valid CSS selector: %s" % (key, exc), "error")
                return redirect(url_for("ui.admin_sources", _anchor="src-" + source["name"]))
    for key in ("site_link_pattern", "follow_pattern"):
        if cfg.get(key):
            try:
                re.compile(cfg[key])
            except re.error as exc:
                flash("%s is not a valid regex: %s" % (key, exc), "error")
                return redirect(url_for("ui.admin_sources", _anchor="src-" + source["name"]))
    db.update_source_config(sid, cfg)
    db.update_source_secrets(sid, secrets)
    flash("source %s saved" % source["name"], "ok")
    return redirect(url_for("ui.admin_sources", _anchor="src-" + source["name"]))


@ui.route("/admin/sources/<int:sid>/probe", methods=["POST"])
@admin_required
def probe_source(sid):
    source = db.get_source(sid)
    if source is None:
        abort(404)
    term = request.form.get("term", "").strip() or "market"
    db.set_source_probe(sid, {"status": "queued", "term": term})
    _worker().submit_probe(sid, term)
    flash("probe of %s queued -- results appear on its card" % source["name"], "ok")
    return redirect(url_for("ui.admin_sources", _anchor="src-" + source["name"]))


# admin settings

def _validate_setting(spec, raw):
    kind = spec["type"]
    if kind == "int":
        try:
            number = int(raw)
        except (ValueError, TypeError):
            return False, None, "must be a whole number"
        if "min" in spec and number < spec["min"]:
            return False, None, "minimum is %d" % spec["min"]
        if "max" in spec and number > spec["max"]:
            return False, None, "maximum is %d" % spec["max"]
        return True, str(number), ""
    if kind == "bool":
        value = "true" if str(raw).strip().lower() in ("1", "true", "yes", "on") else "false"
        return True, value, ""
    if kind == "choice":
        value = str(raw).strip()
        if value not in spec["options"]:
            return False, None, "must be one of %s" % ", ".join(spec["options"])
        return True, value, ""
    text = str(raw).strip()
    if not text:
        if spec.get("allow_empty"):
            return True, "", ""
        return False, None, "cannot be empty"
    if spec.get("name") == "alert_webhook_url" and not text.lower().startswith(("https://", "http://")):
        return False, None, "must be an http(s) url"
    if len(text) > 500:
        return False, None, "too long"
    return True, text, ""


@ui.route("/admin/settings")
@admin_required
def admin_settings():
    cfg = config.Config()
    overrides = db.get_settings()
    rows = []
    for spec in config.SETTINGS:
        name = spec["name"]
        if name in overrides:
            source = "saved"
        elif spec["env"] in os.environ and os.environ[spec["env"]] != "":
            source = "env"
        else:
            source = "default"
        rows.append({
            "name": name,
            "label": spec["label"],
            "group": spec["group"],
            "type": spec["type"],
            "value": getattr(cfg, name),
            "source": source,
            "min": spec.get("min"),
            "max": spec.get("max"),
            "default": spec["default"],
            "options": spec.get("options"),
        })
    live = [r for r in rows if r["group"] == "live"]
    restart = [r for r in rows if r["group"] == "restart"]
    return render_template("settings.html", live=live, restart=restart)


@ui.route("/admin/settings", methods=["POST"])
@admin_required
def save_settings():
    errors = []
    for spec in config.SETTINGS:
        name = spec["name"]
        if request.form.get("reset_" + name):
            db.delete_setting(name)
            continue
        if name not in request.form:
            continue
        ok, value, msg = _validate_setting(spec, request.form.get(name, ""))
        if not ok:
            errors.append("%s %s" % (spec["label"], msg))
            continue
        db.set_setting(name, value)
    if errors:
        for message in errors:
            flash(message, "error")
    else:
        flash("settings saved, live values apply to the next job", "ok")
    return redirect(url_for("ui.admin_settings"))
