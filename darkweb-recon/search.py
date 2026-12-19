#!/usr/bin/env python3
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
# Purpose: Ephemeral manual darkweb search CLI. Queries every enabled source (or
#          a named subset) in parallel over Tor for one or more terms, merges
#          results across sources, scores and classifies them with the console's
#          intel rules, and prints them strongest first or as JSON. Nothing is
#          persisted.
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

"""Ephemeral manual search across every enabled source, nothing persisted.

Runs one or more terms against the sources enabled on the console (or a named
subset, or every configured source with --all) in parallel, matches the results
against the terms themselves, scores and classifies each hit with the same intel
rules the console uses, and prints them strongest first or as JSON. Attaches to
the console's running Tor when it is up, otherwise launches its own.
"""

from __future__ import annotations

import os
import sys

_venv_base = os.environ.get("VA_PT_VENV") or os.path.join(
    os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
    "va-pt", "venvs")
_venv_dir = os.path.join(_venv_base, "darkweb-recon")
_venv_python = os.path.join(_venv_dir, "bin", "python")
if os.path.exists(_venv_python) and os.path.abspath(sys.prefix) != os.path.abspath(_venv_dir):
    os.execv(_venv_python, [_venv_python] + sys.argv)

import json
import argparse
import logging
from concurrent.futures import ThreadPoolExecutor

import intel
import matching
from config import Config
from fetch import TorFetcher, FetchError
from torctl import TorError
from engine_probe import build_engines, acquire_tor


def build_parser():
    p = argparse.ArgumentParser(description="Manual darkweb search over Tor (not persisted)")
    p.add_argument("-t", "--term", required=True, action="append", help="search term, repeatable")
    p.add_argument("--type", default="literal", choices=matching.TERM_TYPES,
                   help="term type used for query quoting and matching (default literal)")
    p.add_argument("-s", "--source", action="append",
                   help="source name to query, repeatable; default every enabled source")
    p.add_argument("--all", action="store_true", help="include disabled sources too")
    p.add_argument("-e", "--engagement", default="manual", help="tag used for circuit isolation")
    p.add_argument("-l", "--limit", type=int, default=50, help="max results per term per source")
    p.add_argument("-p", "--parallel", type=int, default=5, help="sources queried at once")
    p.add_argument("--tor-mode", choices=("auto", "attach", "launch"), default="auto")
    p.add_argument("--json", action="store_true", help="emit json output")
    p.add_argument("--quiet", action="store_true", help="suppress tor bootstrap logs")
    return p


def run(args):
    config = Config()
    if args.quiet:
        config.tor_verbose = False
    logging.basicConfig(level=logging.WARNING if args.quiet else logging.INFO,
                        format="%(levelname)s %(name)s %(message)s")
    engines = build_engines(config, include_disabled=args.all or bool(args.source))
    if args.source:
        missing = [s for s in args.source if s not in engines]
        if missing:
            raise SystemExit("unknown source(s): %s (known: %s)" % (", ".join(missing), ", ".join(engines)))
        engines = {k: v for k, v in engines.items() if k in args.source}
    engines = {k: v for k, v in engines.items() if v.kind == "search"}
    if not engines:
        raise SystemExit("no search sources selected")

    terms = [dict(matching.adhoc_term(t, args.type), id=i) for i, t in enumerate(args.term)]
    matchers = matching.build_matchers(terms, config)
    tor = None
    if any(e.uses_tor for e in engines.values()):
        tor = acquire_tor(config, args.tor_mode)
    fetcher = TorFetcher(tor, config)

    def one(name, src, term):
        try:
            hits = src.search(matching.query_for_term(term), fetcher,
                              isolation="%s-%s" % (args.engagement, name), limit=args.limit)
            return name, term["term"], hits, None
        except (FetchError, TorError) as exc:
            return name, term["term"], [], str(exc)

    try:
        with ThreadPoolExecutor(max_workers=max(1, args.parallel)) as pool:
            results = list(pool.map(lambda job: one(*job),
                                    [(n, s, t) for n, s in engines.items() for t in terms]))
    finally:
        if tor is not None:
            tor.stop()

    merged, errors = {}, []
    for name, term, hits, err in results:
        if err:
            errors.append({"source": name, "term": term, "error": err})
        for hit in hits:
            row = merged.setdefault(hit.url, {"url": hit.url, "title": hit.title,
                                              "snippet": hit.snippet, "sources": set(),
                                              "terms": set(), "hint": hit.category_hint})
            row["sources"].add(name)
            row["terms"].add(term)
    out = []
    for row in merged.values():
        found = matching.scan_text("%s %s" % (row["title"], row["snippet"]), matchers)
        matches = [{"term_type": m["term_type"], "term_value": terms[m["term_id"]]["term"]}
                   for m in found]
        category = intel.classify(row["title"], row["snippet"], "", row["hint"])
        score = intel.score(matches, category, len(row["sources"]))
        out.append({"url": row["url"], "title": row["title"], "snippet": row["snippet"],
                    "sources": sorted(row["sources"]), "terms": sorted(row["terms"]),
                    "matched": sorted({m["value"] for m in found}), "category": category,
                    "score": score, "severity": intel.severity_for(score)})
    out.sort(key=lambda r: (-r["score"], r["url"]))
    emit(out, errors, args.json)


def emit(rows, errors, as_json):
    if as_json:
        print(json.dumps({"results": rows, "errors": errors}, indent=2))
        return
    for r in rows:
        print("\n[%s %3d] %s  (%s)" % (r["severity"].upper(), r["score"], r["title"] or "(no title)",
                                       r["category"]))
        print("    %s" % r["url"])
        print("    via %s%s" % (", ".join(r["sources"]),
                                "  matched: " + ", ".join(r["matched"]) if r["matched"] else ""))
        if r["snippet"]:
            print("    %s" % r["snippet"][:200])
    print("\n%d unique results" % len(rows))
    for e in errors:
        print("  error %s / %s: %s" % (e["source"], e["term"], e["error"]))


def main():
    try:
        run(build_parser().parse_args())
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
