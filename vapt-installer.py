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
# Purpose: This script provides an automated installation and management system
#          for a vulnerability assessment and penetration testing
#          toolkit. It installs and configures security tools across multiple
#          categories including exploitation, web testing, network scanning,
#          mobile security, cloud security, and Active Directory testing, and
#          removes the tools, exclusive dependencies, and data of any category
#          the operator deselects.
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
"""Menu-driven installer, updater, and remover for the VAPT toolkit.

Tool categories are declared once in tool_categories() and drive all three passes.
/vapt/.install_manifest.json records which categories this host carries. Unchecking an
installed category in the package menu removes it: plan_removal() works out what goes,
the operator confirms the printed plan, and remove_categories() executes it.

Removal is deliberately biased toward leaving things behind. A dependency goes only when
nothing else on the host is found to need it: no installed package depends on or
recommends it, no remaining tool imports, links, or lists it, and it is not part of the
base install. Data the removed tools wrote, engagement data included, goes with them.
"""

import os
import subprocess
import sys
import re
import glob
import json
import datetime
import shlex
import time
import shutil
import gzip
import fnmatch
import importlib
import importlib.metadata

LOG_PATH = "/vapt/install_failures.log"
MANIFEST_PATH = "/vapt/.install_manifest.json"

# The Ruby the toolkit builds under rbenv and pins Metasploit to. Metasploit's own
# .ruby-version moves ahead of whatever rbenv has installed, which breaks every Ruby
# entry point until the new one is compiled, so the toolkit picks the version and
# writes it into the framework tree. Bump this one line when the framework needs a
# newer Ruby, then run Update Toolsets (or the installer): both compile the new Ruby,
# re-pin the framework tree, and re-bundle its gems.
RUBY_VERSION = "3.4.13"

FAILED_PACKAGES = []

# Waits before the second, third, and fourth clone attempts.
CLONE_RETRY_WAITS = (5, 15, 30)

def log_failure(command, result):
    """Append a failed command, its exit code, and its output to the failure log."""
    with open(LOG_PATH, 'a') as f:
        f.write(f"\n{'=' * 70}\n")
        f.write(f"{datetime.datetime.now().isoformat()}\n")
        f.write(f"COMMAND: {command}\n")
        f.write(f"EXIT CODE: {result.returncode}\n")
        if result.stdout.strip():
            f.write(f"--- STDOUT ---\n{result.stdout}\n")
        if result.stderr.strip():
            f.write(f"--- STDERR ---\n{result.stderr}\n")

def run_command(command):
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        log_failure(command, result)
        return False
    return True

def clone_is_complete(path):
    """True if `path` is a finished git checkout. A clone cut off mid-download has no
    resolvable HEAD; one cut off mid-checkout has no index, which git writes last. A tree
    git merely refuses to read over file ownership is not evidence of a bad clone."""
    if not os.path.isdir(f"{path}/.git"):
        return False
    result = subprocess.run(["git", "-C", path, "rev-parse", "--verify", "HEAD^{commit}"],
                            capture_output=True, text=True, env={**os.environ, "LC_ALL": "C"})
    if result.returncode != 0:
        return "ownership" in result.stderr or "unsafe repository" in result.stderr
    return os.path.exists(f"{path}/.git/index")

def git_clone(url, path, full_history=False):
    """Clone `url` to `path`, retrying dropped connections. Git cannot resume a clone, so
    each attempt starts from an empty directory. Shallow by default: the toolkit runs the
    current code, `git pull` works the same on a shallow clone, and a fraction of the
    download is a fraction of the exposure to a dropped connection. Records its own
    failure for the end-of-run summary and returns False if every attempt fails."""
    depth = "" if full_history else "--depth 1 "
    # A stalled transfer is aborted after 60s so it can be retried; a missing or private
    # repo fails outright instead of stopping the run at a username prompt.
    command = ("GIT_TERMINAL_PROMPT=0 git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 "
               f"clone {depth}{shlex.quote(url)} {shlex.quote(path)}")
    attempts = len(CLONE_RETRY_WAITS) + 1
    for attempt in range(1, attempts + 1):
        result = subprocess.run(command, shell=True, capture_output=True, text=True,
                                env={**os.environ, "LC_ALL": "C"})
        if result.returncode == 0:
            return True
        log_failure(f"{command}  (attempt {attempt} of {attempts})", result)
        shutil.rmtree(path, ignore_errors=True)
        if re.search(r"could not read Username|Authentication failed|not found|"
                     r"Permission denied|No space left", result.stderr):
            break    # retrying will not change the answer
        if attempt < attempts:
            wait = CLONE_RETRY_WAITS[attempt - 1]
            print(f"  clone of {os.path.basename(path)} failed, retrying in {wait}s "
                  f"({attempt + 1} of {attempts})...")
            time.sleep(wait)
    print(f"  WARNING: clone failed for {path} (see {LOG_PATH})")
    FAILED_PACKAGES.append(f"git: {os.path.basename(path)}")
    return False

def ensure_clone(url, path, full_history=False):
    """Make sure `path` holds a complete clone of `url`. Returns "present" if it already
    did, "cloned" if it was fetched now, or None on failure. An existing directory that is
    not a complete checkout is replaced; if it holds any files they are moved aside, never
    deleted, and moved back if the new clone fails."""
    aside = None
    if os.path.lexists(path):
        if clone_is_complete(path):
            return "present"
        print(f"{path} is not a complete git checkout, re-cloning.")
        if os.path.isdir(path) and not os.path.islink(path) and set(os.listdir(path)) <= {".git"}:
            shutil.rmtree(path, ignore_errors=True)
        else:
            aside = f"{path}.incomplete-{datetime.datetime.now():%Y%m%d-%H%M%S}"
            try:
                os.rename(path, aside)
            except OSError as e:
                print(f"  WARNING: could not move {path} aside ({e}); leaving it as is.")
                FAILED_PACKAGES.append(f"git: {os.path.basename(path)} (incomplete checkout)")
                return None
    if git_clone(url, path, full_history):
        if aside:
            print(f"  Previous contents kept in {aside}; delete it if you don't need it.")
        return "cloned"
    if aside:
        os.rename(aside, path)
    return None

def pip_flags():
    marked = (glob.glob("/usr/lib/python3.*/EXTERNALLY-MANAGED")
              or glob.glob("/usr/lib/python3/EXTERNALLY-MANAGED"))
    if marked:
        help_out = subprocess.run("pip3 install --help", shell=True,
                                  capture_output=True, text=True).stdout
        if "--break-system-packages" in help_out:
            return " --break-system-packages"
    return ""

# Computed once at import and refreshed after apt installs pip in the base step.
PIP = "pip3 install" + pip_flags()

def install_one(kind, install_cmd, name):
    print(f"  [{kind}] {name} ...", end=" ", flush=True)
    if run_command(install_cmd):
        print("ok")
        return True
    print("FAILED")
    FAILED_PACKAGES.append(f"{kind}: {name}")
    return False

def apt_install(packages):
    for pkg in packages:
        install_one("apt", f"sudo DEBIAN_FRONTEND=noninteractive apt-get install -y {pkg}", pkg)

def pip_install(packages):
    """Install pip packages one at a time, continuing past any failure."""
    for pkg in packages:
        # Quoted: an unquoted "ldap3>=2.9.1" under shell=True is a redirect, so pip
        # installs bare "ldap3" (a no-op when any ldap3 exists) and stdout lands in a
        # file named "=2.9.1" in the cwd.
        install_one("pip", f"{PIP} {shlex.quote(pkg)}", pkg)

def print_failure_summary():
    """Print a consolidated list of everything that failed to install."""
    if FAILED_PACKAGES:
        print("\n" + "=" * 60)
        print(f"{len(FAILED_PACKAGES)} item(s) failed to install:")
        for item in FAILED_PACKAGES:
            print(f"  - {item}")
        print(f"Full errors: {LOG_PATH}")
        print("=" * 60)
    else:
        print("\nAll attempted packages installed successfully.")

# ---------------------------------------------------------------------------
# Install manifest: persistent record of which tool categories are installed on
# THIS host, so `update_toolsets()` only touches what was actually installed. A
# WSL host that skipped the wireless category must not try to git-pull or rebuild
# wireless tools that were never cloned. Shape: {"categories": [<slug>, ...],
# "updated": "<iso8601>"}. Writes union into the existing set so re-running the
# installer with a different subset adds categories rather than replacing them.
# ---------------------------------------------------------------------------

def read_manifest():
    """Return the set of installed category slugs, or None if no manifest exists.
    None is meaningful: it marks a pre-manifest install, which update_toolsets()
    treats as 'update everything' for backward compatibility."""
    if not os.path.exists(MANIFEST_PATH):
        return None
    try:
        with open(MANIFEST_PATH) as f:
            data = json.load(f)
        # No "categories" key: only provenance has been written so far (an interrupted
        # first run), so the host is still un-tracked.
        return set(data["categories"]) if "categories" in data else None
    except (json.JSONDecodeError, OSError) as e:
        print(f"  WARNING: manifest at {MANIFEST_PATH} is unreadable ({e}); "
              "treating host as un-tracked (update will cover all categories).")
        return None

def _load_manifest():
    """Raw manifest dict, or {} when absent or unreadable."""
    try:
        with open(MANIFEST_PATH) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}

def _save_manifest(data):
    """Persist the manifest dict. Returns False (with a warning) if it can't be written."""
    data["updated"] = datetime.datetime.now().isoformat()
    try:
        with open(MANIFEST_PATH, "w") as f:
            json.dump(data, f, indent=2)
        return True
    except OSError as e:
        print(f"  WARNING: could not write manifest to {MANIFEST_PATH} ({e}). "
              "Update runs will fall back to covering all categories.")
        return False

def write_manifest(categories):
    """Union `categories` into the manifest and persist it. Never shrinks the tracked
    set - only manifest_forget() does that, after a category has been removed."""
    data = _load_manifest()
    data["categories"] = sorted((read_manifest() or set()) | set(categories))
    if _save_manifest(data):
        print(f"Install manifest updated: {', '.join(data['categories'])}")

def record_provenance(slug, apt, pip):
    """Remember which apt and pip packages appeared on the host while `slug` was being
    installed. This is what lets a later removal tell the category's own dependencies
    apart from packages that were already there. A no-op when nothing was added."""
    if not (apt or pip):
        return
    data = _load_manifest()
    for key, names in (("apt", apt), ("pip", pip)):
        store = data.setdefault(key, {})
        store[slug] = sorted(set(store.get(slug, [])) | set(names))
    _save_manifest(data)

def manifest_forget(slugs):
    """Drop removed categories and their provenance records from the manifest."""
    data = _load_manifest()
    data["categories"] = sorted(set(data.get("categories", [])) - set(slugs))
    for key in ("apt", "pip"):
        for slug in slugs:
            data.get(key, {}).pop(slug, None)
    _save_manifest(data)

def git_pull_changed(path):
    result = subprocess.run(f"cd {path} && git pull", shell=True,
                            capture_output=True, text=True)
    if result.returncode != 0:
        log_failure(f"cd {path} && git pull", result)
        return False
    low = result.stdout.lower()
    # git wording varies by version: "Already up to date." / "up-to-date."
    return "already up to date" not in low and "already up-to-date" not in low

def filter_uninstalled_apt(packages):
    """Return only the apt packages not already installed (status 'installed')."""
    result = subprocess.run(
        "dpkg-query -W -f='${Package} ${Status}\n'",
        shell=True, capture_output=True, text=True
    )
    installed = set()
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3] == "installed":
            installed.add(parts[0])
    return [pkg for pkg in packages if pkg not in installed]

def _pep503(name):
    """PEP 503 normalized project name: case-folded, runs of -_. collapsed to '-'."""
    return re.sub(r"[-_.]+", "-", name).lower()

def _ver_tuple(version):
    """Leading numeric release segment of a version string as an int tuple
    ('2.9.1' -> (2, 9, 1), '3.0.0rc1' -> (3, 0, 0)). Empty tuple if none."""
    m = re.match(r"\d+(?:\.\d+)*", version.strip())
    return tuple(int(p) for p in m.group(0).split(".")) if m else ()

def filter_uninstalled_pip(packages):
    """Return the pip requirements not already satisfied. A bare name is satisfied by
    any installed version (PEP 503 normalized). A 'name>=X.Y' floor is satisfied only
    when the installed copy meets it, so a pinned floor upgrades a stale copy once and
    is skipped afterward instead of re-running pip every pass. Any other specifier is
    passed through for pip to decide. When the same project is installed in more than
    one site dir, the first on sys.path wins - the copy that actually imports."""
    import importlib.metadata
    installed = {}
    for dist in importlib.metadata.distributions():
        name = dist.metadata["Name"]
        if name:
            installed.setdefault(_pep503(name), dist.version)
    missing = []
    for req in packages:
        m = re.fullmatch(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:>=\s*([0-9][0-9.]*))?\s*", req)
        if not m:
            missing.append(req)
            continue
        have = installed.get(_pep503(m.group(1)))
        if have is None or (m.group(2) and _ver_tuple(have) < _ver_tuple(m.group(2))):
            missing.append(req)
    return missing

def filter_uninstalled_cpan(modules):
    """Return only the Perl modules that don't already load."""
    missing = []
    for module in modules:
        result = subprocess.run(
            f"perl -M{module} -e 1",
            shell=True, capture_output=True, text=True
        )
        if result.returncode != 0:
            missing.append(module)
    return missing

def pipx_installed():
    """Return the PEP 503 normalized names of every package pipx manages (venv name
    and main package name both, so 'bloodyAD' vs 'bloodyad' and git/path installs like
    NetExec and pacu all match). Empty set if pipx is absent or unreadable, which makes
    callers install everything - the safe direction."""
    res = subprocess.run("pipx list --json", shell=True, capture_output=True, text=True)
    if res.returncode == 0:
        try:
            names = set()
            for venv, meta in json.loads(res.stdout).get("venvs", {}).items():
                names.add(_pep503(venv))
                pkg = (meta.get("metadata", {}).get("main_package", {}) or {}).get("package")
                if pkg:
                    names.add(_pep503(pkg))
            return names
        except (json.JSONDecodeError, AttributeError):
            pass
    # Older pipx without --json: plain listing carries "package <name> <ver>" lines.
    res = subprocess.run("pipx list", shell=True, capture_output=True, text=True)
    return {_pep503(n) for n in re.findall(r"^\s*package (\S+)", res.stdout, re.M)}

def pipx_install(packages, force=False):
    """Install only the pipx packages pipx does not already manage, fail-soft. Present
    ones are skipped outright; `pipx upgrade-all` on the update pass keeps them current.
    force=True applies only to packages actually being installed here, where it lets the
    new venv claim console scripts over a stale pip-installed copy in ~/.local/bin."""
    have = pipx_installed()
    missing = [p for p in packages if _pep503(p) not in have]
    flag = " --force" if force else ""
    for pkg in missing:
        install_one("pipx", f"pipx install{flag} {pkg}", pkg)

def display_logo():
    RED = "\033[91m"
    RESET = "\033[0m"
    SPLIT_COL = 49  # column dividing "RED" (left, red) from "CELL" (right, default fg) in the wordmark

    logo_ascii = """
                                 #                              #
                               ###              #*#              ##
                              ##**            #***##             *##
                              ###*         ##*#*** #*##         #*###
                             ######     ### ##**** ####*##     ### *#
                             ##*####   * #####**** #########  ########
                             ####### # # #####**** ########### ###*###
                             **### ##### #####**** ############### ##
                             ######*#*########**** #########*#*####*#
                              ###*###**#######**** ########*** ####*#
                               ######**#######**** ######*#*#*###*##
                                #####*#* *####**** #########**#####
                                ###*#####**###**** #####*#########
                                  ####*#*#**##**** # ###########*
                                   ##*##***##*#*** ####*##*###*
                                      ###*####**####*##*#####
                                         #***###**####**#
                                            ## #### ##
                                               #*##
                                                #*
                                                #*#
        #########     ###########  #########          ###### *****##### #****#    ******
          ###   ####    ###    ###   ###    ###    #*#    ##  #**#   #*   **#      ***
          ###    ###    ###     ##   ###     ###  ##*      #  *#**    #   **#      #**
          ###    ###    ###  ##      ###     #### **#         **** ##     ***      #**
          #########     #######      ###     #### **#         #**####     **#      ***
          ###    ####   ###   #   #  ###     #### **#       # #*** ##  #  **#   #  #**    #
          ###    ####   ###      ##  ###     ###   #*      ## #***    ##  **#   *  #**    #
          ###     ### # ###   #####  ###   ###      ##    #*# #**#  #*#* #**###**  #*# *#*#



                      Vulnerability Assessment and Penetration Testing Toolkit
    """

    for line in logo_ascii.split("\n"):
        if not line.strip():
            print(line)
        elif "Vulnerability" in line:
            # subtitle: default foreground, readable on any background
            print(line)
        elif (len(line) - len(line.lstrip())) < 15:
            # wordmark line: RED red, CELL in default foreground
            print(f"{RED}{line[:SPLIT_COL]}{RESET}{line[SPLIT_COL:]}{RESET}")
        else:
            # emblem (winged shield)
            print(f"{RED}{line}{RESET}")

def check_directory_structure():
    base_path = "/vapt"
    directories = [
        base_path, f"{base_path}/temp", f"{base_path}/wireless", f"{base_path}/exploits",
        f"{base_path}/web", f"{base_path}/intel", f"{base_path}/scanners", f"{base_path}/misc",
        f"{base_path}/passwords", f"{base_path}/fuzzers", f"{base_path}/audit",
        f"{base_path}/mobile", f"{base_path}/cloud", f"{base_path}/network",
        f"{base_path}/ad_windows"
    ]

    # Create the base directory if it does not exist
    if not os.path.exists(base_path):
        print("Creating base directory at /vapt")
        run_command(f"sudo mkdir {base_path}")
        run_command(f"sudo chown -R $USER {base_path} && sudo chgrp -R $USER {base_path}")

    # Check and create subdirectories if they don't exist
    for directory in directories:
        if not os.path.exists(directory):
            print(f"Creating directory: {directory}")
            run_command(f"mkdir -p {directory}")

    # Clone va-pt repository if not already cloned
    va_pt_path = f"{base_path}/misc/va-pt"
    if not os.path.exists(va_pt_path):
        print("Cloning va-pt repository...")
        git_clone("https://github.com/sec0ps/va-pt.git", va_pt_path, full_history=True)

    print("Directory structure is ready.")

def cleanup_old_directories():
    """Automatically remove old directories from previous installations"""
    old_powershell_dir = "/vapt/powershell"
    old_findshares_dir = "/vapt/scanners/FindUncommonShares"
    old_grecon_dir = "/vapt/intel/GRecon"
    old_arachni_dir = "/vapt/web/arachni"

    if os.path.exists(old_powershell_dir):
        print("Cleaning up old powershell directory...")
        # Automatically move any existing tools to the new location
        if os.path.exists(f"{old_powershell_dir}/PowerSploit"):
            run_command(f"mv {old_powershell_dir}/PowerSploit /vapt/ad_windows/")
        if os.path.exists(f"{old_powershell_dir}/ps1encode"):
            run_command(f"mv {old_powershell_dir}/ps1encode /vapt/ad_windows/")
        if os.path.exists(f"{old_powershell_dir}/Invoke-TheHash"):
            run_command(f"mv {old_powershell_dir}/Invoke-TheHash /vapt/ad_windows/")
        if os.path.exists(f"{old_powershell_dir}/PowerShdll"):
            run_command(f"mv {old_powershell_dir}/PowerShdll /vapt/ad_windows/")

        run_command(f"rm -rf {old_powershell_dir}")
        print("Old powershell directory cleaned up successfully.")

    if os.path.exists(old_findshares_dir):
        print("Cleaning up old FindUncommonShares directory...")
        run_command(f"rm -rf {old_findshares_dir}")
        print("Old FindUncommonShares directory removed. Will be reinstalled as pyFindUncommonShares.")

    if os.path.exists(old_grecon_dir):
        print("Cleaning up old GRecon directory...")
        run_command(f"rm -rf {old_grecon_dir}")
        print("Old GRecon directory removed.")

    if os.path.exists(old_arachni_dir):
        print("Cleaning up deprecated Arachni directory...")
        run_command(f"rm -rf {old_arachni_dir}")
        print("Old Arachni directory removed.")

    old_responder_dir = "/vapt/exploits/Responder"
    if os.path.exists(old_responder_dir):
        print("Cleaning up old Responder directory...")
        run_command(f"rm -rf {old_responder_dir}")
        print("Old Responder directory removed. Replaced by Responder-NG.")

def _artifact_present(ready):
    """True if `ready` exists: an absolute or ~ path, or a command name on PATH."""
    if ready.startswith(("/", "~")):
        return os.path.exists(os.path.expanduser(ready))
    return shutil.which(ready) is not None

def check_and_install(repo_url, install_dir, setup_commands=None, ready=None):
    """Clone a tool and run its setup commands. `ready` names the artifact that proves the
    tool is usable (see _artifact_present). With it, setup also runs on an existing clone
    whose artifact is missing, stops at the first failing command, and is reported as a
    failure if the artifact does not appear. Without it, setup runs on a new clone only."""
    if not os.path.exists(install_dir):
        print(f"Installing {os.path.basename(install_dir)}")
    state = ensure_clone(repo_url, install_dir)
    if state is None:
        return
    if state == "present":
        if not ready or _artifact_present(ready):
            return
        print(f"Building {os.path.basename(install_dir)} (cloned earlier, never built)")

    for command in setup_commands or []:
        if not run_command(f"cd {install_dir} && {command}") and ready:
            break
    if ready and not _artifact_present(ready):
        print(f"  WARNING: {os.path.basename(install_dir)} did not build (see {LOG_PATH})")
        FAILED_PACKAGES.append(f"build: {os.path.basename(install_dir)}")

GO = "/usr/local/go/bin/go"

def _go_install(target, output, env=""):
    """Shell command: build a Go package in the current tree, install it to /usr/local/bin."""
    return (f"CGO_ENABLED=0 {env}{GO} build -trimpath -ldflags '-s -w' -o {output} {target} && "
            f"sudo install -m 755 {output} /usr/local/bin/{output}")

def _wrapper(name, command):
    """Shell command: put a launcher for `command` in /usr/local/bin/<name>, for tools that
    have to run from their own directory or interpreter."""
    script = f'#!/bin/sh\nexec {command} "$@"\n'
    return (f"printf %s {shlex.quote(script)} | sudo tee /usr/local/bin/{name} >/dev/null && "
            f"sudo chmod 755 /usr/local/bin/{name}")

def fetch_release(url, dest):
    """Download a release asset to `dest`, retrying, replacing the old copy only once the
    new one is complete. HTTP errors count as failures instead of being saved as a file."""
    part = f"{dest}.part"
    if (run_command(f"curl -fsSL --retry 4 --retry-all-errors --connect-timeout 20 "
                    f"-o {shlex.quote(part)} {shlex.quote(url)}")
            and os.path.getsize(part) > 0):
        os.replace(part, dest)
        return True
    if os.path.exists(part):
        os.remove(part)
    return False

def release_versions(repo_url, limit=3):
    """Newest final release versions of a repo from its tags, without the API rate limit.
    More than one, because a tag can exist before its assets are uploaded."""
    out = subprocess.run(["git", "ls-remote", "--tags", "--refs", repo_url],
                         capture_output=True, text=True,
                         env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}).stdout
    found = set(re.findall(r"refs/tags/v(\d+(?:\.\d+)+)$", out, re.M))
    return sorted(found, key=_ver_tuple, reverse=True)[:limit]

def _install_versioned(name, repo_url, base, unpack):
    """Install or refresh a tool shipped as a versioned release asset under `base`.
    `unpack(version)` fetches one version and returns True once it is in place. The
    installed version is kept in <base>/.version so an unchanged release is skipped."""
    stamp = f"{base}/.version"
    current = open(stamp).read().strip() if os.path.exists(stamp) else ""
    versions = release_versions(repo_url)
    if current and (not versions or current == versions[0]):
        return
    os.makedirs(base, exist_ok=True)
    for version in versions:
        if version == current:
            return
        print(f"Installing {name} {version}")
        if unpack(version):
            with open(stamp, "w") as f:
                f.write(version)
            return
    print(f"  WARNING: {name} was not installed (see {LOG_PATH})")
    FAILED_PACKAGES.append(f"release: {name}")

def install_jadx():
    """jadx (DEX to Java decompiler, CLI and GUI) from the official release zip."""
    base = "/vapt/mobile/jadx"
    url = "https://github.com/skylot/jadx"

    def unpack(version):
        archive = f"/tmp/jadx-{version}.zip"
        if not fetch_release(f"{url}/releases/download/v{version}/jadx-{version}.zip", archive):
            return False
        ok = (run_command(f"rm -rf {base}/bin {base}/lib && 7z x -y -o{base} {archive}")
              and run_command(f"chmod 755 {base}/bin/jadx {base}/bin/jadx-gui")
              and run_command(_wrapper("jadx", f"{base}/bin/jadx"))
              and run_command(_wrapper("jadx-gui", f"{base}/bin/jadx-gui")))
        os.remove(archive)
        return ok

    _install_versioned("jadx", url, base, unpack)

def install_apktool():
    """Apktool from the official release jar; the Ubuntu package is years behind."""
    base = "/vapt/mobile/apktool"
    url = "https://github.com/iBotPeaches/Apktool"

    def unpack(version):
        return (fetch_release(f"{url}/releases/download/v{version}/apktool_{version}.jar",
                              f"{base}/apktool.jar")
                and run_command(_wrapper("apktool", f"java -jar {base}/apktool.jar")))

    _install_versioned("apktool", url, base, unpack)

def install_adb():
    missing = filter_uninstalled_apt(["adb"])
    if missing:
        apt_install(missing)

PEASS_DIR = "/vapt/exploits/PEASS-ng"

def fetch_peass(refresh=False):
    """linPEAS / winPEAS release builds, staged for upload to targets. The repo itself holds
    only the pieces they are assembled from, so the published assets are what gets used."""
    os.makedirs(PEASS_DIR, exist_ok=True)
    base = "https://github.com/peass-ng/PEASS-ng/releases/latest/download"
    for name in ("linpeas.sh", "winPEASany.exe", "winPEASx64.exe", "winPEAS.bat"):
        dest = f"{PEASS_DIR}/{name}"
        if os.path.exists(dest) and not refresh:
            continue
        print(f"Fetching {name}")
        if not fetch_release(f"{base}/{name}", dest):
            print(f"  WARNING: could not download {name} (see {LOG_PATH})")
            FAILED_PACKAGES.append(f"release: {name}")
    if os.path.exists(f"{PEASS_DIR}/linpeas.sh"):
        os.chmod(f"{PEASS_DIR}/linpeas.sh", 0o755)

def update_peass():
    fetch_peass(refresh=True)

THEHARVESTER_REPO = "git+https://github.com/laramies/theHarvester"

def install_theharvester():
    """theHarvester needs a newer Python than any supported Ubuntu ships (3.14 as of late
    2026). uv installs it in its own environment with a matching private interpreter, so
    the system Python is untouched. Lands in ~/.local/bin, where quick_recon.py looks."""
    if _artifact_present("~/.local/bin/theHarvester"):
        return
    pipx_install(["uv"])
    install_one("uv", f"~/.local/bin/uv tool install --python 3.14 {THEHARVESTER_REPO}",
                "theHarvester")

def update_theharvester():
    if not _artifact_present("~/.local/bin/theHarvester"):
        install_theharvester()
        return
    print("Updating theHarvester")
    run_command("~/.local/bin/uv tool upgrade theHarvester")

def install_entra_tools():
    """ROADtools: roadrecon (Entra ID collection and exploration), roadtx (token handling)."""
    pipx_install(["roadrecon", "roadtx"])

def install_testssl_deps():
    """hexdump and dig. In the base set too; repeated here for hosts whose base step ran
    before testssl.sh was added."""
    apt_install(filter_uninstalled_apt(["bsdextrautils", "bind9-dnsutils"]))

def install_opencl_runtime():
    """hashcat needs an OpenCL, CUDA, or HIP runtime. Install the CPU runtime only when
    the host has no OpenCL driver at all, so a GPU vendor's driver is never touched."""
    if not glob.glob("/etc/OpenCL/vendors/*.icd"):
        apt_install(filter_uninstalled_apt(["ocl-icd-libopencl1", "pocl-opencl-icd"]))

def install_bloodhound_ce():
    """Prepare the host for BloodHound Community Edition, which runs as containers managed
    by SpecterOps' bloodhound-cli (built from the category's clone_tools). The CLI needs
    Compose v2; Ubuntu's docker-compose is the retired v1. The containers themselves are
    not started here: that pulls several images and opens a console, which is the
    operator's call, and Docker is off at boot by default on toolkit hosts."""
    if subprocess.run("docker compose version", shell=True, capture_output=True).returncode != 0:
        apt_install(filter_uninstalled_apt(["docker-compose-v2"]))
    if not os.path.exists(os.path.expanduser("~/.config/bloodhound/docker-compose.yml")):
        print("  BloodHound CE: run 'sudo systemctl start docker && bloodhound-cli install' "
              "to pull the containers and get the admin password.")

def fix_searchsploit_rc():
    """Repoint the exploitdb .searchsploit_rc at the real clone path and drop the Papers block. Idempotent."""
    rc_path = "/vapt/exploits/exploitdb/.searchsploit_rc"
    if not os.path.exists(rc_path):
        return

    with open(rc_path) as f:
        lines = f.readlines()

    corrected = []
    skipping_papers = False
    changed = False
    for line in lines:
        if line.strip() == "##-- Papers":
            skipping_papers = True
            changed = True
            continue
        if skipping_papers:
            if line.strip() == 'package_array+=("exploitdb-papers")':
                skipping_papers = False
            continue
        if line.rstrip("\n") == 'path_array+=("/opt/exploitdb")':
            corrected.append('path_array+=("/vapt/exploits/exploitdb")\n')
            changed = True
            continue
        corrected.append(line)

    if changed:
        with open(rc_path, "w") as f:
            f.writelines(corrected)
        print("Corrected searchsploit rc paths.")

def install_go():
    go_bin = "/usr/local/go/bin/go"
    min_major, min_minor = 1, 24

    if os.path.exists(go_bin):
        out = subprocess.run(f"{go_bin} version", shell=True,
                             capture_output=True, text=True).stdout
        m = re.search(r"go(\d+)\.(\d+)", out)
        if m and (int(m.group(1)), int(m.group(2))) >= (min_major, min_minor):
            return

    # Ask go.dev for the current stable, fall back to a known-good pin
    ver_out = subprocess.run("curl -sL https://go.dev/VERSION?m=text",
                             shell=True, capture_output=True, text=True).stdout.split()
    version = ver_out[0] if ver_out and ver_out[0].startswith("go") else "go1.26.5"
    tarball = f"{version}.linux-amd64.tar.gz"

    print(f"Installing Go toolchain {version} to /usr/local/go...")
    run_command(f"curl -sL -o /tmp/{tarball} https://go.dev/dl/{tarball}")
    run_command("sudo rm -rf /usr/local/go")
    run_command(f"sudo tar -C /usr/local -xzf /tmp/{tarball}")
    run_command(f"rm -f /tmp/{tarball}")

    check = subprocess.run(f"{go_bin} version", shell=True,
                           capture_output=True, text=True)
    if check.returncode == 0:
        print(f"Go installed: {check.stdout.strip()}")
    else:
        print(f"  WARNING: Go did not verify after install (see {LOG_PATH}). "
              "Go-based tool builds will fail until this is resolved.")
        FAILED_PACKAGES.append("go: toolchain")

def install_wordlist_files():
    """Install the Weakpass dictionary for password cracking."""
    weakpass_file = "/vapt/passwords/weakpass_3a"
    if not os.path.exists(weakpass_file):
        user_confirmation = input("The Weakpass dictionary file is 30GB in size. Do you want to continue with the installation? (yes/no): ").strip().lower()
        if user_confirmation == 'yes':
            print("Downloading the Weakpass dictionary...")
            run_command("cd /vapt/passwords && wget https://download.weakpass.com/wordlists/1948/weakpass_3a.7z")
            run_command("cd /vapt/passwords && 7z e weakpass_3a.7z")
            print("Weakpass dictionary installation complete.")
        else:
            print("Installation of Weakpass dictionary aborted. Returning to main menu.")
            return
    else:
        print("Weakpass dictionary already installed, skipping.")

def install_ruby():
    ruby_check = subprocess.run("ruby -v", shell=True, capture_output=True, text=True)
    if ruby_check.returncode == 0 and RUBY_VERSION in ruby_check.stdout:
        return True

    rbenv_root = os.path.expanduser("~/.rbenv")
    rbenv_bin = f"{rbenv_root}/bin/rbenv"
    ruby_build_dir = f"{rbenv_root}/plugins/ruby-build"

    # rbenv itself
    if not os.path.exists(rbenv_bin):
        print("Installing rbenv...")
        git_clone("https://github.com/rbenv/rbenv.git", rbenv_root)
        for line in ['export PATH="$HOME/.rbenv/bin:$PATH"', 'eval "$(rbenv init - bash)"']:
            run_command(f"grep -qxF '{line}' ~/.bashrc || echo '{line}' >> ~/.bashrc")

    # ruby-build plugin: clone if missing, always update definitions
    if not os.path.exists(ruby_build_dir):
        print("Installing ruby-build plugin...")
        git_clone("https://github.com/rbenv/ruby-build.git", ruby_build_dir)
    else:
        print("Updating ruby-build definitions...")
        run_command(f"cd {ruby_build_dir} && git pull")

    # Make rbenv and its shims usable for the rest of THIS process
    os.environ["RBENV_ROOT"] = rbenv_root
    os.environ["PATH"] = f"{rbenv_root}/bin:{rbenv_root}/shims:{os.environ.get('PATH', '')}"

    # Confirm the definition exists before a multi-minute compile
    if not os.path.exists(f"{ruby_build_dir}/share/ruby-build/{RUBY_VERSION}"):
        print(f"  ERROR: ruby-build has no {RUBY_VERSION} definition even after "
              f"update. Confirm the ruby-build git pull succeeded (see {LOG_PATH}).")
        FAILED_PACKAGES.append(f"ruby: {RUBY_VERSION} (no ruby-build definition)")
        return False

    print(f"Installing Ruby {RUBY_VERSION} (compiles from source, several "
          "minutes)...")
    if not run_command(f"{rbenv_bin} install -s {RUBY_VERSION}"):
        print(f"  ERROR: rbenv install {RUBY_VERSION} failed. Usual causes: stale "
              f"ruby-build definitions or a missing compile header (see {LOG_PATH}).")
        FAILED_PACKAGES.append(f"ruby: {RUBY_VERSION} (rbenv install failed)")
        return False

    run_command(f"{rbenv_bin} global {RUBY_VERSION}")
    run_command(f"{rbenv_bin} rehash")

    verify = subprocess.run(f"{rbenv_root}/shims/ruby -v",
                            shell=True, capture_output=True, text=True)
    if RUBY_VERSION in verify.stdout:
        print(f"Ruby {RUBY_VERSION} installed and active.")
        return True
    print(f"  WARNING: install ran but active ruby is: {verify.stdout.strip()} "
          "(shims or PATH issue). Run: source ~/.bashrc")
    FAILED_PACKAGES.append(f"ruby: {RUBY_VERSION} (verify failed)")
    return False


def install_firefox_headless():
    """Install a real .deb Firefox from Mozilla's APT repo (not the Ubuntu snap
    shim, which cannot be driven headless by ZAP's Selenium) plus a matching
    geckodriver on PATH. ZAP's AJAX spider needs both."""
    real = subprocess.run(
        "readlink -f \"$(command -v firefox)\" 2>/dev/null", shell=True,
        capture_output=True, text=True).stdout.strip()
    have_deb = bool(real) and "/snap" not in real and os.path.exists(
        "/etc/apt/sources.list.d/mozilla.list")

    changed = False
    if not have_deb:
        print("Installing headless Firefox (.deb from packages.mozilla.org)")
        changed = True
        run_command("sudo snap remove firefox")          # no-op if not a snap
        run_command("sudo apt-get purge -y firefox")     # transitional package
        run_command("sudo install -d -m 0755 /etc/apt/keyrings")
        run_command(
            "wget -qO- https://packages.mozilla.org/apt/repo-signing-key.gpg "
            "| sudo tee /etc/apt/keyrings/packages.mozilla.org.asc >/dev/null")
        run_command(
            "echo 'deb [signed-by=/etc/apt/keyrings/packages.mozilla.org.asc] "
            "https://packages.mozilla.org/apt mozilla main' "
            "| sudo tee /etc/apt/sources.list.d/mozilla.list")
        run_command(
            "printf 'Package: *\\nPin: origin packages.mozilla.org\\n"
            "Pin-Priority: 1000\\n' | sudo tee /etc/apt/preferences.d/mozilla")
        run_command("sudo DEBIAN_FRONTEND=noninteractive apt-get update")
        run_command(
            "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y firefox")

    if subprocess.run("command -v geckodriver", shell=True,
                      capture_output=True).returncode != 0:
        print("Installing geckodriver")
        changed = True
        run_command(
            "cd /tmp && GV=$(curl -s "
            "https://api.github.com/repos/mozilla/geckodriver/releases/latest "
            "| grep -oP '\"tag_name\": \"\\K[^\"]+') && "
            "curl -sL -o geckodriver.tar.gz "
            "\"https://github.com/mozilla/geckodriver/releases/download/"
            "$GV/geckodriver-$GV-linux64.tar.gz\" && "
            "tar -xzf geckodriver.tar.gz && "
            "sudo install -m 0755 geckodriver /usr/local/bin/geckodriver && "
            "rm -f geckodriver geckodriver.tar.gz")

    if not changed:
        return
    ff = subprocess.run("firefox --version 2>/dev/null", shell=True,
                        capture_output=True, text=True).stdout.strip()
    gd = subprocess.run("geckodriver --version 2>/dev/null", shell=True,
                        capture_output=True, text=True).stdout.splitlines()
    print(f"  firefox:     {ff or 'NOT FOUND'}")
    print(f"  geckodriver: {gd[0] if gd else 'NOT FOUND'}")


def install_chrome_headless():
    """Install Chromium for katana's headless crawl, unless a Chrome or Chromium is
    already present. This is a separate browser from install_firefox_headless on
    purpose and neither replaces the other. ZAP's AJAX spider is driven by Selenium
    and needs Firefox plus geckodriver; katana drives a browser over the Chrome
    DevTools Protocol and cannot use Firefox at all.

    Without this, katana falls back to a static parse. That is not a degraded crawl
    of a javascript application, it is the shell page and nothing else, so a scan
    looks like it completed while covering none of the app."""
    # command -v is POSIX and takes one name, so dash silently ignores the rest.
    # Loop instead, or an existing Chrome goes undetected and this reinstalls.
    probe = ('for b in chromium chromium-browser google-chrome '
             'google-chrome-stable; do command -v "$b" && break; done')
    have = subprocess.run(probe, shell=True, capture_output=True,
                          text=True).stdout.strip()
    if have:
        return
    print("Installing Chromium (katana headless crawl)")

    # On 22.04+ the chromium and chromium-browser apt packages are snap shims, so
    # the snap is the real install either way. apt first for releases where it is
    # still a deb, snap as the fallback.
    run_command("sudo DEBIAN_FRONTEND=noninteractive apt-get install -y chromium "
                "2>/dev/null || "
                "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "
                "chromium-browser 2>/dev/null || "
                "sudo snap install chromium")

    found = subprocess.run(probe, shell=True, capture_output=True,
                           text=True).stdout.strip()
    if found:
        ver = subprocess.run(f"{found} --version 2>/dev/null", shell=True,
                             capture_output=True, text=True).stdout.strip()
        print(f"  chromium: {ver or found}")
    else:
        print("  chromium: NOT FOUND after install. katana will fall back to a "
              "static parse and javascript applications will not be crawled.")
        FAILED_PACKAGES.append("chromium: katana headless crawl")


def detect_ubuntu_codename():
    """Resolve the running Ubuntu release codename (e.g. 'jammy', 'noble') for
    selecting the matching third-party repo. Tries, in order: VERSION_CODENAME
    from /etc/os-release, `lsb_release -cs`, then a VERSION_ID fallback map for
    minimal images carrying neither. Returns '' if it cannot be determined."""
    # 1. /etc/os-release - present on all modern Ubuntu, including minimal/container
    codename = subprocess.run(
        ". /etc/os-release 2>/dev/null && echo $VERSION_CODENAME", shell=True,
        capture_output=True, text=True).stdout.strip()
    if codename:
        return codename

    # 2. lsb_release - not always installed on stripped images
    codename = subprocess.run(
        "lsb_release -cs 2>/dev/null", shell=True,
        capture_output=True, text=True).stdout.strip()
    if codename:
        return codename

    # 3. Last resort: map VERSION_ID -> codename
    version_id = subprocess.run(
        ". /etc/os-release 2>/dev/null && echo $VERSION_ID", shell=True,
        capture_output=True, text=True).stdout.strip()
    return {"20.04": "focal", "22.04": "jammy", "24.04": "noble"}.get(version_id, "")


# Minimum Python for the newest pipx tools (NetExec requires >=3.11). On 22.04 the
# system python3 is 3.10, so these tools need a co-installed newer interpreter - NOT
# a change to the system default, which would break apt/netplan/ufw built against 3.10.
MIN_PIPX_PY = (3, 11)

def _py_version(binary):
    """Return (major, minor) for a python binary, or None if it won't run."""
    out = subprocess.run(
        f"{binary} -c 'import sys; print(f\"{{sys.version_info.major}}.{{sys.version_info.minor}}\")'",
        shell=True, capture_output=True, text=True)
    if out.returncode != 0:
        return None
    m = re.match(r"(\d+)\.(\d+)", out.stdout.strip())
    return (int(m.group(1)), int(m.group(2))) if m else None

def ensure_modern_python():
    """Resolve an interpreter that meets MIN_PIPX_PY for pipx tools that require it.
    Prefers the system python3 when it is already new enough; otherwise co-installs
    python3.11 from the deadsnakes PPA (leaving the system default untouched). Returns
    the interpreter name/path to hand pipx via --python, or '' if none is available."""
    def _ensure_dev(dev_pkg):
        """Install the interpreter's dev headers if missing. NetExec's netifaces (and
        other C extensions) compile against Python.h; without the matching -dev package
        the wheel build fails. Idempotent - filter_uninstalled_apt skips it if present."""
        if filter_uninstalled_apt([dev_pkg]):
            install_one("apt",
                        f"sudo DEBIAN_FRONTEND=noninteractive apt-get install -y {dev_pkg}",
                        dev_pkg)

    sys_ver = _py_version("python3")
    if sys_ver and sys_ver >= MIN_PIPX_PY:
        _ensure_dev("python3-dev")
        return "python3"

    # Already co-installed from a previous run? Still make sure its -dev headers exist
    # (an earlier run may have installed the interpreter without them).
    want = f"python{MIN_PIPX_PY[0]}.{MIN_PIPX_PY[1]}"
    if subprocess.run(f"command -v {want}", shell=True,
                      capture_output=True).returncode == 0:
        _ensure_dev(f"{want}-dev")
        return want

    print(f"System python3 is {sys_ver[0]}.{sys_ver[1] if sys_ver else '?'}; "
          f"installing {want} alongside it (system default unchanged).")
    # deadsnakes carries current Python builds for LTS releases; add it, then install
    # the interpreter, its venv module, AND its dev headers. The headers ({want}-dev)
    # are required: NetExec pulls C-extension deps (netifaces) that compile against
    # Python.h, and without the matching 3.11 headers the wheel build fails. No
    # update-alternatives, no symlink swap - the system default stays put.
    run_command("sudo add-apt-repository -y ppa:deadsnakes/ppa")
    run_command("sudo DEBIAN_FRONTEND=noninteractive apt-get update")
    if not run_command(
            f"sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "
            f"{want} {want}-venv {want}-dev"):
        print(f"  WARNING: could not install {want} (+ venv/dev). Tools requiring "
              f">= {MIN_PIPX_PY[0]}.{MIN_PIPX_PY[1]} (e.g. NetExec) will not install.")
        FAILED_PACKAGES.append(f"apt: {want} (needed for NetExec and other modern pipx tools)")
        return ""

    if subprocess.run(f"command -v {want}", shell=True,
                      capture_output=True).returncode == 0:
        print(f"  {want}: installed.")
        return want
    return ""


def install_kismet():
    """Install Kismet from the official kismetwireless.net apt repo, matched to
    the running Ubuntu release. Ubuntu ships no kismet package. Kismet builds
    per-codename packages (jammy != noble) against each release's libs, so the
    repo suite MUST match the OS or dependencies break. Installed suid-root
    non-interactively; NOT started. Idempotent on the kismet binary."""
    if subprocess.run("command -v kismet", shell=True,
                      capture_output=True).returncode == 0:
        return

    # Resolve the running release locally and install the repo that matches this host
    codename = detect_ubuntu_codename()
    supported = {"jammy", "noble"}  # kismet release-channel coverage for current Ubuntu
    if codename not in supported:
        print(f"  WARNING: no Kismet release repo for Ubuntu '{codename or 'unknown'}'. "
              "Skipping (check kismetwireless.net/packages for coverage).")
        FAILED_PACKAGES.append(f"apt: kismet (no repo for {codename or 'unknown'})")
        return

    print(f"Installing Kismet (official {codename} repo)")
    run_command("sudo install -d -m 0755 /etc/apt/keyrings")
    # Kismet's release key is armored; signed-by reads the .asc directly (as with Mozilla's)
    run_command(
        "wget -qO- https://www.kismetwireless.net/repos/kismet-release.gpg.key "
        "| sudo tee /etc/apt/keyrings/kismet-archive-keyring.asc >/dev/null")
    run_command(
        f"echo 'deb [signed-by=/etc/apt/keyrings/kismet-archive-keyring.asc] "
        f"https://www.kismetwireless.net/repos/apt/release/{codename} {codename} main' "
        "| sudo tee /etc/apt/sources.list.d/kismet.list >/dev/null")

    # Preseed the suid-root debconf prompt so the install never blocks for input
    run_command(
        "echo 'kismet-core kismet-core/install-setuid boolean true' "
        "| sudo debconf-set-selections")

    run_command("sudo DEBIAN_FRONTEND=noninteractive apt-get update")
    if not run_command(
            "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y kismet"):
        FAILED_PACKAGES.append("apt: kismet")
        return

    # Group membership is required to run kismet unprivileged; installed, not started
    run_command("sudo usermod -aG kismet $USER")

    ver = subprocess.run("kismet --version 2>/dev/null", shell=True,
                         capture_output=True, text=True).stdout.strip()
    print(f"  kismet: {ver or 'installed (version query returned nothing)'}")


def update_kismet():
    """Update Kismet from its apt repo; install it first if absent. install_kismet()
    already added the codename-matched repo, so this just refreshes and upgrades."""
    if subprocess.run("command -v kismet", shell=True,
                      capture_output=True).returncode != 0:
        # not present yet - run the full repo-add + install path
        install_kismet()
        return

    print("Updating Kismet")
    run_command("sudo DEBIAN_FRONTEND=noninteractive apt-get update")
    run_command(
        "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade kismet")

    ver = subprocess.run("kismet --version 2>/dev/null", shell=True,
                         capture_output=True, text=True).stdout.strip()
    print(f"  kismet: {ver or 'version query returned nothing'}")


# Services the base install pulls in that default to start-on-boot but are only
# needed on demand during an engagement. Each maps to the systemd unit(s) that
# actually ship. openssh-server is deliberately absent: disabling its boot-start
# can lock the operator out of a remote box. The firewall (ufw) is managed
# separately and left alone here.
MANAGED_SERVICES = {
    "apache2":    ["apache2"],
    "postgresql": ["postgresql"],
    "docker":     ["docker", "docker.socket"],
    "samba":      ["smbd", "nmbd"],
    "tftpd-hpa":  ["tftpd-hpa"],
    "gpsd":       ["gpsd", "gpsd.socket"],
}

def _unit_exists(unit):
    """True if systemd knows this unit (installed), regardless of run state."""
    out = subprocess.run(
        f"systemctl list-unit-files {unit}.service {unit} 2>/dev/null",
        shell=True, capture_output=True, text=True).stdout
    return unit in out

def _unit_is_enabled(unit):
    return subprocess.run(f"systemctl is-enabled {unit} 2>/dev/null",
                          shell=True, capture_output=True,
                          text=True).stdout.strip() == "enabled"

def manage_boot_services():
    """Stop and disable the on-demand services the toolkit installs, then prompt
    per service whether to re-enable boot-start. Default posture is disabled: these
    are engagement-time daemons, not things that should listen on every reboot. Only
    units that actually exist on this host are touched; ssh and ufw are never managed
    here. Idempotent - safe to re-run; a service already disabled just stays that way
    unless the operator opts to enable it."""
    print("\nReviewing boot-start for toolkit support services...")

    # Collect the (friendly_name, [present units]) actually installed on this host.
    present = []
    for name, units in MANAGED_SERVICES.items():
        live = [u for u in units if _unit_exists(u)]
        if live:
            present.append((name, live))

    if not present:
        print("None of the managed support services are installed; nothing to do.")
        return

    # Default action: stop + disable boot-start for each present unit.
    for name, units in present:
        for u in units:
            run_command(f"sudo systemctl disable {u} >/dev/null 2>&1")
            run_command(f"sudo systemctl stop {u} >/dev/null 2>&1")
    print(f"Disabled boot-start for: {', '.join(n for n, _ in present)}")

    # Per-service prompt to re-enable. Blank / anything but 'y' keeps it disabled.
    print("\nFor each service, enter 'y' to enable boot-start (and start it now), "
          "anything else to leave it disabled:")
    for name, units in present:
        ans = input(f"  Enable {name} on boot? (y/N): ").strip().lower()
        if ans == "y":
            for u in units:
                run_command(f"sudo systemctl enable {u} >/dev/null 2>&1")
                run_command(f"sudo systemctl start {u} >/dev/null 2>&1")
            print(f"    {name}: enabled and started.")
        else:
            print(f"    {name}: left disabled.")

    # Report final state so the operator has a clear record.
    print("\nSupport service boot-start summary:")
    for name, units in present:
        states = ", ".join(
            f"{u}={'enabled' if _unit_is_enabled(u) else 'disabled'}" for u in units)
        print(f"  {name}: {states}")


def configure_time_sync():
    """Ensure the clock is NTP-synced via systemd-timesyncd, the modern Ubuntu time
    source. Replaces the old one-shot `ntpdate`, which on 22.04+ is transitional and
    can drag in the full `ntp` (ntpd) server - and ntpd's postinst fails whenever
    timesyncd (or any other daemon) already holds UDP/123, breaking the whole apt run.
    timesyncd ships with systemd and is mutually exclusive with ntpd, so this never
    fights for the port. Idempotent."""
    print("Configuring time synchronization (systemd-timesyncd)...")

    # On minimal/container images timesyncd may be a split-out package; install only
    # if its unit is absent. On a normal desktop/server image it is already present.
    have_unit = subprocess.run(
        "systemctl list-unit-files systemd-timesyncd.service 2>/dev/null",
        shell=True, capture_output=True, text=True).stdout
    if "systemd-timesyncd" not in have_unit:
        install_one("apt",
                    "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y systemd-timesyncd",
                    "systemd-timesyncd")

    # Enable NTP (this is what activates timesyncd) and start it. timedatectl is the
    # supported control surface; it refuses if a conflicting daemon like ntpd is active,
    # so a clean host with no ntpd just works.
    run_command("sudo systemctl enable --now systemd-timesyncd >/dev/null 2>&1")
    run_command("sudo timedatectl set-ntp true")

    status = subprocess.run("timedatectl show -p NTP -p NTPSynchronized 2>/dev/null",
                            shell=True, capture_output=True, text=True).stdout.strip()
    print(f"  {status or 'timedatectl status unavailable'}")


def finalize_pipx_path():
    """Make pipx-installed console scripts (netexec/nxc, impacket, dnsrecon, etc.)
    reachable. `pipx ensurepath` adds ~/.local/bin to the login PATH by editing the
    shell rc, but that only affects FUTURE shells - this installer's own process and
    the operator's current shell won't see it until a re-login. So: run ensurepath to
    persist it, prepend ~/.local/bin to THIS process's PATH so any later step in the
    same run can find pipx tools, and tell the operator to open a new shell / source
    their rc. A running process cannot alter its parent shell, so `source ~/.bashrc`
    is an instruction to the operator, not something the installer can do for them."""
    run_command("pipx ensurepath")
    local_bin = os.path.expanduser("~/.local/bin")
    if os.path.isdir(local_bin) and local_bin not in os.environ.get("PATH", "").split(":"):
        # Not inherited from the operator's shell, so that shell can't see pipx tools yet.
        os.environ["PATH"] = f"{local_bin}:{os.environ['PATH']}"
        print(f"pipx tools are in {local_bin} (added to PATH for future shells).")
        print("  -> For your CURRENT shell, run:  source ~/.bashrc   (or open a new terminal)")


# Base apt set: everything NOT specific to radios. Wireless-only apt packages
# (radios, monitor-mode/AP, SDR, captive-portal) live in WIRELESS_APT and install
# with the 'wireless' category instead, so a WSL/no-radio host never pulls them.
# Dual-use packages that happen to be used by the wireless framework but also by
# other tooling (wget, iptables, network-manager, python3-bs4, ethtool, usbutils,
# tshark/tcpdump) stay in base.
# Category removal never touches anything listed here.
BASE_APT = [
    "vim", "subversion", "landscape-common", "ufw", "openssh-server", "net-tools",
    "plocate", "screen", "whois", "libtool-bin", "make", "gcc", "ncftp",
    "rar", "p7zip-full", "curl", "libpcap-dev", "libssl-dev", "hping3", "libssh-dev",
    "g++", "arp-scan", "ruby-bundler", "freerdp2-dev", "libsqlite3-dev",
    "nbtscan", "dsniff", "apache2", "secure-delete", "autoconf", "libpq-dev",
    "libmysqlclient-dev", "default-mysql-client", "libsvn-dev",
    "libsmbclient-dev", "libgcrypt20-dev",
    # gssapi (pulled by ldeep) builds from source: krb5-config comes from
    # libkrb5-dev, Python.h for the default pipx interpreter from python3-dev.
    "libkrb5-dev", "python3-dev",
    "libbson-dev", "libmongoc-dev", "python3-pip", "netsniff-ng", "httptunnel",
    "ptunnel-ng", "udptunnel", "pipx", "python3-venv", "ruby-dev", "webhttrack",
    "minicom", "openjdk-21-jre", "gnome-tweaks", "recordmydesktop",
    "postgresql", "hydra-gtk", "hydra", "wine-development",
    "libcurl4-openssl-dev", "smbclient", "nfs-common", "samba",
    "snmp", "libsnmp-dev", "libsnmp-perl", "snmp-mibs-downloader", "docker.io",
    "docker-compose", "httrack", "tshark", "git", "python-is-python3",
    "tig", "tftpd-hpa", "libimage-exiftool-perl", "wkhtmltopdf", "libffi-dev",
    "libyaml-dev", "libreadline-dev", "libncurses5-dev", "libgdbm-dev", "zlib1g-dev",
    "build-essential", "bison", "libedit-dev", "libxml2-utils", "automake", "libtool",
    "pkg-config", "ethtool", "shtool",
    "libpcre3-dev", "libhwloc-dev", "libcmocka-dev",
    # hexdump and dig: testssl.sh will not run without the first.
    "bsdextrautils", "bind9-dnsutils",
    "tcpdump", "usbutils", "python3-dnspython", "python3-aiofiles",
    "python3-watchdog", "python3-pandas", "ldap-utils",
    # dual-use (wireless framework + general): kept in base on purpose.
    "python3-bs4", "wget", "network-manager", "iptables"
]

# Base Python packages, installed to user-site. Never touched by category removal.
BASE_PIP = [
    "build", "dnspython", "kerberoast", "knowsmore", "sherlock-project",
    "wafw00f", "pypykatz", "zeep", "netaddr", "ujson", "aiomultiprocess", "censys",
    "shodan", "playwright", "uvloop", "easysnmp", "pysnmp", "tftpy", "aiohttp", "fierce", "aioquic",
    # ldap3 < 2.9 calls hmac.new() without an explicit digestmod in its NTLM path, which is
    # fatal on Python 3.10+ (TypeError: Missing required parameter 'digestmod') and breaks
    # EVERY NTLM LDAP bind done by a user-site tool here - certipy, knowsmore, kerberoast.
    # Pinning the floor forces a stale 2.6-era user-site ldap3 to be upgraded in place.
    # filter_uninstalled_pip() honors the ">=" floor: an ldap3 below 2.9.1 counts as missing
    # and is upgraded once; a satisfying copy is skipped like any other installed package.
    "ldap3>=2.9.1",
]

def install_base_dependencies():
    global PIP
    print("Performing system update and upgrade before installing package dependencies...")
    run_command("sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq -o Dpkg::Options::=--force-confold")

    missing_apt = filter_uninstalled_apt(BASE_APT)
    if missing_apt:
        print(f"Installing {len(missing_apt)} missing apt packages...")
        apt_install(missing_apt)

    # refresh PEP 668 flag detection now that pip may have just been installed/upgraded
    PIP = "pip3 install" + pip_flags()

    # Clock sync via systemd-timesyncd (replaces ntpdate, which could pull ntpd and
    # fail on the already-bound NTP port).
    configure_time_sync()

    run_command("sudo usermod -aG docker $USER")
    run_command("sudo snap install powershell --classic")

    # Kismet is a wireless tool; it installs with the 'wireless' category, not in
    # base deps - a WSL/no-radio host should never pull it just for base setup.

    print("Installing Python Packages and Dependencies")
    missing_pip = filter_uninstalled_pip(BASE_PIP)
    if missing_pip:
        print(f"Installing {len(missing_pip)} missing pip packages...")
        pip_install(missing_pip)

    pipx_install(["urh", "scoutsuite", "checkov", "dnsrecon"])

    # --force claims impacket's ~/.local/bin scripts cleanly over stale copies. Applied
    # only when impacket is actually being installed; an existing pipx venv already owns
    # those scripts and `pipx upgrade-all` on update keeps it current.
    pipx_install(["impacket"], force=True)

    # certipy-ad in its OWN isolated pipx venv, NOT pip into shared user-site. Shared user-site
    # is exactly how certipy came to import a stale ldap3 2.6 (the broken NTLM digestmod above)
    # while a good copy sat unused in another venv - the find/auth chain died on every LDAP bind.
    # An isolated venv resolves and pins its own current ldap3 + impacket and cannot be shadowed
    # by whatever else lands in user-site. --force claims the certipy console script on PATH over
    # any prior pip-installed copy. The user-site ldap3>=2.9.1 pin above still covers the other
    # NTLM tools (knowsmore, kerberoast) that DO live in user-site.
    pipx_install(["certipy-ad"], force=True)

    # AD attack tooling that does NTLM LDAP binds (bloodyAD, coercer, lsassy, DonPAPI,
    # dploot) or ships its own CLI (bloodhound-ce-python, ldeep, mitm6). Each lands in its
    # OWN isolated pipx venv for the SAME reason certipy-ad does above: a shared user-site
    # ldap3/impacket is exactly how certipy came to import a stale ldap3 and die on every
    # NTLM bind. An isolated venv resolves and pins its own current ldap3 + impacket and
    # cannot be shadowed by whatever else lands in user-site. `pipx upgrade-all` in
    # update_toolsets() keeps every one of these current on the update pass.
    #
    # NOTE: "bloodhound-ce" is the collector for BloodHound Community Edition (console
    # script bloodhound-ce-python). Its output does not import into the retired Legacy
    # server, and the Legacy collector's output does not import into CE.
    ad_pipx = [
        "bloodhound-ce", "ldeep", "mitm6", "bloodyAD",
        "coercer", "lsassy", "donpapi", "dploot",
    ]
    pipx_install(ad_pipx)

    # install managed Go toolchain, then point the environment at /usr/local/go
    install_go()

    go_lines = [
        'export GOROOT=/usr/local/go',
        'export GOPATH=$HOME/go',
        'export PATH=$PATH:/usr/local/go/bin',
        'export PATH=$PATH:$GOPATH/bin',
    ]
    for line in go_lines:
        run_command(f"grep -qxF '{line}' ~/.bashrc || echo '{line}' >> ~/.bashrc")

    # Make Go usable for the rest of this run regardless of .bashrc state
    os.environ['GOROOT'] = '/usr/local/go'
    os.environ.setdefault('GOPATH', os.path.expanduser('~/go'))
    go_paths = f"/usr/local/go/bin:{os.path.expanduser('~/go/bin')}"
    if go_paths not in os.environ.get('PATH', ''):
        os.environ['PATH'] = f"{go_paths}:{os.environ['PATH']}"

    # Install Rust (skip if already present)
    cargo_bin = os.path.expanduser("~/.cargo/bin/rustc")
    if not (os.path.exists(cargo_bin) or subprocess.run("command -v rustc", shell=True, capture_output=True, text=True).returncode == 0):
        print("Installing Rust...")
        if not run_command("curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"):
            FAILED_PACKAGES.append("rust: toolchain")

    # Make cargo usable for the rest of this run regardless of .bashrc state
    # (both install and skip paths) so Rust-built wheels like aardwolf/NetExec find rustc
    cargo_path = os.path.expanduser("~/.cargo/bin")
    if os.path.isdir(cargo_path) and cargo_path not in os.environ.get('PATH', ''):
        os.environ['PATH'] = f"{cargo_path}:{os.environ['PATH']}"

    # Install NetExec (skip if already present). NetExec requires Python >= 3.11,
    # which 22.04's system 3.10 does not meet - pin its venv to a modern interpreter
    # rather than the pipx default.
    if "netexec" not in pipx_installed():
        print("Installing NetExec...")
        py = ensure_modern_python()
        if py:
            install_one("pipx",
                        f"pipx install --python {py} git+https://github.com/Pennyw0rth/NetExec",
                        "netexec")
        else:
            print("  Skipping NetExec: no interpreter meeting its Python floor is available.")
            FAILED_PACKAGES.append("pipx: netexec (no Python >= 3.11 interpreter)")

    # All base-deps pipx installs are done; persist ~/.local/bin on PATH and make it
    # usable for the rest of this run.
    finalize_pipx_path()

    # Ruby via rbenv (self-contained and idempotent)
    install_ruby()

    if not os.path.isfile("/usr/local/bin/cpanm"):
        print("CPANminus not found. Installing CPANminus...")
        run_command("mkdir -p /vapt/temp")
        git_clone("https://github.com/miyagawa/cpanminus.git", "/vapt/temp/cpanminus")
        run_command("cd /vapt/temp/cpanminus/App-cpanminus && perl Makefile.PL")
        run_command("cd /vapt/temp/cpanminus/App-cpanminus && make")
        run_command("cd /vapt/temp/cpanminus/App-cpanminus && sudo make install")
        run_command("rm -rf /vapt/temp/cpanminus")
        print("CPANminus installation complete.")

    # Perl CPAN modules
    cpan_modules = [
        "Cisco::CopyConfig", "Net::Netmask", "XML::Writer",
        "String::Random", "Net::IP", "Net::DNS"
    ]
    missing_cpan = filter_uninstalled_cpan(cpan_modules)
    for module in missing_cpan:
        install_one("cpan", f"sudo cpanm {module}", module)

    install_bettercap()

    # Set up firewall rules (idempotent; --force avoids the interactive y/n prompt)
    ufw_status = subprocess.run("sudo ufw status", shell=True, capture_output=True, text=True)
    if not ("Status: active" in ufw_status.stdout and "22/tcp" in ufw_status.stdout):
        print("Configuring firewall rules...")
        run_command("sudo ufw default deny incoming")
        run_command("sudo ufw default allow outgoing")
        run_command("sudo ufw allow 22/tcp")
        run_command("sudo ufw --force enable")

    # Toolkit support services (apache2/postgresql/docker/samba/tftpd/gpsd) default
    # to start-on-boot; disable them and let the operator opt any back in.
    manage_boot_services()

    print("Base toolkit dependency install pass complete.")
    print_failure_summary()

def _toolkit_path_env():
    """Put rbenv shims, Go, and GOPATH bin on PATH for this process. rbenv shims
    first so Metasploit's bundle resolves the rbenv Ruby, not system Ruby. Shared
    by the install and update passes so both build against the same toolchain."""
    os.environ['GOROOT'] = '/usr/local/go'
    os.environ.setdefault('GOPATH', os.path.expanduser('~/go'))
    os.environ['PATH'] = (
        f"{os.path.expanduser('~/.rbenv/shims')}:"
        f"{os.path.expanduser('~/.rbenv/bin')}:"
        f"/usr/local/go/bin:{os.path.expanduser('~/go/bin')}:"
        f"{os.environ.get('PATH', '')}"
    )

MSF_DIR = "/vapt/exploits/metasploit-framework"

def _sync_metasploit_ruby():
    """Bring the framework tree in line with RUBY_VERSION: make sure that Ruby is built
    and active, write the pin into .ruby-version, and bundle the gems against it. Gems
    are vendored per Ruby ABI (vendor/bundle/ruby/<abi>), so a Ruby bump always needs a
    fresh bundle install; `bundle check` short-circuits when nothing moved. Shared by
    the install and update passes."""
    if not install_ruby():
        print(f"  Skipping Metasploit bundle: Ruby {RUBY_VERSION} is not active.")
        return

    # The pin is a deliberate local edit to a tracked file. update_metasploit() discards
    # it before pulling and this writes it back, so pulls never abort on it.
    pin = f"{MSF_DIR}/.ruby-version"
    current = ""
    if os.path.exists(pin):
        with open(pin) as f:
            current = f.read().strip()
    if current and _ver_tuple(current) > _ver_tuple(RUBY_VERSION):
        print(f"  NOTE: upstream Metasploit now pins Ruby {current}, newer than the "
              f"toolkit's {RUBY_VERSION}. If the bundle fails on a Ruby requirement, "
              "bump RUBY_VERSION and re-run.")
    if current != RUBY_VERSION:
        with open(pin, "w") as f:
            f.write(f"{RUBY_VERSION}\n")
        print(f"  Pinned Metasploit to Ruby {RUBY_VERSION}.")

    run_command(f"cd {MSF_DIR} && bundle config set --local path vendor/bundle")
    if subprocess.run(f"cd {MSF_DIR} && bundle check", shell=True,
                      capture_output=True).returncode == 0:
        return
    print(f"  Bundling Metasploit gems for Ruby {RUBY_VERSION} (several minutes)...")
    install_one("bundle", f"cd {MSF_DIR} && bundle install", "metasploit-framework gems")

def build_metasploit():
    """Metasploit Framework (vendored bundle install to avoid system gem path / sudo).
    An existing tree is re-synced rather than skipped, so re-running the install after a
    RUBY_VERSION bump repairs the pin and the bundle instead of leaving them stale."""
    if not os.path.exists(MSF_DIR):
        print("Installing Metasploit Framework")
    if not ensure_clone("https://github.com/rapid7/metasploit-framework.git", MSF_DIR):
        return
    _sync_metasploit_ruby()

def update_metasploit():
    """Pull Metasploit, then re-pin and re-bundle. A plain `git pull` aborts as soon as
    upstream touches .ruby-version, because the local pin is an uncommitted edit, and
    even a clean pull that moves Gemfile.lock leaves msfconsole dying on missing gems
    without a bundle install. Discard the pin, pull, then hand off to the shared sync."""
    if not os.path.exists(MSF_DIR):
        return
    print("Updating Metasploit Framework")
    run_command(f"cd {MSF_DIR} && git checkout -- .ruby-version")
    if not run_command(f"cd {MSF_DIR} && git pull"):
        print(f"  WARNING: Metasploit git pull failed (see {LOG_PATH}); "
              "re-syncing the existing tree.")
        FAILED_PACKAGES.append("git: metasploit-framework pull")
    _sync_metasploit_ruby()

def build_johntheripper():
    """JohnTheRipper (source build)."""
    jtr_dir = "/vapt/passwords/JohnTheRipper"
    if not os.path.exists(jtr_dir):
        print("Installing JohnTheRipper")
    if ensure_clone("https://github.com/magnumripper/JohnTheRipper.git", jtr_dir) != "cloned":
        return
    run_command("cd /vapt/passwords/JohnTheRipper/src && ./configure")
    run_command("cd /vapt/passwords/JohnTheRipper/src && make -s clean && make -sj4")
    run_command("cd /vapt/passwords/JohnTheRipper/src && make install")

# Wireless-only apt packages: radios/SDR (hackrf), 802.11 capture/attack
# (hcxtools, wifite, mdk4), monitor-mode/AP (hostapd, wpasupplicant, iw, rfkill),
# MAC spoofing (macchanger), aircrack-ng nl80211 build deps (libnl-3-dev,
# libnl-genl-3-dev), captive-portal DHCP/DNS (dnsmasq-base), and GPS (gpsd). These
# install with the 'wireless' category, never in base deps, so a no-radio host
# (WSL, VM without USB passthrough) skips them. Dual-use packages the wireless
# framework also touches (wget, iptables, network-manager, python3-bs4) stay in base.
WIRELESS_APT = [
    "wifite", "hackrf", "hcxtools", "macchanger", "rfkill", "hostapd",
    "wpasupplicant", "iw", "mdk4", "dnsmasq-base", "gpsd",
    "libnl-3-dev", "libnl-genl-3-dev",
]

def install_wireless_apt():
    """Install the radio-specific apt packages for the wireless category, fail-soft,
    skipping any already present. Runs before the wireless source-builds (aircrack-ng
    needs libnl-*-dev) and clones, so its deps are in place first."""
    missing = filter_uninstalled_apt(WIRELESS_APT)
    if not missing:
        return
    print(f"Installing {len(missing)} wireless apt packages...")
    apt_install(missing)

def build_aircrack():
    """Aircrack-ng (source build; tarball, not a git repo)."""
    aircrack_dir = "/vapt/wireless/aircrack-ng-1.7"
    if os.path.exists(aircrack_dir):
        return
    print("Installing Aircrack-ng")
    run_command("cd /vapt/wireless && wget https://download.aircrack-ng.org/aircrack-ng-1.7.tar.gz")
    run_command("cd /vapt/wireless && tar -zxvf aircrack-ng-1.7.tar.gz")
    run_command(f"cd {aircrack_dir} && autoreconf -i")
    run_command(f"cd {aircrack_dir} && ./configure --with-experimental")
    run_command(f"cd {aircrack_dir} && make")
    run_command(f"cd {aircrack_dir} && sudo make install")
    run_command("sudo ldconfig")
    run_command("cd /vapt/wireless && rm -rf aircrack-ng-1.7.tar.gz")

def build_zap():
    """OWASP ZAP (release tarball)."""
    zap_dir = "/vapt/web/zap"
    if os.path.exists(zap_dir):
        return
    print("Installing OWASP ZAP")
    run_command("cd /vapt/web && wget https://github.com/zaproxy/zaproxy/releases/download/v2.17.0/ZAP_2.17.0_Linux.tar.gz")
    run_command("cd /vapt/web && tar xvf ZAP_2.17.0_Linux.tar.gz")
    run_command("cd /vapt/web && rm -rf ZAP_2.17.0_Linux.tar.gz")
    run_command("cd /vapt/web && mv ZAP_2.17.0/ zap/")

def install_bettercap():
    """bettercap precompiled release binary; runs as root, so placed in /usr/local/bin.
    Idempotent: skips when the binary is already present so re-running the installer
    does not re-download it every time. Remove /usr/local/bin/bettercap to force a
    refresh to the latest release."""
    if os.path.exists("/usr/local/bin/bettercap"):
        return
    print("Installing bettercap")
    run_command("cd /tmp && curl -sL -o bettercap.zip https://github.com/bettercap/bettercap/releases/latest/download/bettercap_linux_amd64.zip")
    run_command("cd /tmp && 7z x bettercap.zip -y")
    run_command("cd /tmp && sudo install -m 755 bettercap /usr/local/bin/bettercap")
    run_command("cd /tmp && rm -f bettercap.zip bettercap bettercap_linux_amd64.sha256")

def tool_categories():
    """Single source of truth for tool categories, consumed by both the install
    and update passes so they can never drift. Built inside a function (not at
    module level) because the clone setup commands bake in {PIP}, which is only
    finalized after install_base_dependencies() runs its PEP 668 detection.

    Each category carries:
      label        - human name for menus and progress output
      clone_tools  - (repo_url, install_dir, setup_commands[, ready]) for check_and_install()
      builders     - callables run on install for source-builds / release binaries
      updaters     - optional; callables run on update only, for trees a plain git pull
                     would break (Metasploit: local .ruby-version pin + re-bundle)
      update_paths - git-pull dirs on update (the clone_tools dirs that are plain pulls)
      go_tools     - (name, path, build_cmd) compiled tools, Go or not, rebuilt on update
                     only when the pull changed
      post         - callables run after this category's install/update (kismet upgrade,
                     searchsploit-rc fix)
      remove       - what deselecting the category has to undo beyond deleting its
                     clone_tools trees. All keys optional:
                       trees      - builder-made directories under /vapt
                       make_uninstall - trees to run `sudo make uninstall` in first
                       files      - installed files outside /vapt ("~/" = operator home)
                       apt        - the category's own apt packages (globs allowed)
                       apt_history - regex for apt command lines run by a tool's own
                                    setup script; what those installed is a candidate
                       pip / pipx - the tools' own distributions
                       commands   - (path, label, command) run when path exists, for
                                    state that has its own uninstaller
                       groups     - system groups the category created
                       data       - per-user data dirs, removed for operator and root
                       stray      - names of captures/loot written to arbitrary working
                                    directories; found and offered separately
                       keep_note  - printed when something is intentionally left
    """
    PSPY_BUILD = (f"mkdir -p bin && CGO_ENABLED=0 GOARCH=amd64 {GO} build -ldflags '-s -w' -o bin/pspy64 . && "
                  f"CGO_ENABLED=0 GOARCH=386 {GO} build -ldflags '-s -w' -o bin/pspy32 .")
    TRIVY_BUILD = _go_install("./cmd/trivy", "trivy", "GOEXPERIMENT=jsonv2 ")
    # Agents first: the binary on PATH marks the tool as built, so it has to come last.
    LIGOLO_BUILD = ("mkdir -p agents && "
                    f"CGO_ENABLED=0 GOOS=linux {GO} build -trimpath -ldflags '-s -w' -o agents/agent-linux-amd64 ./cmd/agent && "
                    f"CGO_ENABLED=0 GOOS=windows {GO} build -trimpath -ldflags '-s -w' -o agents/agent-windows-amd64.exe ./cmd/agent && "
                    + _go_install("./cmd/proxy", "ligolo-proxy"))
    CHISEL_BUILD = ("mkdir -p agents && "
                    f"CGO_ENABLED=0 GOOS=linux {GO} build -trimpath -ldflags '-s -w' -o agents/chisel-linux-amd64 . && "
                    f"CGO_ENABLED=0 GOOS=windows {GO} build -trimpath -ldflags '-s -w' -o agents/chisel-windows-amd64.exe . && "
                    + _go_install(".", "chisel"))
    # Clean first: hashcat's plugins must match the core they were built with.
    HASHCAT_BUILD = "make -s clean && make -s -j$(nproc) && sudo make -s install && sudo ldconfig"

    return {
        "exploitation": {
            "label": "Exploitation / C2",
            "clone_tools": [
                ("https://github.com/trustedsec/social-engineer-toolkit.git", "/vapt/exploits/social-engineer-toolkit", [f"{PIP} -r requirements.txt"]),
                ("https://gitlab.com/exploit-database/exploitdb.git", "/vapt/exploits/exploitdb", None),
                ("https://github.com/Tantalum-Labs/Responder-NG.git", "/vapt/exploits/Responder-NG", None),
                ("https://github.com/beefproject/beef.git", "/vapt/exploits/beef", None),
                ("https://github.com/gentilkiwi/mimikatz.git", "/vapt/exploits/mimikatz", None),
                ("https://github.com/Ne0nd0g/merlin.git", "/vapt/exploits/merlin", ["sed -i '/^toolchain/d' go.mod", "PATH=/usr/local/go/bin:$PATH /usr/local/go/bin/go mod tidy", "PATH=/usr/local/go/bin:$PATH make"]),
                ("https://github.com/MatheuZSecurity/D3m0n1z3dShell.git", "/vapt/exploits/D3m0n1z3dShell", ["chmod +x demonizedshell.sh"]),
                # pspy: watch processes on a Linux target without root. Static builds, to upload.
                ("https://github.com/DominicBreuker/pspy.git", "/vapt/exploits/pspy", [PSPY_BUILD], "/vapt/exploits/pspy/bin/pspy64"),
            ],
            "builders": [build_metasploit, fetch_peass],
            # metasploit-framework is deliberately absent from update_paths: its pull has
            # to step around the local .ruby-version pin and re-bundle afterward.
            "updaters": [update_metasploit, update_peass],
            "update_paths": [
                "/vapt/exploits/social-engineer-toolkit",
                "/vapt/exploits/beef",
                "/vapt/exploits/mimikatz", "/vapt/exploits/Responder-NG",
                "/vapt/exploits/exploitdb", "/vapt/exploits/D3m0n1z3dShell",
            ],
            "go_tools": [
                ("merlin", "/vapt/exploits/merlin",
                 "sed -i '/^toolchain/d' go.mod && PATH=/usr/local/go/bin:$PATH /usr/local/go/bin/go mod tidy && PATH=/usr/local/go/bin:$PATH make"),
                ("pspy", "/vapt/exploits/pspy", PSPY_BUILD),
            ],
            # exploitdb's upstream .searchsploit_rc points at /opt/exploitdb; a pull can
            # restore it, so the correction re-applies on both install and update.
            "post": [fix_searchsploit_rc],
            "remove": {
                "trees": [MSF_DIR, PEASS_DIR],
                "data": [".msf4", ".set"],
                "keep_note": "bettercap (installed by the base step)",
            },
        },
        "web": {
            "label": "Web application",
            "clone_tools": [
                ("https://github.com/assetnote/kiterunner.git", "/vapt/web/kiterunner", ["make build"]),
                ("https://github.com/projectdiscovery/httpx.git", "/vapt/web/httpx", ["/usr/local/go/bin/go install ./cmd/httpx"]),
                ("https://github.com/ffuf/ffuf.git", "/vapt/web/ffuf", ["/usr/local/go/bin/go build"]),
                ("https://github.com/maurosoria/dirsearch.git", "/vapt/web/dirsearch", None),
                ("https://github.com/sullo/nikto.git", "/vapt/web/nikto", None),
                ("https://github.com/JohnTroony/php-webshells.git", "/vapt/web/php-webshells", None),
                ("https://github.com/wireghoul/htshells.git", "/vapt/web/htshells", None),
                ("https://github.com/urbanadventurer/WhatWeb.git", "/vapt/web/WhatWeb", None),
                ("https://github.com/siberas/watobo.git", "/vapt/web/watobo", None),
                ("https://github.com/projectdiscovery/nuclei.git", "/vapt/web/nuclei", ["/usr/local/go/bin/go build -o nuclei ./cmd/nuclei", "sudo install -m 755 nuclei /usr/local/bin/nuclei"]),
                ("https://github.com/projectdiscovery/katana.git", "/vapt/web/katana", ["/usr/local/go/bin/go build -o katana ./cmd/katana", "sudo install -m 755 katana /usr/local/bin/katana"]),
                ("https://github.com/rezasp/joomscan.git", "/vapt/web/joomscan", None),
                ("https://github.com/s0md3v/XSStrike.git", "/vapt/web/XSStrike", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/wapiti-scanner/wapiti.git", "/vapt/web/wapiti", [f"sudo {PIP} ."]),
                ("https://github.com/com-puter-tips/Links-Extractor.git", "/vapt/web/Links-Extractor", [f"{PIP} -r requirements.txt"]),
            ],
            # Two browsers, two tools: Firefox + geckodriver drives ZAP's AJAX
            # spider (Selenium), Chromium drives katana's crawl (CDP). Neither
            # substitutes for the other; removing one breaks that tool.
            "builders": [build_zap, install_firefox_headless,
                         install_chrome_headless],
            "update_paths": [
                "/vapt/web/htshells", "/vapt/web/joomscan", "/vapt/web/nikto",
                "/vapt/web/php-webshells", "/vapt/web/watobo", "/vapt/web/WhatWeb",
                "/vapt/web/XSStrike", "/vapt/web/wapiti", "/vapt/web/Links-Extractor",
                "/vapt/web/kiterunner", "/vapt/web/dirsearch",
            ],
            "go_tools": [
                ("httpx",  "/vapt/web/httpx", "/usr/local/go/bin/go install ./cmd/httpx"),
                ("ffuf",   "/vapt/web/ffuf",  "/usr/local/go/bin/go build"),
                ("nuclei", "/vapt/web/nuclei",
                 "/usr/local/go/bin/go build -o nuclei ./cmd/nuclei && sudo install -m 755 nuclei /usr/local/bin/nuclei"),
                ("katana", "/vapt/web/katana",
                 "/usr/local/go/bin/go build -o katana ./cmd/katana && sudo install -m 755 katana /usr/local/bin/katana"),
            ],
            "post": [],
            "remove": {
                "trees": ["/vapt/web/zap"],
                "files": ["/usr/local/bin/nuclei", "/usr/local/bin/katana",
                          "/usr/local/bin/geckodriver", "~/go/bin/httpx"],
                "pip": ["wapiti3"],
                "data": [".ZAP", ".wapiti", "nuclei-templates", ".config/nuclei",
                         ".cache/nuclei", ".config/katana", ".config/httpx",
                         ".config/ffuf"],
                "keep_note": "Firefox and Chromium (in use as desktop browsers)",
            },
        },
        "container_cloud": {
            "label": "Container & cloud",
            "clone_tools": [
                ("https://github.com/aquasecurity/trivy.git", "/vapt/cloud/trivy", [TRIVY_BUILD], "/usr/local/bin/trivy"),
                ("https://github.com/RhinoSecurityLabs/pacu.git", "/vapt/cloud/pacu", ["pipx install /vapt/cloud/pacu"]),
            ],
            "builders": [],
            "update_paths": ["/vapt/cloud/pacu"],
            "go_tools": [("trivy", "/vapt/cloud/trivy", TRIVY_BUILD)],
            "post": [],
            "remove": {
                "files": ["/usr/local/bin/trivy"],
                "pipx": ["pacu"],
                "data": [".local/share/pacu", ".cache/trivy"],
            },
        },
        "ad_windows": {
            "label": "Active Directory / Windows",
            "clone_tools": [
                # BloodHound Community Edition: the CLI installs and runs the CE containers.
                ("https://github.com/SpecterOps/bloodhound-cli.git", "/vapt/ad_windows/bloodhound-cli", [_go_install(".", "bloodhound-cli")], "/usr/local/bin/bloodhound-cli"),
                # AzureHound: Entra ID / Azure collector for BloodHound CE.
                ("https://github.com/SpecterOps/AzureHound.git", "/vapt/ad_windows/AzureHound", [_go_install(".", "azurehound")], "/usr/local/bin/azurehound"),
                ("https://github.com/mattifestation/PowerSploit.git", "/vapt/ad_windows/PowerSploit", None),
                ("https://github.com/CroweCybersecurity/ps1encode.git", "/vapt/ad_windows/ps1encode", None),
                ("https://github.com/Kevin-Robertson/Invoke-TheHash.git", "/vapt/ad_windows/Invoke-TheHash", None),
                ("https://github.com/p3nt4/PowerShdll.git", "/vapt/ad_windows/PowerShdll", None),
                ("https://github.com/GhostPack/Rubeus.git", "/vapt/ad_windows/Rubeus", None),
                ("https://github.com/dirkjanm/ldapdomaindump.git", "/vapt/ad_windows/ldapdomaindump", ["pipx install /vapt/ad_windows/ldapdomaindump"]),
                ("https://github.com/adityatelange/evil-winrm-py.git", "/vapt/ad_windows/evil-winrm-py", [f"sudo {PIP} ."]),
                # kerbrute: Go-built Kerberos pre-auth user enumeration / password spray / brute.
                # Credential-free userenum against the KDC (AS-REQ, no pre-auth) is the opening
                # move of the AD attack chain; pairs with the GetNPUsers/GetUserSPNs impacket path.
                # Built to /usr/local/bin like the web-category Go tools; rebuilt on update via the
                # go_tools entry below (NOT update_paths - that would double-pull before the build).
                ("https://github.com/ropnop/kerbrute.git", "/vapt/ad_windows/kerbrute", ["/usr/local/go/bin/go build -o kerbrute .", "sudo install -m 755 kerbrute /usr/local/bin/kerbrute"]),
                # PetitPotam: MS-EFSRPC authentication coercion. Drives the ESC8 / NTLM-relay-to-ADCS
                # path (coerce a DC or server, relay to the CA's web enrollment). Standalone Python
                # run against the pipx impacket already installed in base deps; nothing to compile,
                # so a plain clone and a plain git-pull on update (lives in update_paths below).
                ("https://github.com/topotam/PetitPotam.git", "/vapt/ad_windows/PetitPotam", None),
                # Coercion triggers beyond PetitPotam. krbrelayx ships printerbug.py (MS-RPRN
                # "PrinterBug"), dnstool.py and addspn.py, and is also the relay listener used to
                # catch a coerced DC's TGT against an unconstrained-delegation host. DFSCoerce is
                # the MS-DFSNM trigger. Both run on the user-site impacket/dnspython/ldap3 already
                # present, so a plain clone and a plain git-pull on update, nothing to build.
                ("https://github.com/dirkjanm/krbrelayx.git", "/vapt/ad_windows/krbrelayx", None),
                ("https://github.com/Wh04m1001/DFSCoerce.git", "/vapt/ad_windows/DFSCoerce", None),
                # targetedKerberoast: GenericWrite on a user -> set a temporary SPN -> request and
                # crack the ticket -> remove the SPN, automated. gMSADumper: read the
                # msDS-ManagedPassword blob on a gMSA to recover its NT hash.
                ("https://github.com/ShutdownRepo/targetedKerberoast.git", "/vapt/ad_windows/targetedKerberoast", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/micahvandeusen/gMSADumper.git", "/vapt/ad_windows/gMSADumper", None),
                # noPac (CVE-2021-42278 + CVE-2021-42287): any domain user with
                # MachineAccountQuota > 0 straight to Domain Admin. pyGPOAbuse: push a scheduled
                # task or startup script through a GPO you have write access to.
                ("https://github.com/Ridter/noPac.git", "/vapt/ad_windows/noPac", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/Hackndo/pyGPOAbuse.git", "/vapt/ad_windows/pyGPOAbuse", [f"{PIP} -r requirements.txt"]),
                # sccmhunter: SCCM/MECM discovery, Network Access Account credential recovery, and
                # site-takeover relay. The SCCM attack surface is otherwise uncovered here.
                ("https://github.com/garrettfoster13/sccmhunter.git", "/vapt/ad_windows/sccmhunter", [f"{PIP} -r requirements.txt"]),
            ],
            "builders": [install_bloodhound_ce, install_entra_tools],
            "update_paths": [
                "/vapt/ad_windows/PowerSploit", "/vapt/ad_windows/ps1encode",
                "/vapt/ad_windows/Invoke-TheHash", "/vapt/ad_windows/PowerShdll",
                "/vapt/ad_windows/Rubeus", "/vapt/ad_windows/ldapdomaindump", "/vapt/ad_windows/evil-winrm-py",
                # PetitPotam is a plain script: pull only, no rebuild. kerbrute is NOT here - it is
                # a Go build and lives in go_tools so the pull and rebuild happen together.
                "/vapt/ad_windows/PetitPotam",
                # Coercion / roast / privesc / SCCM tooling added above, all plain scripts that run
                # on the user-site impacket - pull only, no rebuild, so they belong here.
                "/vapt/ad_windows/krbrelayx", "/vapt/ad_windows/DFSCoerce",
                "/vapt/ad_windows/targetedKerberoast", "/vapt/ad_windows/gMSADumper",
                "/vapt/ad_windows/noPac", "/vapt/ad_windows/pyGPOAbuse",
                "/vapt/ad_windows/sccmhunter",
            ],
            "go_tools": [
                # kerbrute: pull, and rebuild + reinstall to /usr/local/bin only when the pull
                # actually changed something (git_pull_changed gate in update_toolsets()).
                ("kerbrute", "/vapt/ad_windows/kerbrute",
                 "/usr/local/go/bin/go build -o kerbrute . && sudo install -m 755 kerbrute /usr/local/bin/kerbrute"),
                ("bloodhound-cli", "/vapt/ad_windows/bloodhound-cli", _go_install(".", "bloodhound-cli")),
                ("azurehound", "/vapt/ad_windows/AzureHound", _go_install(".", "azurehound")),
            ],
            "post": [],
            "remove": {
                "files": ["/usr/local/bin/kerbrute", "/usr/local/bin/bloodhound-cli",
                          "/usr/local/bin/azurehound"],
                "pip": ["evil-winrm-py"],
                "pipx": ["ldapdomaindump", "roadrecon", "roadtx"],
                # The collected AD data lives in Docker volumes, not in the config dir.
                "commands": [("~/.config/bloodhound/docker-compose.yml",
                              "BloodHound CE containers and database", BLOODHOUND_DOWN)],
                "data": [".sccmhunter", ".config/bloodhound", ".config/azurehound",
                         ".roadtools"],
            },
        },
        "mobile": {
            "label": "Mobile security",
            "clone_tools": [
                ("https://github.com/MobSF/Mobile-Security-Framework-MobSF.git", "/vapt/mobile/MobSF", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/sensepost/objection.git", "/vapt/mobile/objection", [f"{PIP} objection"]),
            ],
            "builders": [install_adb, install_jadx, install_apktool],
            "updaters": [install_jadx, install_apktool],
            "update_paths": ["/vapt/mobile/MobSF", "/vapt/mobile/objection"],
            "go_tools": [],
            "post": [],
            "remove": {
                "trees": ["/vapt/mobile/jadx", "/vapt/mobile/apktool"],
                "files": ["/usr/local/bin/jadx", "/usr/local/bin/jadx-gui",
                          "/usr/local/bin/apktool"],
                "apt": ["adb"],
                "pip": ["objection"],
                "data": [".MobSF", ".objection"],
            },
        },
        "network": {
            "label": "Network & infrastructure",
            "clone_tools": [
                ("https://github.com/robertdavidgraham/masscan.git", "/vapt/network/masscan", ["make"]),
                ("https://github.com/OWASP/Amass.git", "/vapt/network/Amass", ["/usr/local/go/bin/go install -v ./cmd/amass/..."]),
                # Pivoting. The attacker side goes on PATH; the agents/ directories hold the
                # Linux and Windows builds to upload to the pivot host.
                ("https://github.com/nicocha30/ligolo-ng.git", "/vapt/network/ligolo-ng", [LIGOLO_BUILD], "/usr/local/bin/ligolo-proxy"),
                ("https://github.com/jpillora/chisel.git", "/vapt/network/chisel", [CHISEL_BUILD], "/usr/local/bin/chisel"),
            ],
            "builders": [],
            "update_paths": ["/vapt/network/masscan"],
            "go_tools": [
                ("amass", "/vapt/network/Amass", "/usr/local/go/bin/go install -v ./cmd/amass/..."),
                ("ligolo-ng", "/vapt/network/ligolo-ng", LIGOLO_BUILD),
                ("chisel", "/vapt/network/chisel", CHISEL_BUILD),
            ],
            "post": [],
            "remove": {
                "files": ["~/go/bin/amass", "/usr/local/bin/ligolo-proxy",
                          "/usr/local/bin/chisel"],
                "data": [".config/amass"],
            },
        },
        "password": {
            # Crackers and wordlist-generators only - no bulk dictionaries, so this
            # stays light enough for a thin/WSL install. SecLists lives in its own
            # 'dictionaries' category because it is multiple GB of static data.
            "label": "Password cracking",
            "clone_tools": [
                ("https://github.com/hashcat/hashcat.git", "/vapt/passwords/hashcat", [HASHCAT_BUILD], "/usr/local/bin/hashcat"),
                ("https://github.com/digininja/CeWL.git", "/vapt/passwords/CeWL", None),
            ],
            "builders": [build_johntheripper, install_opencl_runtime],
            "update_paths": [
                "/vapt/passwords/JohnTheRipper", "/vapt/passwords/CeWL",
            ],
            "go_tools": [("hashcat", "/vapt/passwords/hashcat", HASHCAT_BUILD)],
            "post": [],
            "remove": {
                "trees": ["/vapt/passwords/JohnTheRipper"],
                "make_uninstall": ["/vapt/passwords/hashcat"],
                "files": ["/usr/local/lib/libhashcat.so"],    # left by its uninstall target
                "data": [".john", ".hashcat", ".local/share/hashcat"],
            },
        },
        "dictionaries": {
            # Bulk wordlists / dictionaries - large on disk, split out so password
            # cracking can be installed without pulling multiple GB. The Weakpass
            # dictionary (menu option 3) is separate again; this is the git-cloned set.
            "label": "Dictionaries / wordlists (large)",
            "clone_tools": [
                ("https://github.com/danielmiessler/SecLists.git", "/vapt/passwords/SecLists", None),
            ],
            "builders": [],
            "update_paths": ["/vapt/passwords/SecLists"],
            "go_tools": [],
            "post": [],
        },
        "fuzzers": {
            "label": "Fuzzers",
            "clone_tools": [
                ("https://github.com/jtpereyda/boofuzz.git", "/vapt/fuzzers/boofuzz", None),
            ],
            "builders": [],
            "update_paths": ["/vapt/fuzzers/boofuzz"],
            "go_tools": [],
            "post": [],
        },
        "audit": {
            "label": "Audit / posture",
            "clone_tools": [
                ("https://github.com/hausec/PowerZure.git", "/vapt/audit/PowerZure", None),
                ("https://github.com/PlumHound/PlumHound.git", "/vapt/audit/PlumHound", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/wireghoul/graudit.git", "/vapt/audit/graudit", None),
                ("https://github.com/trufflesecurity/trufflehog.git", "/vapt/audit/trufflehog", [_go_install(".", "trufflehog")], "/usr/local/bin/trufflehog"),
            ],
            "builders": [],
            "update_paths": ["/vapt/audit/PowerZure", "/vapt/audit/PlumHound", "/vapt/audit/graudit"],
            "go_tools": [("trufflehog", "/vapt/audit/trufflehog", _go_install(".", "trufflehog"))],
            "post": [],
            "remove": {
                "files": ["/usr/local/bin/trufflehog"],
            },
        },
        "vulnerability_scanners": {
            "label": "Vulnerability scanners",
            "clone_tools": [
                ("https://github.com/sqlmapproject/sqlmap.git", "/vapt/scanners/sqlmap", None),
                ("https://github.com/nmap/nmap.git", "/vapt/scanners/nmap", ["./configure --without-zenmap --without-ndiff", "make", "sudo make install"]),
                ("https://github.com/fwaeytens/dnsenum.git", "/vapt/scanners/dnsenum", None),
                ("https://github.com/nccgroup/cisco-SNMP-enumeration.git", "/vapt/scanners/cisco-SNMP-enumeration", None),
                ("https://github.com/p0dalirius/pyFindUncommonShares.git", "/vapt/scanners/pyFindUncommonShares", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/CiscoCXSecurity/enum4linux.git", "/vapt/scanners/enum4linux", None),
                ("https://github.com/testssl/testssl.sh.git", "/vapt/scanners/testssl.sh", [_wrapper("testssl.sh", "/vapt/scanners/testssl.sh/testssl.sh")], "/usr/local/bin/testssl.sh"),
            ],
            "builders": [install_testssl_deps],
            # fierce is a pip package, not a cloned repo, so it is not pulled here.
            "update_paths": [
                "/vapt/scanners/sqlmap", "/vapt/scanners/nmap",
                "/vapt/scanners/dnsenum",
                "/vapt/scanners/cisco-SNMP-enumeration", "/vapt/scanners/testssl.sh",
                "/vapt/scanners/pyFindUncommonShares", "/vapt/scanners/enum4linux",
            ],
            "go_tools": [],
            "post": [],
            "remove": {
                "make_uninstall": ["/vapt/scanners/nmap"],
                "files": ["/usr/local/bin/testssl.sh"],
                "data": [".local/share/sqlmap", ".sqlmap"],
            },
        },
        "osint": {
            "label": "OSINT / intel",
            "clone_tools": [
                ("https://github.com/lanmaster53/recon-ng.git", "/vapt/intel/recon-ng", [f"{PIP} -r REQUIREMENTS"]),
                ("https://github.com/smicallef/spiderfoot.git", "/vapt/intel/spiderfoot", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/sensepost/gowitness.git", "/vapt/intel/gowitness", [_go_install(".", "gowitness")], "/usr/local/bin/gowitness"),
                # EyeWitness: its setup.sh builds a venv in the tree and installs Chromium
                # plus chromedriver from apt.
                ("https://github.com/FortyNorthSecurity/EyeWitness.git", "/vapt/intel/EyeWitness",
                 ["sudo bash setup/setup.sh",
                  _wrapper("eyewitness", "/vapt/intel/EyeWitness/eyewitness-venv/bin/python "
                           "/vapt/intel/EyeWitness/Python/EyeWitness.py")],
                 "/usr/local/bin/eyewitness"),
                ("https://github.com/l4rm4nd/LinkedInDumper.git", "/vapt/intel/LinkedInDumper", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/OsmanKandemir/indicator-intelligence.git", "/vapt/intel/indicator-intelligence", [f"{PIP} -r requirements.txt", f"sudo {PIP} ."]),
                ("https://github.com/sec0ps/sidikjari.git", "/vapt/intel/sidikjari", None),
            ],
            "builders": [install_chrome_headless, install_theharvester],
            "updaters": [update_theharvester],
            "update_paths": [
                "/vapt/intel/recon-ng", "/vapt/intel/spiderfoot",
                "/vapt/intel/EyeWitness", "/vapt/intel/LinkedInDumper",
                "/vapt/intel/indicator-intelligence", "/vapt/intel/sidikjari",
            ],
            "go_tools": [("gowitness", "/vapt/intel/gowitness", _go_install(".", "gowitness"))],
            "post": [],
            "remove": {
                "files": ["/usr/local/bin/gowitness", "/usr/local/bin/eyewitness"],
                "pip": ["IndicatorIntelligence"],
                "commands": [("~/.local/share/uv/tools/theharvester", "theHarvester",
                              "~/.local/bin/uv tool uninstall theHarvester")],
                "data": [".recon-ng", ".spiderfoot", ".theHarvester"],
                "keep_note": "Chromium (in use as a desktop browser), uv",
            },
        },
        "wireless": {
            # One combined category spanning 802.11 attack tooling and SDR/RF. Skip
            # the whole category on WSL and other hosts with no real radio access.
            "label": "Wireless (802.11 + SDR/RF)",
            "clone_tools": [
                ("https://github.com/g4ixt/QtTinySA.git", "/vapt/wireless/QtTinySA", [f"{PIP} -r requirements.txt"]),
                ("https://github.com/xmikos/qspectrumanalyzer.git", "/vapt/wireless/qspectrumanalyzer", [f"sudo {PIP} ."]),
                # eaphammer: EAP/WPA-Enterprise rogue AP, front-ended by tools/eap_rogue.py.
                # Its ubuntu-unattended-setup pulls its own apt deps and builds a local
                # OpenSSL + patched hostapd; --bootstrap generates the one-time self-signed
                # RADIUS cert non-interactively.
                ("https://github.com/s0lst1c3/eaphammer.git", "/vapt/wireless/eaphammer",
                 ["sudo ./ubuntu-unattended-setup", "sudo ./eaphammer --bootstrap"]),
            ],
            "builders": [install_wireless_apt, build_aircrack, install_kismet],
            "update_paths": [
                "/vapt/wireless/QtTinySA", "/vapt/wireless/qspectrumanalyzer",
                "/vapt/wireless/eaphammer",
            ],
            "go_tools": [],
            "post": [update_kismet],
            "remove": {
                "trees": ["/vapt/wireless/aircrack-ng-1.7"],
                "make_uninstall": ["/vapt/wireless/aircrack-ng-1.7"],
                "files": ["/etc/apt/sources.list.d/kismet.list",
                          "/etc/apt/keyrings/kismet-archive-keyring.asc"],
                "apt": WIRELESS_APT + ["kismet*", "python3-kismet*"],
                # eaphammer's ubuntu-unattended-setup runs its own `apt install`.
                "apt_history": r"apt -yq install apache2 dnsmasq ",
                "pip": ["QSpectrumAnalyzer"],
                "groups": ["kismet"],
                "data": [".kismet", ".kismet-gps", "kismet-captures",
                         ".config/QtTinySA", ".config/QSpectrumAnalyzer"],
                "stray": ["Kismet-*.kismet", "eap_loot_*", "waf_loot_*"],
                "keep_note": "bettercap (installed by the base step)",
            },
        },
    }

# Categories whose tools run as root (L2/MITM, rogue AP, raw sockets). Informational
# for now - selection is host-driven, not privilege-gated - but kept explicit so a
# future WSL/unprivileged profile can default these off.
ROOT_CATEGORIES = {"wireless"}

def install_selected_categories(selected):
    """Install only the named categories, then record them in the manifest. Each
    category installs its clone_tools (fail-soft via check_and_install), runs its
    builders (source-builds / release binaries), then its post hooks. bettercap is
    installed once if any L2/MITM-adjacent category is selected."""
    _toolkit_path_env()
    cats = tool_categories()
    print(f"Installing toolkit packages for: {', '.join(sorted(selected))}")

    for slug in sorted(selected):
        spec = cats.get(slug)
        if not spec:
            print(f"  WARNING: unknown category '{slug}', skipping.")
            continue
        print(f"\n=== {spec['label']} ===")
        apt_before, pip_before = set(_apt_installed()), set(_pip_dists())
        for tool in spec["clone_tools"]:
            check_and_install(*tool)
        for builder in spec["builders"]:
            builder()
        for hook in spec["post"]:
            hook()
        record_provenance(slug, set(_apt_installed()) - apt_before,
                          set(_pip_dists()) - pip_before)

    # bettercap is shared L2/MITM tooling; install it when exploitation or wireless
    # is in scope (the categories whose workflows drive it).
    if selected & {"exploitation", "wireless"}:
        install_bettercap()

    # Some categories install pipx tools (pacu, ldapdomaindump); make sure their
    # console scripts are on PATH and the operator knows to refresh their shell.
    finalize_pipx_path()

    write_manifest(selected)
    print("\nToolkit packages install pass complete.")
    print_failure_summary()

# ---------------------------------------------------------------------------
# Category removal. plan_removal() is read-only and decides everything up front;
# remove_categories() prints the plan, takes one confirmation, and executes it.
# Anything uncertain is kept and reported, never removed.
# ---------------------------------------------------------------------------

# Installed by a category but relied on by the desktop itself: Wi-Fi association,
# regulatory/rfkill control, NetworkManager connection sharing, everyday browsers.
APT_NEVER_REMOVE = {
    "wpasupplicant", "iw", "rfkill", "dnsmasq-base", "wireless-regdb",
    "firefox", "chromium", "chromium-browser",
}

# A pip package on a host with no provenance record counts as a tool's dependency only
# if it was installed within this long after that tool was cloned.
PIP_WINDOW_SECONDS = 2 * 3600

def _capture(command):
    """stdout of a read-only query, in the C locale so output can be parsed."""
    return subprocess.run(command, shell=True, capture_output=True, text=True,
                          errors="replace",
                          env={**os.environ, "LC_ALL": "C"}).stdout

def _quote_all(items):
    return " ".join(shlex.quote(i) for i in items)

def _apt_installed():
    """{package: is_system} for every installed apt package. is_system is True for
    Essential packages and priorities required/important/standard."""
    out = _capture("dpkg-query -W -f='${Package}\t${db:Status-Status}\t${Essential}\t${Priority}\n'")
    pkgs = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 4 and parts[1] == "installed":
            pkgs[parts[0]] = parts[2] == "yes" or parts[3] in ("required", "important", "standard")
    return pkgs

def _pip_dists():
    """{normalized name: [Distribution, ...]} for every Python distribution visible to
    this interpreter, across user-site, /usr/local, and the apt-owned /usr/lib."""
    importlib.invalidate_caches()
    dists = {}
    for dist in importlib.metadata.distributions():
        name = dist.metadata["Name"]
        if name:
            dists.setdefault(_pep503(name), []).append(dist)
    return dists

def _dist_dir(dist):
    return str(dist.locate_file(""))

def _pip_scope(dist):
    """'user' or 'system' for a pip-owned copy, None for one apt owns (never touched)."""
    where = os.path.realpath(_dist_dir(dist))
    if where.startswith(os.path.realpath(os.path.expanduser("~/.local")) + "/"):
        return "user"
    if where.startswith("/usr/local/"):
        return "system"
    return None

def _dist_requires(dist):
    """Normalized names a distribution requires, ignoring optional extras."""
    names = set()
    for req in dist.requires or []:
        if re.search(r"\bextra\s*==", req):
            continue
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", req)
        if m:
            names.add(_pep503(m.group(1)))
    return names

def _dist_modules(dist):
    """Top-level import names a distribution provides."""
    mods = set()
    for f in dist.files or []:
        top = f.parts[0]
        if top.endswith((".dist-info", ".egg-info", ".data")) or top in ("..", "__pycache__"):
            continue
        mods.add(top.split(".")[0])
    mods.update((dist.read_text("top_level.txt") or "").split())
    return mods

def _requirement_names(path):
    """Normalized project names listed in a requirements file."""
    names = set()
    try:
        with open(path, errors="replace") as f:
            for line in f:
                m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", line)
                if m:
                    names.add(_pep503(m.group(1)))
    except OSError:
        pass
    return names

def _pip_closure(names, dists):
    """names plus everything they transitively require, limited to what is installed."""
    seen, todo = set(), [n for n in names if n in dists]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for dist in dists[name]:
            todo.extend(r for r in _dist_requires(dist) if r in dists)
    return seen

def _scan_remaining(excluded):
    """Walk every tool tree that is staying and collect what it uses: Python modules
    imported, projects named in requirements files, and shared-library sonames linked.
    `sonames` is None if readelf is unavailable, meaning 'assume every library is used'."""
    modules, projects, elf = set(), set(), []
    here = os.path.dirname(os.path.abspath(__file__))
    home = os.path.expanduser("~")
    roots = ["/vapt", here, "/usr/local", "/opt", f"{home}/.local", f"{home}/go/bin",
             f"{home}/.cargo/bin", f"{home}/.rbenv"]
    importer = re.compile(rb"^[ \t]*(?:from[ \t]+([A-Za-z_]\w*)|import[ \t]+([^\n#;]+))", re.M)

    for root in roots:
        # Installed Python packages declare their needs in metadata, which is checked
        # separately; only operator-facing tool trees are read for imports.
        read_python = root in ("/vapt", here, "/opt")
        for cur, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__")
                       and os.path.join(cur, d) not in excluded]
            for name in files:
                path = os.path.join(cur, name)
                if path in excluded:
                    continue
                try:
                    if read_python and re.fullmatch(r"requirements.*(\.txt)?", name, re.I):
                        projects |= _requirement_names(path)
                    if not os.path.isfile(path) or os.path.islink(path):
                        continue
                    executable = os.stat(path).st_mode & 0o111
                    if not (name.endswith(".py") or executable or ".so" in name):
                        continue
                    with open(path, "rb") as f:
                        head = f.read(64)
                        if head[:4] == b"\x7fELF":
                            elf.append(path)
                            continue
                        if not read_python or not (
                                name.endswith(".py")
                                or (head[:2] == b"#!" and b"python" in head.split(b"\n")[0])):
                            continue
                        body = head + f.read()
                except OSError:
                    continue
                for frm, imp in importer.findall(body):
                    if frm:
                        modules.add(frm.decode())
                    for part in imp.split(b","):
                        words = part.split()
                        if words:
                            modules.add(words[0].split(b".")[0].decode(errors="replace"))

    sonames = set()
    if subprocess.run("command -v readelf", shell=True, capture_output=True).returncode != 0:
        sonames = None
    else:
        for i in range(0, len(elf), 200):
            out = _capture(f"readelf -dW {_quote_all(elf[i:i + 200])} 2>/dev/null")
            sonames.update(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", out))
    return modules, projects, sonames

def _apt_history_installs(pattern):
    """Packages that apt's own log shows were newly installed by command lines matching
    `pattern`. Packages already present at the time do not appear in the log entry, so
    they are never returned."""
    found = set()
    for path in glob.glob("/var/log/apt/history.log*"):
        try:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        for block in text.split("\n\n"):
            cmd = re.search(r"^Commandline: (.*)$", block, re.M)
            inst = re.search(r"^Install: (.*)$", block, re.M)
            if cmd and inst and re.search(pattern, cmd.group(1)):
                found.update(re.findall(r"(?:^|, )([a-z0-9][a-z0-9+.-]*):\w+ \(", inst.group(1)))
    return found

def _apt_rdepends(packages):
    """{package: installed packages that depend on or recommend it}."""
    rdeps = {p: set() for p in packages}
    if not packages:
        return rdeps
    out = _capture("apt-cache rdepends --installed --no-suggests --no-conflicts "
                   "--no-breaks --no-replaces --no-enhances " + _quote_all(sorted(packages)))
    current = None
    for line in out.splitlines():
        if line and not line[0].isspace():
            if line != "Reverse Depends:":
                current = line.strip().split(":")[0]
        elif current in rdeps and line.strip():
            rdeps[current].add(line.strip().lstrip("|").split(":")[0])
    return rdeps

def _apt_simulate(args):
    """Package names a simulated apt-get run would remove."""
    out = _capture(f"apt-get -s {args}")
    return {p.split(":")[0] for p in re.findall(r"^(?:Remv|Purg) (\S+)", out, re.M)}

def _plan_apt(slugs, specs, scan, dists_kept):
    """Return (remove, keep) sets of apt package names for the categories going away.
    `keep` holds the candidates that something else turned out to need."""
    installed = _apt_installed()
    recorded = _load_manifest().get("apt", {})
    wanted = set()
    for slug in slugs:
        spec = specs[slug]
        for pattern in spec.get("apt", []):
            wanted.update(fnmatch.filter(installed, pattern))
        wanted.update(recorded.get(slug, []))
        if spec.get("apt_history"):
            wanted |= _apt_history_installs(spec["apt_history"])
    wanted &= set(installed)
    if not wanted:
        return set(), set()

    modules, projects, sonames = scan
    needed_projects = projects | {r for d in dists_kept for r in _dist_requires(d)}

    def in_use(pkg):
        if (installed[pkg] or pkg in APT_NEVER_REMOVE or pkg in BASE_APT
                or pkg.startswith(("linux-", "ubuntu-", "snapd"))):
            return True
        # management AP boot service installed by wireless/wireless-mgmt.py
        if pkg == "hostapd" and os.path.exists("/etc/systemd/system/mgmt-wifi.service"):
            return True
        for path in _capture(f"dpkg -L {shlex.quote(pkg)}").splitlines():
            base = os.path.basename(path)
            if re.search(r"\.so(\.|$)", base) and "/python3" not in path:
                if sonames is None or base in sonames:
                    return True
            m = re.match(r"/usr/lib/python3/dist-packages/([^/]+)$", path)
            if m:
                top = m.group(1)
                info = re.match(r"(.+?)-[^-]+.*\.(?:egg|dist)-info$", top)
                if info:
                    if _pep503(info.group(1)) in needed_projects:
                        return True
                elif top.split(".")[0] in modules:
                    return True
        return False

    def settle(candidates):
        """Drop in-use packages, then anything a surviving package still needs."""
        keep = {p for p in candidates if in_use(p)}
        rdeps = _apt_rdepends(candidates)
        while True:
            going = candidates - keep
            held = {p for p in going if rdeps[p] - going}
            if not held:
                return going
            keep |= held

    remove = settle(wanted)
    if remove:
        # Dependencies only these packages pulled in: what apt would autoremove after
        # the purge, less what it would already autoremove today.
        orphans = (_apt_simulate("purge --auto-remove " + _quote_all(sorted(remove)))
                   - _apt_simulate("autoremove")) & set(installed)
        remove = settle(remove | orphans)
    # Last word goes to apt: drop any package whose purge would take out something else.
    if remove and _apt_simulate("purge " + _quote_all(sorted(remove))) - remove:
        remove = {p for p in remove if not _apt_simulate(f"purge {shlex.quote(p)}") - remove}
        if _apt_simulate("purge " + _quote_all(sorted(remove))) - remove:
            remove = set()
    return remove, wanted - remove

def _plan_pip(slugs, specs, cats, scan):
    """Return (remove, keep, dists_kept): (name, scope) pairs to uninstall, the names of
    candidates kept because something else uses them, and every distribution staying."""
    dists = _pip_dists()
    recorded = _load_manifest().get("pip", {})
    tools, deps = set(), set()
    for slug in slugs:
        own = {_pep503(n) for n in specs[slug].get("pip", [])}
        tools |= own & set(dists)
        if recorded.get(slug):
            deps |= set(recorded[slug]) & set(dists)
        # Installs that predate provenance records: a tool's requirements, provided pip
        # put them there right after that tool was cloned.
        for _, tree, setup, *_ in cats[slug]["clone_tools"]:
            names = set()
            for cmd in setup or []:
                m = re.search(r"-r (\S+)", cmd)
                if m:
                    names |= _requirement_names(os.path.join(tree, m.group(1)))
                elif cmd.startswith("sudo pip3") or "pip3 install" in cmd:
                    names |= own
            stamp = os.path.join(tree, ".git", "description")
            if not names or not os.path.exists(stamp):
                continue
            cloned = os.path.getmtime(stamp)
            for name in _pip_closure(names, dists):
                times = []
                for dist in dists[name]:
                    try:
                        times.append(os.path.getmtime(dist.locate_file(
                            next(f for f in dist.files or [] if f.name == "INSTALLER"))))
                    except (OSError, StopIteration):
                        times.append(0)
                if all(cloned <= t <= cloned + PIP_WINDOW_SECONDS for t in times):
                    deps.add(name)
    deps -= tools

    modules, projects, _ = scan
    base = _pip_closure({_pep503(re.split(r"[<>=]", p)[0]) for p in BASE_PIP}
                        | {"pip", "setuptools", "wheel"}, dists)
    keep = {n for n in deps if n in base or n in projects
            or any(_dist_modules(d) & modules for d in dists[n])}
    while True:
        going = (tools | deps) - keep
        required = {r for n, ds in dists.items() if n not in going
                    for d in ds for r in _dist_requires(d)}
        held = (going & deps & required)
        if not held:
            break
        keep |= held

    remove, dists_kept = [], []
    for name, copies in dists.items():
        for dist in copies:
            scope = _pip_scope(dist) if name in going else None
            if scope:
                remove.append((name, scope))
            else:
                dists_kept.append(dist)
    return sorted(set(remove)), keep, dists_kept

def _find_stray(patterns, excluded):
    """Captures and loot directories written outside the tools' own trees."""
    hits = set()
    if not patterns:
        return []
    for root in {os.path.expanduser("~"), "/vapt", os.getcwd()} - {"/"}:
        for cur, dirs, files in os.walk(root):
            if cur[len(root):].count("/") >= 6:
                dirs[:] = []
            dirs[:] = [d for d in dirs if not d.startswith(".")
                       and os.path.join(cur, d) not in excluded]
            for name in list(dirs) + files:
                if any(fnmatch.fnmatch(name, p) for p in patterns):
                    hits.add(os.path.join(cur, name))
                    if name in dirs:
                        dirs.remove(name)
    return sorted(hits)

def _exists(path):
    """lexists() that can also see into root-only directories such as /root."""
    return os.path.lexists(path) or subprocess.run(
        f"sudo test -e {shlex.quote(path)}", shell=True, capture_output=True).returncode == 0

def _remove_path(path):
    """Delete one planned path. Refuses anything that is not a specific item below a
    directory the toolkit writes to, so a bad entry can never take out a parent."""
    path = os.path.normpath(path)
    home = os.path.expanduser("~")
    allowed = (path.startswith("/vapt/") and path.count("/") >= 3
               or any(path.startswith(p + "/") for p in
                      (home, "/root", "/usr/local/bin", "/usr/local/lib",
                       "/etc/apt/sources.list.d",
                       "/etc/apt/keyrings", os.getcwd())))
    if not allowed or path in (home, f"{home}/.config", f"{home}/.local", f"{home}/.cache"):
        print(f"  REFUSED: {path} is outside the toolkit's removal paths")
        FAILED_PACKAGES.append(f"remove: {path} (refused)")
        return False
    print(f"  [delete] {path} ...", end=" ", flush=True)
    if run_command(f"sudo rm -rf --one-file-system -- {shlex.quote(path)}") and not _exists(path):
        print("ok")
        return True
    print("FAILED")
    FAILED_PACKAGES.append(f"remove: {path}")
    return False

# Removes the CE containers, images, and volumes, then leaves Docker as it was found.
BLOODHOUND_DOWN = (
    'was=$(systemctl is-active docker); [ "$was" = active ] || sudo systemctl start docker; '
    "sudo docker compose -f ~/.config/bloodhound/docker-compose.yml down --rmi all -v "
    '--remove-orphans; rc=$?; [ "$was" = active ] || sudo systemctl stop docker docker.socket; '
    "exit $rc")

def plan_removal(slugs, cats=None):
    """Work out everything that removing `slugs` would take off this host. Read-only."""
    cats = cats or tool_categories()
    specs = {s: cats[s].get("remove", {}) for s in slugs}

    def collect(key):
        return [item for s in slugs for item in specs[s].get(key, [])]

    trees = [t[1] for s in slugs for t in cats[s]["clone_tools"]] + collect("trees")
    files = [os.path.expanduser(f) for f in collect("files")]
    data = [f"{base}/{d}" for d in collect("data")
            for base in (os.path.expanduser("~"), "/root")]
    excluded = set(trees) | set(files)

    # What `make uninstall` will take out of /usr/local is leaving too; its library links
    # must not count as something still in use. Matched by the names built in the tree.
    built = {f for t in collect("make_uninstall") for _, _, fs in os.walk(t) for f in fs}
    leaving = {os.path.join(cur, f) for cur, _, fs in os.walk("/usr/local")
               for f in fs if f in built}

    scan = _scan_remaining(excluded | leaving)
    pip, pip_keep, dists_kept = _plan_pip(slugs, specs, cats, scan)
    apt, apt_keep = _plan_apt(slugs, specs, scan, dists_kept)
    have_pipx = pipx_installed()
    return {
        "slugs": slugs,
        "labels": [cats[s]["label"] for s in slugs],
        "commands": [(label, cmd) for path, label, cmd in collect("commands")
                     if os.path.exists(os.path.expanduser(path))],
        "make_uninstall": [t for t in collect("make_uninstall") if os.path.exists(f"{t}/Makefile")],
        "trees": [t for t in trees if os.path.lexists(t)],
        "files": [f for f in files if os.path.lexists(f)],
        "data": [d for d in data if _exists(d)],
        "stray": _find_stray(collect("stray"), excluded | set(data)),
        "pip": pip,
        "pipx": [p for p in collect("pipx") if _pep503(p) in have_pipx],
        "apt": sorted(apt),
        "groups": collect("groups"),
        "keep": sorted(apt_keep | pip_keep),
        "notes": sorted({specs[s]["keep_note"] for s in slugs if specs[s].get("keep_note")}),
    }

def _print_removal_plan(plan):
    print(f"\n\033[91mRemoval plan: {', '.join(plan['labels'])}\033[0m")
    for title, items in (
            ("Uninstall first", [label for label, _ in plan["commands"]]),
            ("Source installs to uninstall", plan["make_uninstall"]),
            ("Tool directories (including any data inside them)", plan["trees"]),
            ("Installed files", plan["files"]),
            ("Tool data", plan["data"])):
        if items:
            print(f"\n  {title}:")
            for item in items:
                print(f"    {item}")
    for title, items in (
            ("apt packages", plan["apt"]),
            ("Python packages", [n for n, _ in plan["pip"]]),
            ("pipx tools", plan["pipx"]),
            ("Keeping (system, base, or used by something else)", plan["keep"] + plan["notes"])):
        if items:
            print(f"\n  {title} ({len(items)}):\n    " + ", ".join(items))

def remove_categories(slugs, cats=None):
    """Remove deselected categories (or, given `cats`, retired tools) after one confirmation. Returns False if the operator
    declines, in which case nothing has changed. Fail-soft: a category stays in the
    manifest if any step failed, so deselecting it again retries the leftovers."""
    print("\nWorking out what can be removed safely (this can take a minute)...")
    # Prime sudo with a visible prompt; the queries below capture their output.
    if subprocess.run("sudo -v", shell=True).returncode != 0:
        print("sudo is required to remove tools. Nothing was changed.")
        return False
    plan = plan_removal(sorted(slugs), cats)
    _print_removal_plan(plan)
    print("\n\033[91mThis permanently deletes the tools and their data, including engagement "
          "data.\033[0m")
    if input("Type 'yes' to remove: ").strip().lower() != "yes":
        print("Removal cancelled. Nothing was changed.")
        return False

    stray = []
    if plan["stray"]:
        print("\nCaptures/loot from these tools were also found outside their directories:")
        for path in plan["stray"]:
            print(f"    {path}")
        if input("Type 'yes' to delete these too: ").strip().lower() == "yes":
            stray = plan["stray"]

    print(f"\n=== Removing {', '.join(plan['labels'])} ===")
    failures_before = len(FAILED_PACKAGES)
    keep_trees = set()
    for label, command in plan["commands"]:
        install_one("uninstall", command, label)
    if len(FAILED_PACKAGES) > failures_before:
        # Their config is needed to try again, so nothing else is removed yet.
        print(f"\nStopped before deleting anything else. Full errors: {LOG_PATH}")
        return True
    for tree in plan["make_uninstall"]:
        if not install_one("uninstall", f"cd {tree} && sudo make uninstall", os.path.basename(tree)):
            keep_trees.add(tree)    # its Makefile is the only way to retry
    if plan["make_uninstall"]:
        run_command("sudo ldconfig")
    for pkg in plan["pipx"]:
        install_one("pipx remove", f"pipx uninstall {shlex.quote(pkg)}", pkg)
    for name, scope in plan["pip"]:
        sudo = "sudo -H " if scope == "system" else ""
        install_one("pip remove", f"{sudo}pip3 uninstall -y{pip_flags()} {shlex.quote(name)}", name)
    if plan["apt"]:
        # One transaction, exact names, no autoremove: apt either does precisely what
        # the plan listed or fails without touching anything.
        install_one("apt remove", "sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y "
                    + _quote_all(plan["apt"]), f"{len(plan['apt'])} package(s)")
    for path in plan["trees"] + plan["files"] + plan["data"] + stray:
        if path not in keep_trees:
            _remove_path(path)
    for group in plan["groups"]:
        if subprocess.run(f"getent group {group}", shell=True, capture_output=True).returncode == 0:
            run_command(f"sudo groupdel {group}")

    if len(FAILED_PACKAGES) > failures_before:
        print("\nRemoval finished with failures:")
        for item in FAILED_PACKAGES[failures_before:]:
            print(f"  - {item}")
        print(f"Full errors: {LOG_PATH}")
        if not cats:
            print("The category is still listed as installed; deselect it again to retry.")
    else:
        if not cats:
            manifest_forget(slugs)
        print(f"\nRemoved: {', '.join(plan['labels'])}")
    return True

def offer_retired_removal():
    """Offer to remove tools an earlier toolkit version installed and this one no longer
    carries, through the same plan-and-confirm path as a deselected category. Asked again
    on the next install or update pass if declined."""
    req = [f"{PIP} -r requirements.txt"]
    retired = [
        ("Covenant", "/vapt/exploits/Covenant", None),
        ("SILENTTRINITY", "/vapt/exploits/SILENTTRINITY", req),
        ("DeathStar", "/vapt/exploits/DeathStar", req),
        ("ADFSpray", "/vapt/exploits/ADFSpray", req),
        ("spraykatz", "/vapt/scanners/spraykatz", req),
        ("dnsmap", "/vapt/scanners/dnsmap", None),
        ("scrying (replaced by gowitness)", "/vapt/intel/scrying", None),
        ("BloodHound Legacy (replaced by Community Edition)", "/vapt/ad_windows/BloodHound", None),
    ]
    present = [t for t in retired if os.path.exists(t[1])]
    names = [t[0] for t in present]
    pipx = ["bloodhound"] if "bloodhound" in pipx_installed() else []
    if pipx:
        names.append("bloodhound-python (Legacy collector)")
    if not names:
        return
    print("\nThese installed tools have been retired from the toolkit:")
    for name in names:
        print(f"  - {name}")
    if input("Review their removal now? (y/N): ").strip().lower() != "y":
        return
    remove_categories({"retired"}, {"retired": {
        "label": "Retired tools", "clone_tools": present, "remove": {"pipx": pipx}}})

def install_toolkit_packages():
    """Menu entry point: let the operator check the categories this host should carry,
    remove installed ones that were unchecked, then install the rest."""
    offer_retired_removal()
    selected = choose_categories(action="install or remove")
    if selected is None:
        print("Cancelled, returning to menu.")
        return
    deselected = ((read_manifest() or set()) & set(tool_categories())) - selected
    if deselected and not remove_categories(deselected):
        return
    if not selected:
        if not deselected:
            print("No categories selected, returning to menu.")
        return
    install_selected_categories(selected)

def update_toolsets():
    """Update only the tool categories recorded in the install manifest, so a host
    that skipped (e.g.) wireless never tries to pull or rebuild tools it never cloned.
    With no manifest (a pre-manifest install), fall back to updating every category -
    the old behavior - and record the full set so later runs are scoped."""
    offer_retired_removal()
    _toolkit_path_env()
    cats = tool_categories()

    installed = read_manifest()
    if installed is None:
        print("No install manifest found; updating all categories (legacy host).")
        installed = set(cats.keys())
        write_manifest(installed)
    else:
        unknown = installed - set(cats.keys())
        installed = installed & set(cats.keys())
        if unknown:
            print(f"  NOTE: manifest lists unknown categories (ignored): {', '.join(sorted(unknown))}")
        if not installed:
            print("Manifest records no known categories; nothing to update.")
            return
        print(f"Updating installed categories: {', '.join(sorted(installed))}")

    # Refresh the managed Go toolchain first so Go-based rebuilds use current Go.
    install_go()
    os.environ['GOROOT'] = '/usr/local/go'
    os.environ.setdefault('GOPATH', os.path.expanduser('~/go'))
    go_paths = f"/usr/local/go/bin:{os.path.expanduser('~/go/bin')}"
    if go_paths not in os.environ.get('PATH', ''):
        os.environ['PATH'] = f"{go_paths}:{os.environ['PATH']}"

    for slug in sorted(installed):
        spec = cats[slug]
        print(f"\n=== Updating {spec['label']} ===")
        for path in spec["update_paths"]:
            if os.path.exists(path):
                run_command(f"cd {path} && git pull")
        # Go-based tools: pull each, rebuild only when the pull brought in changes.
        for name, path, build in spec["go_tools"]:
            if not os.path.exists(path):
                continue
            if git_pull_changed(path):
                run_command(f"cd {path} && {build}")
        # Updaters: trees that need more than a plain pull (Metasploit re-pin + bundle).
        for updater in spec.get("updaters", []):
            updater()
        # post hooks (searchsploit-rc fix, kismet upgrade) run per-category on update too.
        for hook in spec["post"]:
            hook()

    # bettercap ships as a precompiled release binary; refresh if a category that
    # uses it is installed. Same gate as install_selected_categories().
    if installed & {"exploitation", "wireless"}:
        install_bettercap()

    print("\nUpdating all pipx installed tools")
    run_command("pipx upgrade-all")

    print("Updating VA-PT")
    run_command("cd /vapt/misc/va-pt && git pull")

    print("Toolsets update complete.")
    print_failure_summary()

def choose_categories(action="install"):
    """Interactive toggle checklist. Returns the set of selected category slugs
    (possibly empty: everything unchecked), or None if the operator backs out. Pre-seeds current state from the
    manifest so re-running shows what is already installed. 'A' = all, numbers
    toggle, Enter/blank confirms, 'q' cancels."""
    cats = tool_categories()
    order = list(cats.keys())
    already = read_manifest() or set()
    # Default selection: everything already installed stays checked; a fresh host
    # starts with nothing checked so the operator opts in explicitly.
    selected = set(already)

    while True:
        print(f"\n\033[91mSelect tool categories to {action}:\033[0m")
        for i, slug in enumerate(order, 1):
            mark = "x" if slug in selected else " "
            tag = ""
            if slug in already:
                tag = ("  (installed)" if slug in selected
                       else "  \033[91m(installed - WILL BE REMOVED)\033[0m")
            print(f"  [{mark}] {i:>2} - {cats[slug]['label']}{tag}")
        print("  Unchecking an installed category removes its tools and their data.")
        print("   A - select all")
        print("   N - select none")
        print("   Enter - confirm selection")
        print("   q - cancel, back to menu")

        raw = input("Toggle # / A / N / Enter / q: ").strip().lower()

        if raw == "q":
            return None
        if raw == "":
            return selected
        if raw == "a":
            selected = set(order)
            continue
        if raw == "n":
            selected = set()
            continue

        # Accept space- or comma-separated numbers to toggle several at once.
        toggled_any = False
        for tok in re.split(r"[,\s]+", raw):
            if not tok:
                continue
            if tok.isdigit() and 1 <= int(tok) <= len(order):
                slug = order[int(tok) - 1]
                selected ^= {slug}
                toggled_any = True
            else:
                print(f"  Ignoring invalid entry: {tok}")
        if not toggled_any:
            print("  Nothing toggled.")

def main_menu():
    check_directory_structure()
    cleanup_old_directories()

    while True:
        print("\033[91m1 - Install Base Toolkit Dependencies\033[0m")
        print("\033[91m2 - Install / Remove Toolkit Packages (all or selected categories)\033[0m")
        print("\033[91m3 - Install Weakpass Dictionary for Password Cracking (30G)\033[0m")
        print("\033[91m4 - Update Toolsets\033[0m")
        print("\033[91m0 - Exit\033[0m")

        choice = input("Enter your choice: ")

        if choice == '1':
            install_base_dependencies()
        elif choice == '2':
            install_toolkit_packages()
        elif choice == '3':
            install_wordlist_files()
        elif choice == '4':
            update_toolsets()
        elif choice == '0':
            print("Exiting...")
            break
        else:
            print("Invalid choice, please try again.")

if __name__ == "__main__":
    if os.geteuid() == 0:
        print("This script should not be run as root..", file=sys.stderr)
        sys.exit(1)

    if os.path.exists(LOG_PATH):
        os.remove(LOG_PATH)

    display_logo()
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting...")
        sys.exit(130)
