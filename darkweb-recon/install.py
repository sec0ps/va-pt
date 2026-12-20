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
# Purpose: Installer and runtime bootstrap for the darkweb recon subsystem. As a
#          script it apt-installs tor and venv support, builds the user-owned
#          venv, installs requirements and prepares data directories, or prints a
#          systemd unit. Imported, bootstrap() lets every entry script build or
#          refresh the venv on demand and re-exec under it.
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

"""Installer and runtime bootstrap for the darkweb recon subsystem.

Run directly, it provisions system packages (tor, venv support) through apt with
one sudo prompt, builds the user-owned venv, installs requirements, and creates
the data directories. ``--service`` prints a systemd unit for this box.

Imported, ``bootstrap()`` is the self-bootstrap every entry script (run.py,
manage.py, search.py, engine_probe.py) calls before any third-party or project
import. Started with any interpreter, an entry script builds the venv when it is
missing, installs or updates requirements when ``requirements.txt`` changed since
the last install (tracked by a sha256 stamp inside the venv), then re-execs
itself under the venv interpreter with its arguments, working directory and
user preserved. The ``VAPT_RUNTIME_BOOTSTRAPPED`` sentinel plus a prefix check
make it idempotent and loop-safe. Nothing here needs root: the venv lives under
the operator's cache directory and is owned by the operator. A root process
refuses to re-exec into a venv it does not own, because an interpreter on a
user-writable path is a local privilege-escalation surface.
"""

import getpass
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import venv

ROOT = os.path.dirname(os.path.abspath(__file__))
VENV_DIR = os.path.join(
    os.environ.get("VA_PT_VENV") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
        "va-pt", "venvs"),
    "darkweb-recon")
DATA_DIR = os.path.join(ROOT, "data")
TOR_DATA_DIR = os.path.join(ROOT, "tordata")
REQUIREMENTS = os.path.join(ROOT, "requirements.txt")
STAMP = os.path.join(VENV_DIR, ".va-pt-requirements.sha256")
SENTINEL = "VAPT_RUNTIME_BOOTSTRAPPED"


def fail(message):
    print("error %s" % message, file=sys.stderr)
    sys.exit(1)


def say(message):
    # Progress goes to stderr so an entry script bootstrapping on first run
    # never mixes setup chatter into its own stdout (search.py --json).
    print(message, file=sys.stderr, flush=True)


def check_not_root():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        fail("do not run as root, the venv must be owned by your user, run without sudo")


def check_python():
    if sys.version_info < (3, 9):
        fail("python 3.9 or newer is required")


def package_manager():
    if shutil.which("apt-get"):
        return "apt-get"
    return None


def venv_supported():
    try:
        import ensurepip  # noqa: F401
        return True
    except Exception:
        return False


def sudo_prefix():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return []
    if shutil.which("sudo") is None:
        fail("sudo not found and not running as root, install the missing packages manually then re-run")
    return ["sudo"]


def ensure_system_deps():
    needed = []
    if shutil.which("tor") is None:
        needed.append("tor")
    else:
        say("tor binary found")
    if not venv_supported():
        needed.append("python3-venv")
    else:
        say("venv support found")
    if not needed:
        return
    say("missing system packages %s" % " ".join(needed))
    if package_manager() != "apt-get":
        say("automatic install only supports apt, install these with your package manager then re-run")
        sys.exit(1)
    prefix = sudo_prefix()
    say("installing with apt, you may be prompted for your sudo password")
    subprocess.call(prefix + ["apt-get", "update"])
    if subprocess.call(prefix + ["apt-get", "install", "-y"] + needed) != 0:
        fail("system package install failed, install %s manually then re-run" % " ".join(needed))
    if shutil.which("tor") is None:
        fail("tor still not on PATH after install")
    if "tor" in needed:
        # apt enables and starts the distro tor service; this tool only runs its
        # own managed tor while the console runs, so turn the service off.
        say("disabling the distro tor service, darkweb-recon runs its own tor")
        subprocess.call(prefix + ["systemctl", "disable", "--now", "tor.service",
                                  "tor@default.service"])
    if not venv_supported():
        fail("venv support still missing after install")
    say("system packages ready")


def port_in_use(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    try:
        return sock.connect_ex(("127.0.0.1", port)) == 0
    finally:
        sock.close()


def warn_tor_conflict():
    socks_port = int(os.environ.get("TOR_SOCKS_PORT", "9050"))
    control_port = int(os.environ.get("TOR_CONTROL_PORT", "9051"))
    conflicts = [p for p in (socks_port, control_port) if port_in_use(p)]
    if not conflicts:
        return
    ports = " and ".join(str(p) for p in conflicts)
    print("")
    print("note port %s already in use, likely the distro tor service" % ports)
    print("run.py stops and disables it on first start (setting tor_stop_conflicts)")


def venv_python():
    return os.path.join(VENV_DIR, "bin", "python")


def make_venv():
    if os.path.exists(venv_python()):
        say("venv already present, reusing")
        return
    # A directory without an interpreter is a half-built venv from an
    # interrupted run; rebuild it in place rather than failing on reuse.
    say("creating venv at {0}".format(VENV_DIR))
    os.makedirs(os.path.dirname(VENV_DIR), exist_ok=True)
    try:
        venv.create(VENV_DIR, with_pip=True, clear=os.path.isdir(VENV_DIR))
    except Exception as exc:
        fail("venv creation failed (%s), install python%d.%d-venv and re-run"
             % (exc, sys.version_info[0], sys.version_info[1]))


def requirements_hash():
    with open(REQUIREMENTS, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def requirements_current():
    try:
        with open(STAMP) as fh:
            return fh.read().strip() == requirements_hash()
    except OSError:
        return False


def pip_install():
    python = venv_python()
    say("upgrading pip")
    subprocess.check_call([python, "-m", "pip", "install", "--upgrade", "pip", "--quiet"])
    say("installing requirements")
    subprocess.check_call([python, "-m", "pip", "install", "-r", REQUIREMENTS, "--quiet"])
    # Stamp only after a clean install so a failed or interrupted install is
    # retried on the next start instead of leaving a venv with missing deps.
    with open(STAMP, "w") as fh:
        fh.write(requirements_hash() + "\n")


def _in_venv():
    return os.path.realpath(sys.prefix) == os.path.realpath(VENV_DIR)


def _check_ownership():
    if not hasattr(os, "geteuid") or os.geteuid() != 0 or not os.path.exists(VENV_DIR):
        return
    if os.stat(VENV_DIR).st_uid != 0:
        fail("running as root with a venv owned by another user (%s); run as that user, "
             "or set VA_PT_VENV to a root-owned location" % VENV_DIR)


def bootstrap(system_deps=False):
    """Make sure the venv exists with current requirements, then continue under it.

    Call at import time, before any third-party or project import. Returns when
    the current interpreter is the venv's and its requirements are current;
    otherwise prepares the venv and re-execs. ``system_deps`` also checks for the
    tor binary and venv support and apt-installs them when missing.
    """
    if _in_venv() and requirements_current():
        return
    _check_ownership()
    if not _in_venv() and os.environ.get(SENTINEL) == "1":
        fail("re-exec into %s did not take effect, refusing to loop" % venv_python())
    if system_deps:
        ensure_system_deps()
    if not os.path.exists(venv_python()) or not requirements_current():
        say("preparing the darkweb-recon runtime in %s" % VENV_DIR)
        make_venv()
        try:
            pip_install()
        except subprocess.CalledProcessError as exc:
            fail("dependency install failed (exit %s), check network access to PyPI and re-run"
                 % exc.returncode)
        say("runtime ready, continuing")
    if _in_venv():
        return  # already the venv interpreter; the fresh packages import from here
    env = dict(os.environ)
    env[SENTINEL] = "1"
    sys.stdout.flush()
    sys.stderr.flush()
    os.execve(venv_python(), [venv_python(), os.path.abspath(sys.argv[0])] + sys.argv[1:], env)


def make_dirs():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(TOR_DATA_DIR, exist_ok=True)
    print("data dir %s" % DATA_DIR)
    print("tor dir  %s" % TOR_DATA_DIR)


SERVICE_TEMPLATE = """[Unit]
Description=darkweb recon console
After=network-online.target tailscaled.service
Wants=network-online.target

[Service]
Type=simple
User=%(user)s
WorkingDirectory=%(root)s
# Root-run (+, - ignores absent units): keep the distro tor service off so the
# console's own managed tor is the only tor on the box.
ExecStartPre=+-/bin/systemctl disable --now tor.service tor@default.service
# Let the service user request the node's Tailscale certificate without root.
ExecStartPre=+-/bin/sh -c 'command -v tailscale >/dev/null && tailscale set --operator=%(user)s'
ExecStart=%(python)s run.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
"""


def systemd_unit():
    return SERVICE_TEMPLATE % {
        "user": getpass.getuser(),
        "root": ROOT,
        "python": venv_python(),
    }


def summary():
    python = venv_python()
    print("")
    print("install complete")
    print("")
    print("the entry scripts re-exec into %s on their own" % python)
    print("")
    print("create the first admin")
    print("    python3 manage.py create-admin --username admin")
    print("")
    print("start the console")
    print("    python3 run.py")
    print("    then open https://<this node's MagicDNS name>:8443 from any device on the tailnet")
    print("    (one-time setup: enable HTTPS certificates for the tailnet in the Tailscale admin")
    print("    console under DNS, and run: sudo tailscale set --operator=$USER)")
    print("")
    print("run an ephemeral manual search")
    print("    python3 search.py --term \"acme corp\" --engagement acme")
    print("")
    print("run it as a systemd service that stays up and restarts")
    print("    python install.py --service | sudo tee /etc/systemd/system/darkweb-recon.service")
    print("    sudo systemctl daemon-reload")
    print("    sudo systemctl enable --now darkweb-recon")


def main():
    check_not_root()
    check_python()
    ensure_system_deps()
    make_venv()
    pip_install()
    make_dirs()
    warn_tor_conflict()
    summary()


if __name__ == "__main__":
    if "--service" in sys.argv:
        print(systemd_unit())
    else:
        main()
