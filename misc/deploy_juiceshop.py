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
# Purpose: Lifecycle manager for an OWASP Juice Shop target on a Docker macvlan
#          network. Provides up/down/restart/status actions with an
#          autodetected LAN parent and IP, its own host<->container macvlan
#          shim so the Docker host can reach the target without disturbing the
#          Metasploitable2 shim, reuse of the existing pentest_lan network when
#          it matches the current parent and subnet, an HTTP readiness probe
#          that reports the running Juice Shop version, and JSON-backed state
#          so the target can be torn down and re-added on a stable IP.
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
"""
deploy_juiceshop.py

Lifecycle manager for bkimminich/juice-shop on a Docker macvlan ("bridged")
network. The target owns a real IP on the LAN and serves the application on
TCP 3000. A dedicated host->container macvlan shim (juiceshop-shim) lets the
Docker host itself reach it. A small JSON state file records the deployment so
the container can be removed and re-added on the SAME IP.

The script shares the pentest_lan macvlan network with deploy_metasploitable.py
when that network already exists on the same parent and subnet, so both targets
sit on one lab segment. It never rebuilds a network another container is using
unless --force is given, and it uses its own shim interface so running either
script does not remove the other's route.

Restarting or re-adding the container resets Juice Shop to a clean state: the
application keeps its database and solved challenges inside the container.

Target host: Ubuntu 22.04 (jammy). Python 3, standard library only.

Actions:
    up        deploy or re-add the target            (default)
    down      remove the container, keep net + shim  (fast re-add)
    down --purge   also remove shim and state, and the network if unused
    restart   remove the container and redeploy (clean application state)
    status    show current state

    deploy / teardown are accepted as aliases for up / down.

Examples:
    sudo python3 deploy_juiceshop.py
    sudo python3 deploy_juiceshop.py up --ip 192.168.50.40
    sudo python3 deploy_juiceshop.py up --tag v19.0.0
    sudo python3 deploy_juiceshop.py up --unsafe
    sudo python3 deploy_juiceshop.py restart
    sudo python3 deploy_juiceshop.py status
    sudo python3 deploy_juiceshop.py down --purge

Notes:
  * macvlan needs a WIRED parent in promiscuous mode. On Wi-Fi most APs drop
    the spoofed MACs and the target is unreachable; the parent is checked and
    a warning is printed if it is wireless.
  * --unsafe starts Juice Shop with NODE_ENV=unsafe, which turns off the
    application's safety mode. In a container, safety mode otherwise disables
    the challenges that can harm the host running the application. Use it only
    on an isolated lab segment.
  * The host<->container shim is ephemeral (gone on reboot). Re-run `up` to
    recreate it.
  * Juice Shop takes 20 to 90 seconds to finish starting after the container
    is up. The readiness probe waits up to --ready-timeout seconds.
"""

import argparse
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

DEFAULT_IMAGE = "bkimminich/juice-shop"
DEFAULT_TAG = "latest"
DEFAULT_NETWORK = "pentest_lan"
DEFAULT_CONTAINER = "juiceshop"
DEFAULT_PORT = 3000
SHIM_IF = "juiceshop-shim"
OTHER_SHIMS = ("macvlan-shim",)          # created by deploy_metasploitable.py
STATE_FILE = "/var/lib/juiceshop-deploy.json"
LOG_FILE = "/var/log/deploy_juiceshop.log"

log = logging.getLogger("juiceshop")


# --------------------------------------------------------------------------- #
# infra helpers
# --------------------------------------------------------------------------- #
def setup_logging():
    log.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S")

    console = logging.StreamHandler(sys.stdout)
    console.setLevel(logging.INFO)
    console.setFormatter(fmt)
    log.addHandler(console)

    try:
        fileh = logging.FileHandler(LOG_FILE)
    except OSError:
        fileh = logging.FileHandler("deploy_juiceshop.log")
    fileh.setLevel(logging.DEBUG)
    fileh.setFormatter(fmt)
    log.addHandler(fileh)


def run(cmd, check=True, capture=True, timeout=None, env=None):
    """Run a command. Captures and logs output unless capture=False (live)."""
    log.debug("exec: %s", " ".join(cmd))
    try:
        proc = subprocess.run(
            cmd, capture_output=capture, text=True, timeout=timeout, env=env
        )
    except subprocess.TimeoutExpired:
        log.error("timeout after %ss: %s", timeout, " ".join(cmd))
        raise
    if capture and proc.stdout:
        log.debug(proc.stdout.strip())
    if check and proc.returncode != 0:
        log.error("failed (%d): %s", proc.returncode, " ".join(cmd))
        if capture and proc.stderr:
            log.error(proc.stderr.strip())
        raise subprocess.CalledProcessError(proc.returncode, cmd,
                                            proc.stdout, proc.stderr)
    return proc


def die(msg):
    log.error(msg)
    sys.exit(1)


def reexec_as_root():
    if os.geteuid() != 0:
        print("elevating with sudo...")
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)


# --------------------------------------------------------------------------- #
# state file
# --------------------------------------------------------------------------- #
def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def save_state(path, data):
    try:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        log.debug("state written to %s", path)
    except OSError as exc:
        log.warning("could not write state file %s: %s", path, exc)


def clear_state(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


# --------------------------------------------------------------------------- #
# host / docker checks
# --------------------------------------------------------------------------- #
def check_os():
    try:
        data = open("/etc/os-release").read()
    except FileNotFoundError:
        log.warning("cannot read /etc/os-release; proceeding")
        return
    if "Ubuntu" not in data:
        log.warning("host does not look like Ubuntu; proceeding anyway")
    elif 'VERSION_ID="22.04"' not in data:
        log.warning("host is not Ubuntu 22.04; proceeding anyway")


def ensure_docker(skip_install):
    if shutil.which("docker"):
        if run(["docker", "info"], check=False).returncode == 0:
            return
        log.info("docker installed but daemon down; starting it")
        run(["systemctl", "enable", "--now", "docker"], check=False)
        if run(["docker", "info"], check=False).returncode == 0:
            return
        die("docker daemon will not start; check `systemctl status docker`")

    if skip_install:
        die("docker not found and --skip-docker-install was set")

    log.info("docker not found; installing docker.io from the Ubuntu repos")
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    run(["apt-get", "update"], capture=False, env=env, timeout=600)
    run(["apt-get", "install", "-y", "docker.io"], capture=False, env=env,
        timeout=1800)
    run(["systemctl", "enable", "--now", "docker"])
    if run(["docker", "info"], check=False).returncode != 0:
        die("docker install completed but daemon is not responding")


# --------------------------------------------------------------------------- #
# network discovery
# --------------------------------------------------------------------------- #
def is_wireless(iface):
    return (os.path.isdir(f"/sys/class/net/{iface}/wireless")
            or os.path.exists(f"/sys/class/net/{iface}/phy80211"))


def detect_network(iface_override):
    """Return (iface, ipaddress.network, gateway) from the default route."""
    out = run(["ip", "-o", "route", "show", "default"]).stdout.strip()
    routes = []
    for line in out.splitlines():
        m = re.search(r"default via (\S+) dev (\S+)", line)
        if m:
            routes.append((m.group(1), m.group(2)))
    if not routes:
        die("no default route found; pass --interface, --subnet and --gateway")

    gw, iface = routes[0]
    for g, i in routes:                       # prefer a wired uplink
        if not is_wireless(i):
            gw, iface = g, i
            break
    if iface_override:
        iface = iface_override

    addr = run(["ip", "-o", "-f", "inet", "addr", "show", "dev", iface]).stdout
    m = re.search(r"inet (\S+)", addr)
    if not m:
        die(f"interface {iface} has no IPv4 address")
    network = ipaddress.ip_interface(m.group(1)).network
    return iface, network, ipaddress.ip_address(gw)


def network_details(name):
    p = run(["docker", "network", "inspect", name, "--format",
             "{{.Driver}}|{{index .Options \"parent\"}}|"
             "{{range .IPAM.Config}}{{.Subnet}}|{{.Gateway}}{{end}}"],
            check=False)
    if p.returncode != 0:
        return None
    parts = p.stdout.strip().split("|")
    if len(parts) != 4:
        return None
    return {"driver": parts[0], "parent": parts[1], "subnet": parts[2],
            "gateway": parts[3]}


def resolve_network(args, state):
    """CLI overrides win; else reuse saved state; else follow an existing
    pentest_lan macvlan (shared with Metasploitable2); else autodetect."""
    overrides = args.interface or args.subnet or args.gateway
    if state and not overrides:
        return (state["parent"],
                ipaddress.ip_network(state["subnet"]),
                ipaddress.ip_address(state["gateway"]))

    if not overrides and network_exists(args.network_name):
        d = network_details(args.network_name)
        if d and d["driver"] == "macvlan" and d["parent"] and d["subnet"] \
                and d["gateway"]:
            log.info("following existing %s network (parent=%s subnet=%s)",
                     args.network_name, d["parent"], d["subnet"])
            return (d["parent"], ipaddress.ip_network(d["subnet"]),
                    ipaddress.ip_address(d["gateway"]))

    iface, network, gateway = detect_network(args.interface)
    if args.subnet:
        network = ipaddress.ip_network(args.subnet, strict=False)
    if args.gateway:
        gateway = ipaddress.ip_address(args.gateway)
    return iface, network, gateway


def ip_in_use(ip, iface):
    if run(["ping", "-c", "1", "-W", "1", str(ip)], check=False).returncode == 0:
        return True
    if shutil.which("arping"):
        r = run(["arping", "-c", "1", "-w", "1", "-I", iface, str(ip)],
                check=False)
        return r.returncode == 0
    return False


def addresses_held_by_lab(network_name):
    """Addresses already assigned on the lab network or to any lab shim, so a
    new pick never collides with Metasploitable2 or its shim even if they are
    not answering ping at this moment."""
    held = set()
    p = run(["docker", "network", "inspect", network_name, "--format",
             "{{range .Containers}}{{.IPv4Address}} {{end}}"], check=False)
    if p.returncode == 0:
        for item in p.stdout.split():
            try:
                held.add(ipaddress.ip_interface(item).ip)
            except ValueError:
                pass
    for shim in (SHIM_IF,) + OTHER_SHIMS:
        out = run(["ip", "-o", "-f", "inet", "addr", "show", "dev", shim],
                  check=False).stdout
        for m in re.finditer(r"inet (\S+)", out):
            held.add(ipaddress.ip_interface(m.group(1)).ip)
    return held


def first_free_ip(network, gateway, iface, exclude=()):
    """Probe host addresses in random order and return the first free one."""
    skip = {gateway} | set(exclude)
    candidates = [ip for ip in network.hosts() if ip not in skip]
    random.shuffle(candidates)
    tried = 0
    for ip in candidates:
        if not ip_in_use(ip, iface):
            return ip
        tried += 1
        if tried >= 30:                       # bound the probe time
            break
    die("could not find a free IP in the subnet; specify --ip explicitly")


# --------------------------------------------------------------------------- #
# docker primitives
# --------------------------------------------------------------------------- #
def network_exists(name):
    names = run(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split()
    return name in names


def container_state(name):
    p = run(["docker", "inspect", "-f", "{{.State.Status}}", name], check=False)
    return p.stdout.strip() if p.returncode == 0 else None


def container_ip_addr(name):
    p = run(["docker", "inspect", "-f",
             "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name],
            check=False)
    val = p.stdout.strip()
    return val if (p.returncode == 0 and val) else None


def image_present(image):
    return run(["docker", "image", "inspect", image], check=False).returncode == 0


def containers_on_network(name):
    p = run(["docker", "network", "inspect", name, "--format",
             "{{range .Containers}}{{.Name}} {{end}}"], check=False)
    if p.returncode != 0:
        return []
    return p.stdout.split()


def ensure_network(name, network, gateway, iface, force, container):
    if network_exists(name):
        d = network_details(name)
        mismatch = (d is None or d["driver"] != "macvlan"
                    or d["parent"] != iface or d["subnet"] != str(network))
        if not mismatch and not force:
            log.info("macvlan network %s already exists (parent=%s subnet=%s); "
                     "reusing", name, d["parent"], d["subnet"])
            return

        others = [c for c in containers_on_network(name) if c != container]
        if others and not force:
            die(f"network {name} does not match parent={iface} "
                f"subnet={network} and is in use by {', '.join(others)}. "
                f"Deploy with the same --interface/--subnet as those "
                f"containers, or re-run with --force to rebuild it (this "
                f"removes {', '.join(others)}).")

        log.warning("rebuilding macvlan network %s on parent %s", name, iface)
        for c in containers_on_network(name):
            run(["docker", "rm", "-f", c], check=False)
            log.info("removed container %s from %s", c, name)
        run(["docker", "network", "rm", name], check=False)

    run(["docker", "network", "create", "-d", "macvlan",
         "--subnet", str(network), "--gateway", str(gateway),
         "-o", f"parent={iface}", name])
    log.info("created macvlan network %s on parent %s", name, iface)


def deploy_container(name, image, network, ip, port, unsafe, force):
    state = container_state(name)
    if state and force:
        run(["docker", "rm", "-f", name], check=False)
        state = None

    if state == "running":
        log.info("container %s already running", name)
        return
    if state in ("exited", "created"):
        log.info("starting existing container %s", name)
        run(["docker", "start", name])
        return

    if not image_present(image):
        log.info("pulling %s (first run only)...", image)
        run(["docker", "pull", image], capture=False, timeout=1800)

    cmd = ["docker", "run", "-d", "--name", name,
           "--network", network, "--ip", str(ip),
           "-e", f"PORT={port}"]
    if unsafe:
        cmd += ["-e", "NODE_ENV=unsafe"]
    cmd.append(image)
    log.info("launching %s on %s as %s:%s%s", name, network, ip, port,
             " (unsafe mode)" if unsafe else "")
    run(cmd)


def wait_running(name, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if container_state(name) == "running":
            return True
        time.sleep(1)
    return False


def logs_say_ready(name, port):
    p = run(["docker", "logs", "--tail", "200", name], check=False)
    text = (p.stdout or "") + (p.stderr or "")
    return f"Server listening on port {port}" in text


# --------------------------------------------------------------------------- #
# host <-> container shim (separate from Metasploitable2's macvlan-shim)
# --------------------------------------------------------------------------- #
def shim_exists():
    return run(["ip", "link", "show", SHIM_IF], check=False).returncode == 0


def setup_shim(iface, network, container_ip, gateway, shim_override, held):
    if shim_exists():
        run(["ip", "link", "del", SHIM_IF], check=False)

    if shim_override:
        shim_ip = ipaddress.ip_address(shim_override)
    else:
        shim_ip = first_free_ip(network, gateway, iface,
                                exclude=held | {container_ip})

    run(["ip", "link", "add", SHIM_IF, "link", iface, "type", "macvlan",
         "mode", "bridge"])
    run(["ip", "addr", "add", f"{shim_ip}/32", "dev", SHIM_IF])
    run(["ip", "link", "set", SHIM_IF, "up"])
    run(["ip", "route", "replace", f"{container_ip}/32", "dev", SHIM_IF])
    log.info("shim %s up (%s) -> route to %s", SHIM_IF, shim_ip, container_ip)
    return shim_ip


def remove_shim():
    if shim_exists():
        run(["ip", "link", "del", SHIM_IF], check=False)
        log.info("removed shim %s", SHIM_IF)


# --------------------------------------------------------------------------- #
# readiness
# --------------------------------------------------------------------------- #
def http_get(url, timeout=3):
    req = urllib.request.Request(url, headers={"User-Agent": "deploy_juiceshop"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read()


def wait_ready(ip, port, name, timeout):
    """Return True once the app answers HTTP 200 from this host. Falls back to
    the container log when the host has no path to the target (--no-shim)."""
    url = f"http://{ip}:{port}/"
    deadline = time.time() + timeout
    while time.time() < deadline:
        if container_state(name) != "running":
            return False
        try:
            status, _ = http_get(url)
            if status == 200:
                return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(3)
    return False


def app_version(ip, port):
    try:
        status, body = http_get(f"http://{ip}:{port}/rest/admin/application-version")
        if status == 200:
            return json.loads(body).get("version")
    except (urllib.error.URLError, OSError, ValueError):
        pass
    return None


# --------------------------------------------------------------------------- #
# actions
# --------------------------------------------------------------------------- #
def resolve_container_ip(args, state, network, gateway, iface, name, held):
    if args.ip:
        ip = ipaddress.ip_address(args.ip)
        if ip not in network:
            die(f"--ip {ip} is not inside {network}")
        current = container_ip_addr(name)
        if ip in held and str(ip) != current:
            die(f"--ip {ip} is already assigned on the lab network")
        return ip

    if container_state(name) == "running":
        live = container_ip_addr(name)
        if live:
            log.info("container already running at %s", live)
            return ipaddress.ip_address(live)

    if state and state.get("container_ip"):
        cand = ipaddress.ip_address(state["container_ip"])
        if cand in network and cand not in held and not ip_in_use(cand, iface):
            log.info("reusing previous target IP %s", cand)
            return cand
        log.warning("previous IP %s unavailable; selecting a new one", cand)

    ip = first_free_ip(network, gateway, iface, exclude=held)
    log.info("selected target IP %s", ip)
    return ip


def cmd_up(args):
    check_os()
    ensure_docker(args.skip_docker_install)
    state = load_state(args.state_file)
    name = args.container_name
    image = f"{args.image}:{args.tag}"

    if args.force:
        run(["docker", "rm", "-f", name], check=False)

    iface, network, gateway = resolve_network(args, state)
    log.info("parent=%s subnet=%s gateway=%s", iface, network, gateway)

    if is_wireless(iface) and not args.allow_wifi:
        log.warning("parent NIC %s is WIRELESS - macvlan almost never works on "
                    "Wi-Fi (AP drops spoofed MACs). Use a wired NIC, or pass "
                    "--allow-wifi to try anyway.", iface)

    shim_enabled = not args.no_shim
    if state and not args.no_shim:
        shim_enabled = state.get("shim_enabled", True)

    ensure_network(args.network_name, network, gateway, iface, args.force, name)
    held = addresses_held_by_lab(args.network_name)
    container_ip = resolve_container_ip(args, state, network, gateway, iface,
                                        name, held)

    deploy_container(name, image, args.network_name, container_ip, args.port,
                     args.unsafe, args.force)
    if not wait_running(name):
        die(f"container {name} did not reach running state; "
            f"see `docker logs {name}`")

    shim_ip = None
    if shim_enabled:
        prev_shim = state.get("shim_ip") if state else None
        shim_ip = setup_shim(iface, network, container_ip, gateway,
                             args.shim_ip or prev_shim,
                             addresses_held_by_lab(args.network_name))

    log.info("waiting for Juice Shop to finish starting (up to %ss)...",
             args.ready_timeout)
    if shim_enabled:
        ready = wait_ready(container_ip, args.port, name, args.ready_timeout)
    else:
        deadline = time.time() + args.ready_timeout
        ready = False
        while time.time() < deadline and not ready:
            ready = logs_say_ready(name, args.port)
            time.sleep(3)

    version = app_version(container_ip, args.port) if (ready and shim_enabled) else None

    save_state(args.state_file, {
        "container": name,
        "network": args.network_name,
        "image": image,
        "parent": iface,
        "subnet": str(network),
        "gateway": str(gateway),
        "container_ip": str(container_ip),
        "port": args.port,
        "unsafe": bool(args.unsafe),
        "shim_if": SHIM_IF,
        "shim_ip": str(shim_ip) if shim_ip else None,
        "shim_enabled": shim_enabled,
        "version": version,
    })

    summary(name, container_ip, args.port, args.network_name, iface, shim_ip,
            shim_enabled, ready, version, args.unsafe, image)

    if not ready:
        sys.exit(2)


def cmd_down(args):
    state = load_state(args.state_file)
    name = args.container_name

    if container_state(name) is not None:
        run(["docker", "rm", "-f", name], check=False)
        log.info("removed container %s", name)
    else:
        log.info("container %s not present", name)

    if args.purge:
        remove_shim()
        net = (state.get("network") if state else None) or args.network_name
        if network_exists(net):
            others = containers_on_network(net)
            if others:
                log.info("network %s still used by %s; leaving it in place",
                         net, ", ".join(others))
            else:
                run(["docker", "network", "rm", net], check=False)
                log.info("removed network %s", net)
        clear_state(args.state_file)
        log.info("purge complete")
    else:
        script = os.path.basename(__file__)
        log.info("network + shim + state preserved; re-add with: sudo %s up",
                 script)


def cmd_restart(args):
    log.info("restart: removing container, then redeploying (clean app state)")
    run(["docker", "rm", "-f", args.container_name], check=False)
    cmd_up(args)


def cmd_status(args):
    state = load_state(args.state_file)
    name = args.container_name
    net = (state.get("network") if state else None) or args.network_name
    port = (state.get("port") if state else None) or args.port
    line = "-" * 56

    print("\n" + line)
    print("  OWASP Juice Shop deployment status")
    print(line)

    docker_ok = shutil.which("docker") and \
        run(["docker", "info"], check=False).returncode == 0
    if not docker_ok:
        print("  docker        : not available")
        print(line + "\n")
        return

    if network_exists(net):
        d = network_details(net)
        others = [c for c in containers_on_network(net) if c != name]
        shared = f", shared with {', '.join(others)}" if others else ""
        if d:
            print(f"  network       : {net} (parent={d['parent']} "
                  f"subnet={d['subnet']}{shared})")
        else:
            print(f"  network       : {net} present")
    else:
        print(f"  network       : {net} absent")

    cs = container_state(name)
    ip = container_ip_addr(name) or (state.get("container_ip") if state else None)
    if cs is None:
        print("  container     : absent")
    else:
        print(f"  container     : {cs} @ {ip}:{port}")
        if state and state.get("unsafe"):
            print("  mode          : unsafe (safety mode off)")

    if shim_exists():
        out = run(["ip", "-o", "-f", "inet", "addr", "show", "dev", SHIM_IF],
                  check=False).stdout
        m = re.search(r"inet (\S+)", out)
        shim_ip = ipaddress.ip_interface(m.group(1)).ip if m else "?"
        print(f"  shim          : {SHIM_IF} @ {shim_ip} -> {ip}")
        if cs == "running" and ip:
            try:
                status, _ = http_get(f"http://{ip}:{port}/")
                ok = status == 200
            except (urllib.error.URLError, OSError):
                ok = False
            print(f"  app answers   : {'yes' if ok else 'NO'}")
            if ok:
                ver = app_version(ip, port)
                if ver:
                    print(f"  version       : {ver}")
    else:
        print(f"  shim          : {SHIM_IF} absent")

    print(f"  state file    : {'present' if state else 'absent'} "
          f"({args.state_file})")
    print(line + "\n")


# --------------------------------------------------------------------------- #
# summary
# --------------------------------------------------------------------------- #
def summary(container, ip, port, network, iface, shim_ip, shim_enabled, ready,
            version, unsafe, image):
    script = os.path.basename(__file__)
    line = "=" * 64

    print("\n" + line)
    if ready:
        print("  OWASP Juice Shop is operational")
    elif shim_enabled:
        print("  Juice Shop DEPLOYED but NOT ANSWERING from this host")
    else:
        print("  Juice Shop DEPLOYED (not confirmed ready)")
    print(line)
    print(f"  Application   : http://{ip}:{port}/")
    print(f"  Image         : {image}")
    if version:
        print(f"  Version       : {version}")
    print(f"  Mode          : {'unsafe (safety mode off)' if unsafe else 'default (safety mode auto)'}")
    print(f"  Docker network: {network} (macvlan, parent {iface})")
    print(f"  Container     : {container}")
    if not shim_enabled:
        print("  Host shim     : disabled (test from another LAN host)")
    else:
        print(f"  Host shim     : {SHIM_IF} @ {shim_ip}")
        print("  Callback addr : use the shim address above for anything the")
        print("                  target must reach on this host")
    print(line)
    if not ready:
        print("  The application did not answer in time. Check, in order:")
        print(f"    1. app log      : docker logs --tail 50 {container}")
        print(f"    2. host route   : ip route get {ip}   (want dev {SHIM_IF})")
        print(f"    3. promisc mode : sudo ip link set {iface} promisc on")
        print(f"    4. still booting: sudo {script} status   (retry in a minute)")
        print(line)
    print(f"  Status        : sudo {script} status")
    print(f"  Reset app     : sudo {script} restart")
    print(f"  Remove        : sudo {script} down          (keeps net + shim)")
    print(f"  Purge         : sudo {script} down --purge")
    print(line + "\n")


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
ALIASES = {"deploy": "up", "teardown": "down"}


def parse_args():
    ap = argparse.ArgumentParser(
        description="Deploy / tear down OWASP Juice Shop on a Docker macvlan "
                    "network. Default action is 'up'.")
    ap.add_argument(
        "action", nargs="?", default="up",
        choices=["up", "deploy", "down", "teardown", "restart", "status"],
        help="up/deploy (default), down/teardown, restart, status")

    ap.add_argument("--container-name", default=DEFAULT_CONTAINER)
    ap.add_argument("--network-name", default=DEFAULT_NETWORK)
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    ap.add_argument("--tag", default=DEFAULT_TAG,
                    help="image tag to deploy, e.g. v19.0.0 (default: latest)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT,
                    help="port the application listens on (default: 3000)")
    ap.add_argument("--unsafe", action="store_true",
                    help="start with NODE_ENV=unsafe (safety mode off)")
    ap.add_argument("--ready-timeout", type=int, default=180,
                    help="seconds to wait for the app to answer (default: 180)")
    ap.add_argument("--state-file", default=STATE_FILE)

    ap.add_argument("--interface", help="macvlan parent NIC (default: autodetect)")
    ap.add_argument("--subnet", help="CIDR override, e.g. 192.168.50.0/24")
    ap.add_argument("--gateway", help="gateway override, e.g. 192.168.50.1")
    ap.add_argument("--ip", help="static IP for the target (default: autopick/reuse)")
    ap.add_argument("--shim-ip", help="static IP for the host shim (default: autopick/reuse)")
    ap.add_argument("--no-shim", action="store_true",
                    help="skip the host<->container shim")
    ap.add_argument("--allow-wifi", action="store_true",
                    help="proceed even if the parent NIC is wireless")
    ap.add_argument("--skip-docker-install", action="store_true")
    ap.add_argument("--force", action="store_true",
                    help="recreate the container, and rebuild the network if "
                         "it does not match (removes other containers on it)")
    ap.add_argument("--purge", action="store_true",
                    help="with down: also remove the shim, saved state and the "
                         "network if no other container uses it")
    return ap.parse_args()


def main():
    args = parse_args()
    reexec_as_root()
    setup_logging()

    action = ALIASES.get(args.action, args.action)
    if action == "up":
        cmd_up(args)
    elif action == "down":
        cmd_down(args)
    elif action == "restart":
        cmd_restart(args)
    elif action == "status":
        cmd_status(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("interrupted")
