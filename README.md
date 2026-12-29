# VAPT Toolkit - Vulnerability Assessment and Penetration Testing Toolkit

## Overview

The VAPT Toolkit installs, configures, and maintains a complete penetration testing environment with 50+ third-party security tools plus a growing set of custom automation frameworks written for authorized VAPT engagements. Alongside the installer it ships three standalone orchestration subsystems, a reporting and deliverable pipeline, a wireless attack framework, and a large collection of purpose-built recon, enumeration, and exploitation tools. The base environment targets Ubuntu 22.

## Repository Layout

| Path | Contents |
| --- | --- |
| `vapt-installer.py` | Menu-driven installer, updater, and category remover for the full tool environment |
| `automation/` | Deterministic network exploitation orchestrator (nmap plus Metasploit) |
| `browser-automation/` | MITM browser autopwn orchestrator (bettercap, Responder, browser_autopwn2) |
| `darkweb-recon/` | Tor-based dark web hunting and monitoring console with leak-site tracking, severity scoring and DefectDojo export |
| `tools/` | Custom recon, enumeration, exploitation, and utility scripts |
| `reporting/` | Scan-output parsers and report generators for client deliverables |
| `wireless/` | Wireless attack framework (scan, deauth/DoS, evil-twin, captive portal, handshake/PMKID, WPA3 downgrade, WEP) and interface management |
| `picket/` | Picket, RF monitoring and analysis (HackRF / PortaPack) |
| `raspbian/` | Portable/dropbox deployment scripts |
| `misc/` | Lab support tooling |

## Installation

### Prerequisites

- Ubuntu 22
- Internet connection
- A normal user account with sudo access (the installer does not run as root)

### Quick Start

```
# Clone the repository
git clone https://github.com/sec0ps/va-pt.git
cd va-pt

# Run the installer as your normal user (it calls sudo itself and refuses to run as root)
python3 vapt-installer.py
```

The installer provisions the `/vapt` directory structure, installs base system dependencies, pulls the security tool packages, optionally installs large wordlists, and provides a bulk update path to keep everything current. bettercap is pulled from the official GitHub release binary rather than built from source. Old directory layouts from previous installs are cleaned up automatically.

To remove a tool category, open the package menu (option 2), uncheck the installed category, and confirm. The installer prints the full removal plan first, then removes that category's tools, the dependencies nothing else on the host uses, and the data those tools stored, including engagement data such as loot, logs, and captures. Packages the operating system, the base install, or another tool relies on are left in place.

## Core Automation Frameworks

### Network Exploitation Orchestrator (`automation/`)

A deterministic exploitation pipeline that discovers live hosts, scans them for known-vulnerable services, corroborates the findings, and optionally fires matching Metasploit modules. The pipeline runs discover, scan, analyze, check, and fire, with a rich terminal dashboard showing live status. nmap handles discovery and detection through the vulners NSE script, and Metasploit handles exploitation over msfrpcd.

Default mode is check only, which finds and verifies without ever exploiting. autopwn mode fires reverse payloads only at candidates that checked vulnerable or likely. Runs are resumable through a JSON checkpoint, and the host firewall is snapshotted, disabled for the run so callbacks are not blocked, and restored on teardown. Configuration is zero-touch, with the msfrpcd password generated and stored at `0600` on first run.

```
# check only, the default
sudo python3 orchestrator.py 10.0.0.0/24

# autopwn against a confirmed target
sudo python3 orchestrator.py --mode autopwn 10.0.0.5

# resume an interrupted run
sudo python3 orchestrator.py --resume 10.0.0.0/24
```

### MITM Browser Autopwn (`browser-automation/`)

A standalone MITM browser autopwn orchestrator for authorized internal testing. It ties three off-the-shelf tools into one run behind a three-panel TUI and a scope guard. bettercap handles layer-two ARP spoofing plus a transparent HTTP proxy with JavaScript injection and optional DNS spoofing, Responder handles LLMNR, NBT-NS, and mDNS poisoning with SMB NetNTLM capture, and Metasploit browser_autopwn2 handles fingerprinting and exploitation.

The tool self-bootstraps a virtualenv on first run, resolves and caches dependency paths, and always strips operator addresses and the default gateway from the spoof set so the local segment cannot be blackholed. Cleartext HTTP victims get a hidden one-pixel iframe injected into rewritten responses, while HTTPS-only victims are handled through an optional DNS-spoofed lure domain that redirects to the autopwn landing.

```
# targeted run against three hosts
sudo python3 orchestrator.py -i eth0 -t 10.0.0.10,10.0.0.11,10.0.0.12 --lhost 10.0.0.5

# full subnet, self and gateway stripped automatically
sudo python3 orchestrator.py -i eth0 --full-subnet --lhost 10.0.0.5
```

### Dark Web Recon Console (`darkweb-recon/`)

Tor-based dark web reconnaissance for authorized OSINT and VAPT engagements. A multi-user Flask console runs targeted hunts and scheduled monitoring for client or personal exposure, and every fetch goes through a managed Tor instance with a separate circuit per workspace and per source. The console serves HTTPS on the node's Tailscale address with the node's own Tailscale certificate by default. Sources run in parallel and include Ahmia, Torch, Excavator, Tor66 and onion.live. The ransomware.live leak-site tracker checks whether a client has been posted as a victim. Template sources add any onion engine or a board's own search, with an optional operator session cookie. URL-watch sources fetch leak-site victim lists, board thread pages and paste feeds on every run.

Watch terms are seeded from a client profile and matched against result titles, snippets and fetched page bodies. Credential and card matches are masked at rest by default. Each finding is classified (leak site, access broker, credential dump, market, forum, paste) and scored 0 to 100 into a severity band with recommended response actions. Findings export to CSV, JSON or DefectDojo Generic Findings Import JSON, and new high-severity findings can post to a webhook. `search.py` runs an unpersisted search across every enabled source and `engine_probe.py` diagnoses a single source.

```
cd va-pt/darkweb-recon
python3 install.py
python3 manage.py create-admin --username admin
python3 run.py
```

Because this tool fetches hostile content from onion services, run it inside a dedicated research VM or a segmented network. A container is packaging, not an isolation boundary.

## Custom Tooling (`tools/`)

### Reconnaissance and OSINT

- **quick_recon.py** - Penetration testing reconnaissance automation with target profiling
- **passive_targeting.py** - Strictly passive internal target discovery that catalogs new source addresses and infers subnet CIDRs from observed broadcast, multicast, and unicast traffic
- **o365_recon_spray.py** - O365 user enumeration and password spraying with lockout detection and timing controls
- **github_toolsearch.py** - GitHub search automation for tooling and code discovery

### Enumeration

- **ad_enum.py** - Active Directory enumeration for authorized testing
- **windows_enum.py** - Windows system enumeration built on the Impacket suite
- **mdns_enum.py** - System information enumeration over mDNS
- **mysqlaudit.py** - MySQL security assessment using mysql.connector
- **dell_idrac_snmp.py** - Dell iDRAC information extraction over SNMP

### Active Directory and Credentials

- **auto_certipy.py** - Certipy wrapper chaining find, exploit, and authenticate
- **auto_john.py** - John the Ripper wrapper that locates john and wordlists, then cracks

### Exploitation

- **CVE-2024-6387.py** - Complete exploit for regreSSHion (CVE-2024-6387)
- **wsdl_auto_exploit.py** - WSDL recon with JNDI and XXE probing over DNS or TCP callbacks
- **ldap_inject_fuzzer.py** - Advanced LDAP injection fuzzer
- **cisco_tftp.py** - Cisco TFTP configuration retrieval
- **stealcookie.js** - Browser cookie extraction payload

### Network Discovery and Utilities

- **l2_broadcast.py** - Listener for layer-two broadcast and discovery traffic
- **if2cidr.py** - Convert `ifconfig`, `ip addr`, or `ipconfig` output to nmap-ready CIDRs
- **proxy_test.py** - Test whether a service is acting as an open proxy
- **tsexit.py** - Manage the Tailscale exit node
- **ap-parse.sh** - Access point capture parsing
- **wordlist.sh** - Wordlist preparation helper

## Reporting and Deliverables (`reporting/`)

- **nessus_parser.py** - Nessus file merger and report generator
- **burp_zap_parser.py** - Parse OWASP ZAP and Burp Suite reports into DOCX
- **vapt_report_parser.py** - Unified parser converting Nessus, Burp, and ZAP XML plus manual report DOCX into DOCX deliverables and DefectDojo JSON
- **zap_cleanup.py** - ZAP output normalization and noise reduction

## Wireless Attack Framework (`wireless/`)

- **wireless_attack_framework.py** - Dual-interface monitor-mode framework over the aircrack-ng suite: security-classified live scanning (OPEN / WEP / WPA-PSK / WPA2-PSK / WPA3-SAE / WPA3-MIX / WPA-ENT / OWE), a queued set of deauth/DoS (mdk4), evil-twin and captive-portal, WPA/WPA2 handshake and PMKID capture, a WPA3 WPA2-downgrade rogue, and WEP attacks - with host-state snapshot/restore and persistent 0600 loot
- **eap_rogue.py** - EAP / WPA-Enterprise credential-capture rogue AP (eaphammer front end) with optional hostile-portal AD credential capture, for 802.1X networks that expose no PSK to capture via a 4-way handshake
- **wireless-connect.py** and **wireless-mgmt.py** - Wireless interface and connection management

## Lab and Misc (`misc/`)

- **deploy_metasploitable.py** - Deploy and tear down Metasploitable2 on a Docker macvlan for lab targets

## Installed Tool Categories

The installer provisions a broad third-party tool set across the following categories.

| Category | Tools |
| --- | --- |
| Exploitation | Metasploit, Merlin, Impacket |
| Privilege Escalation | PEASS-ng (linPEAS, winPEAS), pspy |
| Pivoting | ligolo-ng, chisel (proxy plus Linux and Windows agents) |
| Web Application | Nikto, XSStrike, Dirsearch, FFUF, Kiterunner, OWASP ZAP, SQLMap, testssl.sh |
| Network Scanning | Nmap, Masscan, Nuclei, Amass |
| Active Directory | BloodHound CE, PowerSploit, Rubeus, Certipy, Impacket suite |
| Mobile Security | MobSF, Objection, jadx, Apktool, adb |
| Cloud Security | Trivy, Checkov, Pacu, ScoutSuite |
| Entra ID | ROADtools (roadrecon, roadtx), AzureHound |
| Secrets Discovery | TruffleHog |
| Credentials | John the Ripper, Hashcat, SecLists |
| OSINT | theHarvester, Recon-ng, SpiderFoot, gowitness, EyeWitness |
| MITM and Capture | bettercap, Responder |
| Wireless | aircrack-ng suite, Kismet, mdk4, eaphammer, hcxtools |

### BloodHound Community Edition

The toolkit installs SpecterOps' `bloodhound-cli`, which runs BloodHound CE as Docker containers. Docker is off at boot by default on toolkit hosts, so start it first:

```
sudo systemctl start docker
bloodhound-cli install
```

The console listens on `127.0.0.1:8080`, the same port ZAP and Burp use by default, so stop it with `bloodhound-cli down` or move the proxy when running both. Collect with `bloodhound-ce-python`, NetExec, or AzureHound. The Legacy `bloodhound-python` collector and its data are not compatible with CE.

### Retired tools

Covenant, SILENTTRINITY, DeathStar, ADFSpray, spraykatz, dnsmap, scrying, and BloodHound Legacy are no longer installed. If any are present, the package menu and Update Toolsets offer to remove them.

## Professional Services

### Red Cell Security, LLC

For enterprise deployments, custom integrations, or professional security assessments:

- **Email**: <operations@redcellsecurity.org>
- **Website**: [www.redcellsecurity.org](http://www.redcellsecurity.org)
- **Services**: Custom RF security solutions, threat hunting, defensive countermeasures

## Authorization and Disclaimer

This toolkit is intended for authorized security testing only. Users are responsible for ensuring compliance with all applicable laws and regulations. Unauthorized use of these tools may violate local, state, federal, and international laws.

This software is provided "as-is," without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the authors or copyright holders be liable for any claim, damages, or other liability, whether in an action of contract, tort, or otherwise, arising from, out of, or in connection with the software or the use or other dealings in the software.

## License and Copyright

**Company**: Red Cell Security, LLC
**Email**: <operations@redcellsecurity.org>
**Website**: [www.redcellsecurity.org](http://www.redcellsecurity.org)

© 2026 Red Cell Security, LLC. All rights reserved.

**License**: MIT License. You are free to use, modify, and distribute this software in accordance with the terms of the license.

## Support Development

If you find this project valuable for your security operations:

[![Donate](https://img.shields.io/badge/Donate-PayPal-blue.svg)](https://paypal.me/sec0ps)
