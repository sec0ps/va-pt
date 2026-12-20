# darkweb-recon

darkweb-recon is Tor-based dark web reconnaissance for authorized OSINT and VAPT (vulnerability assessment and penetration testing) engagements. A multi-user web console runs targeted hunts and scheduled monitoring for client exposure, then scores and classifies what comes back so each result reads as something to act on. A CLI covers one-off searches. Every fetch goes through a managed Tor instance with a separate circuit per workspace and per source.

## Warning

This tool fetches hostile content from onion services. Run it inside a dedicated research VM or a segmented network, because the VM is the isolation boundary and nothing wrapped around the tool replaces it. Do not run it on a host you care about. Deployment is `install.py` plus an optional systemd unit. There is no container image by design, because a container is packaging and does not isolate anything.

## How it works

One console daemon starts Tor, a bounded worker pool, the APScheduler engine and a waitress-served Flask console together. A run queries the selected sources in parallel. Each source gets its own Tor circuit and runs its queries one after another so no single engine gets hammered. Results are deduplicated per workspace on a normalized URL, so the same onion returned by three engines becomes one finding with three sources of provenance. Provenance records which source returned a URL for which query. It is kept separate from content matches, which record the watch terms actually found in the title, the snippet or the fetched page. A URL an engine returned for a query is not by itself evidence that the term is on the page.

Every run keeps its own result set, so a hunt's page shows what that hunt found even when most of the URLs were already known. A source that fails is counted and logged on the run page and the rest of the run continues. A run that starts while Tor is down still runs any source configured to go direct, and fails cleanly if none are.

## Hunting and watching

The hunt bar at the top of a workspace runs one query right away against every enabled search source, or against the sources you tick. It opens a run page that fills in as each source returns. All of the workspace's enabled watch terms still match against the hunt's results, so the credential and email extractors already in place catch whatever the hunt surfaces. Ticking "keep as a watch term" adds the query to the workspace so scheduled runs repeat it. Each watch term can also be run on its own from its row on the Watch terms tab.

The "Seed from a profile" form on the Watch terms tab turns a client profile into a full term set. A domain becomes a domain term, an `@domain` email term and an `@domain` credential term. An email address becomes an email term and a credential term. Names, executives, handles, product names, public IPs and card BINs (bank identification numbers) each become the matching term type. To look for exposure of yourself, create a personal workspace and seed it the same way.

Schedules run every enabled term against the selected sources hourly, daily, weekly, monthly, on a custom interval or on a cron expression.

## Watch terms and matching

Terms with a value drive the queries sent to sources. Every enabled term is then matched against the title, the snippet and the fetched page body of each result. Body fetches are capped per run by `body_match_cap`.

- **literal** matches the exact phrase, case-insensitive. Multi-word values are sent to engines in quotes.
- **any** matches each word of the value on word boundaries. It is sent unquoted for broad surfacing.
- **regex** is a regular expression. It only matches results and is never sent to a source.
- **domain, email, ipv4, ipv6, credential, card, btc, eth, hash** are entity extractors. With a value they match that value. Left blank they extract every value of their type. A credential term valued `@acme.com` matches every account on that domain.

Credential and card matches are masked at rest by default. Set `CREDENTIAL_MASK=false` to unmask them.

## Scoring and response actions

Every finding gets a category and a score from 0 to 100. The category is one of leak site, access broker, credential dump, market, forum, paste or other. A source can declare it (ransomware.live results are always leak sites) or keyword evidence in the title, snippet and page body decides it. The score comes from three things. The first is what matched, where credential pairs and card numbers weigh the most, then client email addresses, then the client's name or domain. A match on a blank extract-all term counts half because an email address on a page is not evidence about the client. The second is the category, where leak sites and access-broker offers weigh the most. The third is corroboration, which adds a little for each extra source that independently returned the URL. A finding with no content match stays below 20 because it is provenance only. A client-specific match on a leak site or in an access-broker offer is always critical.

Severity bands are critical at 80 and above, high at 60, medium at 40, low at 20 and info below 20. Each finding page lists recommended response steps for its category and match types, and analysts can attach notes. Analyzing a site crawls more of it, matches every watch term again and recalculates the score.

## Sources

Built-in sources are queried over Tor.

| Source | What it covers |
| --- | --- |
| ahmia | Ahmia's filtered onion index |
| torch | Torch through its Ivory Search ajax endpoint |
| excavator | Excavator, with its search form discovered at runtime |
| tor66 | Tor66 Deep Search |
| onionlive | onion.live Deep Search |
| ransomwarelive | ransomware.live victim claims from ransomware and extortion data-leak sites. Disabled until configured. |

Disabled template presets ship for Haystak, OnionLand Search, TorDex, a Torch mirror and Ahmia's onion service. Their addresses come from public 2026 directories. Probe each one before enabling it, because onion addresses and page markup change.

General onion search engines index landing pages well. They rarely crawl forum threads or leak-site victim posts, and they never reach anything behind a login. Three source types cover that gap and are created from the Sources page with no code.

**ransomware.live** answers whether a client has been posted to a leak site. Set a free PRO API key from my.ransomware.live, which permits business use. Without a key the source falls back to the keyless v2 API, which is personal-use only and rate limited to about one request a minute per endpoint. The source paces its own calls. It goes direct by default because the API is authenticated and its CDN (content delivery network) routinely challenges Tor exits.

**Template** sources add any onion search engine or a board's own search. Give a search URL with `{q}` where the query goes, for example `{base}/search?q={q}`. Set the result target to `site` for a forum, paste site or market search so links on that host become findings. If the board requires an account, paste your own session cookie. Secrets are write-only in the console and are never rendered back. CSS selectors for the result container, link, title and snippet are optional because the fallback parser handles most engines.

**URL watch** sources fetch a fixed list of pages on every full or scheduled run. Use them for a leak site's victim index, a board's newest-threads page, a paste feed or a vendor page. They can follow matching same-host links one level deep. Only pages that match a watch term become findings.

New plugin types are one file under `sources/` with a `@register` decorator. The plugin declares its own label, endpoint, console fields and secrets, so the registry, database seed and console pick it up without other edits.

## Evidence

Dark web pages change and disappear, so the console keeps proof of what a page showed when it was matched. When a run records new content matches on a finding, the worker fetches the page again and stores a capture under `data/evidence/ws<id>/f<id>/<UTC time>/`. It also captures after a site analysis, and the finding page has a "Capture evidence now" button. Each capture holds the raw response as served, its visible text, an inert snapshot with every matched value highlighted, a PNG screenshot of that snapshot and a JSON record. The record carries the capture time, URL, HTTP status, sha256 digests of the raw response and the screenshot, and whether each matched value was on the page at that moment. A page that could not be fetched is recorded as unreachable at that time.

The screenshot is rendered from the sanitized snapshot by headless Chromium with JavaScript off, the browser offline and every request blocked. Images and media are removed before rendering, so nothing from the site is ever loaded or stored as a picture. With `CREDENTIAL_MASK` on, password halves of credential pairs are masked in the snapshot and screenshot. The raw response is kept exactly as served because it is what the digest proves, and the evidence folders are readable only by the console user. Chromium is downloaded on first use. If the box lacks its system libraries, the capture is kept without a screenshot and the log gives the install command. `evidence_capture`, `evidence_screenshots` and `evidence_per_job` are on the Settings page. Exports carry the latest capture's time and digests, and purging or deleting a workspace removes its evidence folders.

Matches are re-verified two ways. At every start, stored matches that the current matchers could not have produced (left by older versions, such as a credential match with no password) are removed and the findings re-scored. A site analysis replaces a finding's watch-term matches with the ones found in its title, snippet and crawled pages now.

## Exports and alerts

The Export and manage tab on a workspace downloads CSV, JSON or DefectDojo Generic Findings Import JSON. Dismissed findings are left out. The DefectDojo export also skips info findings with no content match and carries the recommended actions in the mitigation field.

Set `alert_webhook_url` under Settings to post each new finding at or above `alert_min_severity` to Slack, Teams or any endpoint that accepts JSON. The payload carries a `text` field plus structured fields. Each finding alerts once, and the webhook is called directly because it is the operator's own endpoint.

## Install

The tool requires Linux with Python 3.9 or newer and apt for the system packages.

There is no separate install step to remember. Every entry script (`run.py`, `manage.py`, `search.py` and `engine_probe.py`) checks its runtime before importing anything else. When the venv at `~/.cache/va-pt/venvs/darkweb-recon` (or under `VA_PT_VENV`) is missing, it builds the venv and installs `requirements.txt`, then re-execs itself under the venv interpreter with the same arguments and carries on. A sha256 stamp of `requirements.txt` is kept inside the venv, so a changed requirements file is installed on the next start. An interrupted install leaves no stamp and is retried. `run.py` also checks for the tor binary and venv support and apt-installs them with a sudo prompt when either is missing. Setup messages go to stderr, so `search.py --json` output stays clean on a first run.

The venv is owned by the operator and nothing in this tool needs root. A root process refuses to re-exec into a venv owned by another user, because an interpreter on a user-writable path is a local privilege-escalation surface. `data/` is kept at mode 0700 and the database at 0600 because they hold findings, source session cookies and API keys.

`install.py` still does the full setup in one pass for a new box. It installs the system packages, builds the venv, installs the requirements and creates `data/` and `tordata/`.

```
cd va-pt/darkweb-recon
python3 install.py
```

## Running

Create the first admin and start the console.

```
python3 manage.py create-admin --username admin
python3 run.py
```

The console serves HTTPS on the node's Tailscale address by default. On start it waits up to `tailscale_wait` seconds for Tailscale to be running, has tailscaled issue the node's Let's Encrypt certificate with `tailscale cert` into `data/tls` (directory 0700, key 0600), and binds only the node's Tailscale IPv4 on the port from `console_bind` (8443 by default). Open it from any device on the tailnet at `https://<node>.<tailnet>.ts.net:8443`. Before anything else starts, the console checks that the port is free. If another service holds it and `run.py` is running in a terminal, the console asks for a port, offering the next free one as the default. It checks your choice is free and saves it as `console_bind` so later starts use it. Under systemd there is no terminal, so it stops and names a free port to set instead. The certificate is checked twice a day and a renewed one is loaded into the running server without a restart. Session cookies are marked Secure and responses carry HSTS. Nothing in tailscaled's configuration is changed.

HTTPS certificates must be enabled for the tailnet in the Tailscale admin console under DNS, with MagicDNS on. Requesting the certificate needs root or the tailscale operator. On the first start the console makes your user the operator with `sudo tailscale set --operator=$USER`, prompting for sudo in a terminal, then retries. It does not replace an operator that is already set to a different user. The systemd unit sets the operator as root before each start. If the certificate still cannot be issued, the console refuses to start and prints the fix. It never falls back to plain HTTP on another interface.

`console_tls` selects the mode and can be set in the environment (`CONSOLE_TLS`) or on the Settings page. `tailscale` is the default. `files` serves `console_bind` with your own certificate from `tls_cert_file` and `tls_key_file`. `off` restores plain HTTP on `console_bind` for a box without Tailscale. All of these are restart settings.

Existing databases upgrade in place on start. Findings from before the scoring layer are scored at startup, and runs interrupted by a restart are marked failed.

The console runs its own Tor and only while it is running. Nothing else in the toolkit uses Tor. Installing the distro tor package starts a system service on ports 9050 and 9051, so `install.py` disables that service right after installing the package. If the console finds the system service holding the ports anyway, it stops and disables it with `systemctl disable --now tor` (through sudo when not root) and carries on. A leftover Tor from a crashed run, or one started by hand under your user, is terminated. Any other process on those ports is left alone and the console refuses to start with the holder named. Set `tor_stop_conflicts` to false to turn this off, or move the console to other ports with `TOR_SOCKS_PORT` and `TOR_CONTROL_PORT`.

## Command line

`search.py` runs an ephemeral search that is not persisted. It queries every enabled source in parallel by default and prints results scored with the console's rules. It attaches to the console's running Tor when the console is up.

```
python3 search.py --term "acme corp" --term acme.com --type literal
python3 search.py --term acme.com --type domain --source ransomwarelive --source haystak --json
```

`engine_probe.py` tests any configured source in isolation, enabled or not, and classifies the outcome as unreachable, reachable but empty, parser drift or hits. The console's Probe button on the Sources page runs the same check.

```
python3 engine_probe.py --list
python3 engine_probe.py --term "wiki" --engine tor66 --engine haystak
```

Use `--tor-mode launch` to bring up a separate Tor when the console is stopped, and `--connect-timeout` to give a slow onion more time before it is reported dead.

## Console workflow

Admins manage users, workspaces, sources, settings, terms and schedules. Operators are scoped to the workspaces assigned to them. Within a workspace you can do the following.

- Hunt for a specific value, or run a single watch term on its own.
- Seed watch terms from a client or personal profile, and add, edit, toggle or delete them in place.
- Schedule recurring runs.
- Filter findings by severity, category, status, text and content matches, sort them by score or date, and confirm, dismiss or reset them one at a time or in bulk. Dismissing takes a finding out of the list and out of exports. It is kept in the database so the next run recognizes the URL and does not bring it back as new. The status filter's dismissed option shows them again, with a Restore button on each.
- Open a finding for its score, recommended actions, content matches, provenance, source details, analyst notes, an on-demand same-host analysis and an inert HTML snapshot fetched server-side with the source's session cookie.
- Export findings, purge all findings while keeping terms and schedules, or delete the workspace. Purge and delete each require typing the workspace name.

## Run as a service

Generate a systemd unit for this box and install it.

```
python install.py --service | sudo tee /etc/systemd/system/darkweb-recon.service
sudo systemctl daemon-reload
sudo systemctl enable --now darkweb-recon
```

The unit runs as your user, starts after `tailscaled`, restarts on failure and starts at boot. Before each start it disables the distro tor service as root, so the console's Tor is the only one on the box. On stop it signals `run.py`, which tears down the scheduler, the worker pool and Tor. Watch it with `journalctl -u darkweb-recon -f`.

## Management CLI

```
python3 manage.py create-admin --username admin
python3 manage.py create-user --username analyst --role operator
python3 manage.py list-users
python3 manage.py reset-password --username admin
python3 manage.py delete-user --username analyst
python3 manage.py purge-users
python3 manage.py create-workspace --name acme --client "Acme Corp"
python3 manage.py list-workspaces
python3 manage.py delete-workspace --name acme
python3 manage.py assign --username analyst --workspace acme
```

`reset-password` prompts twice for the new password, so it stays out of shell history, and re-enables a disabled account. `purge-users` deletes every account after you type `purge` to confirm (`--yes` skips the prompt). Workspaces, findings and run history are kept, and the next step is `create-admin`. `delete-workspace` removes a workspace with its terms, schedules, runs, findings and analyses after you type its name. Restart a running console afterwards so its scheduler drops the deleted workspace's schedules. In the console, admins delete a workspace from the Delete link on the Overview page or the Export and manage tab, which removes its schedules immediately.
