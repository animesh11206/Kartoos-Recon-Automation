# Kartoos

**Kartoos** is a containerized, 7-stage automated reconnaissance and vulnerability scanning pipeline built for penetration testers and security researchers. It chains industry-standard open-source security tools behind unified target validation, centralized API configuration, calibrated scan profiles (`--quick`, `standard`, `--deep`), per-host structured outputs, and a clean single-line live terminal UI.

> **Authorization Notice:** Only run Kartoos against domains and assets for which you have explicit permission to test.

Kartoos turns a collection of standalone tools into one repeatable workflow. It discovers an authorized target's public attack surface, verifies web endpoints, and stores results in consolidated and per-host files so you can review what each stage found.

### Pipeline at a glance

```mermaid
flowchart LR
    A[Target validation] --> B[01 Discovery]
    B --> C[02 Infrastructure]
    C --> D[03 Ports and services]
    D --> E[04 Crawling and content discovery]
    E --> F[05 HTTP verification]
    F --> G[06 Screenshots]
    G --> H[07 Vulnerability checks]
```

The scan profile controls how much work each stage performs. `--quick` reduces scan breadth and timeouts; the default profile balances coverage and runtime; `--deep` enables broader enumeration and checks. Add `--low-bandwidth` to cap request rates and concurrency across network-heavy stages. You can also skip stages with flags such as `--no-portscan`, `--no-screenshots`, and `--no-vuln`.

### Table of contents

- [Features](#features)
- [Quick start](#quick-start)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [API configuration](#api-configuration-api-env)
- [Usage and scan profiles](#usage)
- [Output structure](#output-directory-structure)
- [Security and responsible use](#security-and-responsible-use)
- [Project layout](#project-layout)
- [Known limitations](#known-limitations)

---

## Features

- **7-Stage Modular Pipeline (`01` → `07`)**
  1. **`01_discovery` — Subdomain Discovery**: Aggregates passive sources (`subfinder`, `assetfinder`, `chaos`, `github-subdomains`, `crt.sh`, `amass`). It queries crt.sh for both the apex domain and `%.<domain>`, merges their names, and uses Cert Spotter if either query fails or the wildcard query returns no subdomains. It also performs rate-limited DNS wordlist brute-forcing with `dnsx` in `--deep` mode, generates DNS permutations (`alterx` + `dnsx`), and verifies live DNS (`dnsx`) and HTTP/HTTPS hosts (`httpx`). Amass FQDN nodes and typed DNS graph edges are kept as separate parsed views alongside its raw graph output.
  2. **`02_infrastructure` — Infrastructure & Cloud Mapping**: Maps discovered subdomains to IPv4/IPv6 addresses, CNAMEs, and CDNs (`dnsx`), and queries apex NS, MX, TXT, SRV, SOA, and CAA records once per target. It resolves ASNs and IP CIDR ranges (`asnmap`), and hunts public cloud assets (`cloud_enum`). The consolidated DNS view groups records with TTL, resolver, response status, CDN, and ASN metadata where provided.
  3. **`03_probing` — Port & Service Scanning**: Performs fast port discovery with `naabu` followed by targeted `nmap` service/version detection (`-sV`, plus `-sC` in `--deep`). Nmap XML is parsed for service product/version, confidence, CPEs, and NSE script output before results are partitioned into per-host folders (`hosts/<host>/`). Skippable via `--no-portscan`.
  4. **`04_crawling` — URL Harvesting, JavaScript & Secrets, VHosts, Paths, Parameters & APIs**:
     - Crawls live endpoints and non-80/443 web services (`katana`), pulls historical URLs (`gau`), and deduplicates URLs (`uro`). Katana also gets a readable endpoint view with HTTP status, method, source/tag/attribute, content type, size, and detected technologies.
     - Downloads in-scope JavaScript files with up to 3 workers (2 in low-bandwidth mode), blocks redirects outside scan scope, filters HTML catch-all responses, and records fetch failures and cap counts under `javascript/logs/`. Beautifies code (`jsluice format`) without storing duplicate raw copies, extracts endpoints with per-origin path resolution (`jsluice urls`, `xnlinkfinder`), and runs multi-engine secret detection (`jsluice secrets`, `xnlinkfinder`, `gitleaks`, `trufflehog`).
     - Fuzzes virtual hosts and web paths (`ffuf`), discovers hidden parameters (`x8`), maps REST/API routes (`kr` Kiterunner), and conditionally audits GraphQL endpoints (`graphql-cop`) when GraphQL leads exist. FFUF path findings are saved to `all_paths.txt` and grouped by host.
  5. **`05_httpx` — Live HTTP Probing & Tech Fingerprinting**: Probes all discovered hosts, non-80/443 HTTP services, VHosts, API routes, GraphQL leads, and crawled/historical URLs with `httpx`. Summaries include status, content type/length, title, method, technologies, server/CDN, IP/CNAME/ASN, redirect location, response time, and word/line counts. Dead `404`/`410` endpoints are filtered out of `recon/06-httpx/live_urls.txt`.
  6. **`06_screenshots` — Headless Visual Capture**: Captures PNG screenshots and page titles across live HTTP URLs, non-80/443 HTTP services, DNS-resolvable VHosts, GraphQL endpoints, and verified Stage 5 URLs using `gowitness` v3 and headless Chromium, organized under `screenshots/hosts/<host>/`. Skippable via `--no-screenshots`.
  7. **`07_vuln` — Vulnerability & Takeover Scanning**: Runs `nuclei`, `nikto` (`standard`/`deep`), `subzy` subdomain takeover checks (`standard`/`deep`), and `interactsh-client` OAST out-of-band listeners (`deep`) against verified live targets. Summaries retain useful evidence such as CVE/CWE/CVSS, tags, references, Nikto paths, takeover provider/CNAME, and callback source; findings are sorted by severity (`CRITICAL` → `INFO`) globally and per host. Skippable via `--no-vuln`.
- **Clean Consolidated & Per-Host Output Layout**: Every stage produces consolidated top-level file(s), per-host subdirectories (`hosts/<host>/`), and raw tool artifacts (`logs/`).
- **Unified Terminal UI & Clean Logs**: Sequential tools update one live terminal line from running to done/error on TTY; parallel tools reserve a line per tool and update those rows after completion. ANSI-free status lines are recorded in `run.log`. Empty result and log files are removed at stage exit, and diagnostics are kept only when they contain details. Respects `NO_COLOR`.
- **Pause and Resume**: Press `Ctrl+P` during a running tool to stop that command and pause the scan. Press `Ctrl+P` again to rerun the interrupted command and continue; the terminal's Docker detach shortcut is changed to `Ctrl+]` in the supplied launchers so it does not conflict.
- **Centralized API Key Management (`api.env`)**: Renders scoped provider configs at runtime for `subfinder`, `amass`, `gau`, `github-subdomains`, `chaos`, `asnmap`, `trufflehog`, `nuclei`, and `interactsh-client` with `0600` temp permissions and automatic cleanup.
- **Fault-Tolerant Execution**: A tool timeout or error is recorded with its diagnostics, and later stages continue. Timed-out commands are terminated with their child processes, while available partial results are kept. A quick-profile cap with usable output is shown as a partial timeout without failing the whole stage; commands with no usable progress/output still produce a nonzero exit status. Missing credentials for optional sources are shown as skipped.
- **Cross-Platform Host Wrappers & IDN Support**: Includes native launchers for Linux/macOS Bash (`./kartoos`), Windows PowerShell (`kartoos.ps1`), and Windows CMD (`kartoos.cmd`), supporting both ASCII and Unicode/Punycode (`xn--`) domains.

---

## Quick start

Build the image once, then run the orchestrator in Docker. Replace `example.com` with a domain you are authorized to assess.

```bash
git clone https://github.com/animesh11206/Kartoos-Recon-Automation.git
cd Kartoos-Recon-Automation
docker build -t kartoos:latest .
mkdir -p runs
docker run --rm --detach-keys=ctrl-] -it \
  -v "$PWD/runs:/output" \
  kartoos:latest example.com --quick --low-bandwidth --no-portscan --no-screenshots --no-vuln
```

The run is saved under `runs/<target>/<UTC timestamp>/`. This quick-start command skips port scanning, screenshots, and vulnerability checks; remove those skip flags only when they are appropriate for your authorized assessment. Add `--env-file api.env` to the `docker run` command if you have configured optional provider credentials.

For Windows PowerShell, the equivalent volume mount is:

```powershell
New-Item -ItemType Directory -Force runs | Out-Null
docker run --rm --detach-keys=ctrl-] -it `
  -v "${PWD}/runs:/output" `
  kartoos:latest example.com --quick --low-bandwidth --no-portscan --no-screenshots --no-vuln
```

---

## Prerequisites

- **Docker** (Docker Engine on Linux/WSL or Docker Desktop on Windows/macOS)
- **Host Shell** (one of):
  - **Linux / macOS / Git Bash / WSL**: `bash` (`python3` optional on host for non-ASCII Unicode IDN domains)
  - **Windows**: PowerShell 5.1+ (`kartoos.ps1`) or Command Prompt (`kartoos.cmd`)

---

## Installation

### 1. Clone the Repository

```shell
git clone https://github.com/animesh11206/Kartoos-Recon-Automation.git
cd Kartoos-Recon-Automation
```

### 2. Build the Docker Image

Build the container image from the repository root (`Dockerfile` compiles/installs all Go, Rust, Python, Ruby/Perl, and Chromium tooling, wordlists, and Nuclei templates):

```bash
docker build -t kartoos:latest .
```

To use a custom image tag at runtime, export `KARTOOS_IMAGE` before invoking a launcher:

```bash
export KARTOOS_IMAGE="kartoos:dev"
```

### 3. Host launchers

The repository includes Bash, PowerShell, and CMD launchers. They validate arguments and show local help before contacting Docker, prepare the selected host output directory with `output_creation/create_output.*`, and mount it into Docker at `/output`. The CMD launcher delegates to the PowerShell launcher so Windows argument and domain handling stay consistent.

- **Linux / macOS / WSL**:
  ```bash
  chmod +x kartoos
  ```
- **Windows (PowerShell)**:
  ```powershell
  # Run directly with:
  .\kartoos.ps1 example.com
  # If script execution policy blocks local scripts:
  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
  ```
- **Windows (Command Prompt / CMD)**:
  ```cmd
  kartoos.cmd example.com
  ```
  `kartoos.cmd` requires Windows PowerShell, which is included with supported Windows versions.

---

## API Configuration (`api.env`)

Kartoos reads optional API credentials from `api.env` in the repository root and mounts them into the container via `--env-file`. Without keys, free sources still run and optional keyed sources are marked skipped. A configured source that fails is recorded, but later stages continue; the final process exit code reports stage failures for automation.

Edit `api.env` and populate the services you have keys for:

| Provider / Variable | Used By | Purpose |
|---|---|---|
| `PDCP_API_KEY`, `CHAOS_KEY` | `chaos`, `asnmap`, `subfinder`, `nuclei`, `interactsh-client` | ProjectDiscovery Cloud Platform / Chaos / ASN lookups |
| `GITHUB_TOKEN` | `github-subdomains`, `subfinder`, `trufflehog` | GitHub subdomain & repository scraping (comma-separated tokens supported) |
| `SHODAN_API_KEY` | `subfinder`, `amass` | Shodan passive DNS & host intel |
| `SECURITYTRAILS_API_KEY` | `subfinder`, `amass` | SecurityTrails DNS history |
| `VIRUSTOTAL_API_KEY` *(or `VT_API_KEY`)* | `subfinder`, `amass`, `gau`, `assetfinder` | VirusTotal domain/URL intel |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | `subfinder`, `amass` | Censys certificate/host enumeration |
| `URLSCAN_API_KEY` *(or `GAU_URLSCAN_API_KEY`)* | `subfinder`, `gau` | urlscan.io URL & domain intel |
| `FOFA_EMAIL` + `FOFA_API_KEY` *(or `FOFA_KEY`)* | `subfinder`, `amass`, `nuclei` | FOFA host & service search |
| `BINARYEDGE_API_KEY`, `BUFFEROVER_API_KEY`, `BUILTWITH_API_KEY`, `CERTSPOTTER_API_KEY`, `HUNTER_API_KEY`, `INTELX_API_KEY`, `LEAKIX_API_KEY`, `NETLAS_API_KEY`, `PASSIVETOTAL_USERNAME` + `PASSIVETOTAL_API_KEY`, `QUAKE_API_KEY`, `WHOISXML_API_KEY`, `THREATBOOK_API_KEY`, `FULLHUNT_API_KEY`, `DNSDB_API_KEY`, `BEVIGIL_API_KEY`, `ZOOMEYE_API_KEY` *(or `ZOOMEYE_USERNAME` + `ZOOMEYE_PASSWORD`, `ZOOMEYE_HOST`)*, `FB_APP_ID` + `FB_APP_SECRET`, `C99_API_KEY`, `CHINAZ_API_KEY`, `DNSREPO_API_KEY`, `PROFUNDIS_API_KEY`, `REDHUNTLABS_API_KEY`, `ROBTEX_API_KEY`, `SPYSE_API_TOKEN` | `subfinder`, `amass`, `assetfinder` *(depends on provider)* | Additional passive subdomain & DNS intel sources (see `api.env` for full list) |
| `INTERACTSH_TOKEN`, `INTERACTSH_SERVER` | `interactsh-client`, `nuclei` | Custom/authenticated Interactsh OAST server |

> Keep `api.env` private (`.gitignore` already excludes `api.env`). Do not wrap values in outer quotes unless part of the key itself.

---

## Usage

### Syntax

```text
kartoos <target> [OPTIONS]
kartoos -h | --help
```

### Arguments & Options

| Flag / Argument | Description |
|---|---|
| `<target>` | Target domain name (e.g., `example.com`, `sub.example.com`, or IDN `münchen.de` / `xn--mnchen-3ya.de`). |
| `-o, --output <dir>` | Host base output directory (`<dir>/<target>/<UTC_TIMESTAMP>/`). Defaults to the Kartoos root directory. Supports `--output=<dir>` and `-o=<dir>`. |
| `--quick` | Fast reconnaissance profile (smaller target and time budgets, shallow crawling, skip Nikto/Subzy, top-100 ports). Uses the same full recommended wordlists as other profiles. Mutually exclusive with `--deep`. |
| `--deep` | Deep reconnaissance profile (full 110,000-name subdomain brute-force, full port range, `-sC`, larger JS/crawl budgets, Interactsh OAST). Mutually exclusive with `--quick`. |
| `--low-bandwidth` | Apply conservative request-rate and concurrency caps across network-heavy stages; lowers Amass, DNS, HTTP, crawling, fuzzing, screenshots, and vulnerability scan limits. |
| `--no-portscan` | Skip port scanning and service fingerprinting (`naabu`, `nmap`) in Stage 3. |
| `--no-screenshots` | Skip headless web screenshots (`gowitness`) in Stage 6 and omit the `screenshots/` directory. |
| `--no-vuln` | Skip vulnerability scanning (`nuclei`, `nikto`, `subzy`, `interactsh-client`) in Stage 7 and omit the `vuln-analysis/` directory. |
| `-h, --help` | Print CLI help and exit. |

### Scan Profiles

| Capability | `--quick` | `standard` *(default)* | `--deep` |
|---|---|---|---|
| Subdomain Passive Timeout / Amass | 10m tools / 3m `amass` (4m hard cap; 3m no-progress cap) | 20m tools / 8m `amass` (9m hard cap; 5m no-progress cap) | 30m tools / 15m `amass` (16m hard cap; 8m no-progress cap) |
| `crt.sh` Request Timeout | 120s per attempt (one quick retry; Cert Spotter fallback on failure or zero matching names) | 120s per attempt (one quick retry; Cert Spotter fallback on failure or zero matching names) | 120s per attempt (one quick retry; Cert Spotter fallback on failure or zero matching names) |
| `dnsx` DNS Wordlist Bruteforce | Off | Off | **On** (full bundled 110,000-name list; `100` DNS requests/sec; `1,800s` cap) |
| `alterx` Permutations Cap / Timeouts | `300` generated candidates (top 100 subs; `100` DNS req/sec; `120s` resolution cap) | `50,000` (`100` DNS req/sec; `20m` generation / `40m` resolution) | `100,000` (`100` DNS req/sec; `30m` generation / `45m` resolution) |
| `dnsx` DNS validation / enrichment | `100` req/sec max; one retry; `2s` query timeout; `6m` cap | `100` req/sec max; two retries; `3s` query timeout; `20m` cap | `100` req/sec max; two retries; `3s` query timeout; `30m` cap |
| Amass DNS query rate | `100` queries/sec | `100` queries/sec | `100` queries/sec |
| `dnsx` IP mapping / record enrichment | `100` req/sec; `60` workers | `100` req/sec; `60` workers | `100` req/sec; `60` workers |
| Stage 1 `httpx` live-host checks | `75` req/sec; `50` workers | `75` req/sec; `50` workers | `75` req/sec; `50` workers |
| `cloud_enum` | `-qs -t 20` (`180s` cap) | `-t 20` (`300s` cap) | `-t 20` (`600s` cap) |
| `naabu` / `nmap` | `-tp 100` / `-sV` (`naabu` at `100` probes/sec; naabu `180s`; nmap up to `600s` total) | `-tp 1000` / `-sV` (`naabu` at `100` probes/sec; naabu `360s`; nmap up to `7,200s` total) | `-tp full` / `-sV -sC` (`naabu` at `100` probes/sec; naabu `720s`; nmap up to `14,400s` total) |
| `katana` Crawl Depth, Targets & JS Limit | `-d 3`, `30` targets, `125` req/sec, `c12/p8`, `2m` / up to `100` JS files | `-d 4`, `100` targets, `125` req/sec, `c12/p8`, `4m` / up to `300` JS files | `-d 5`, `250` targets, `125` req/sec, `c12/p8`, `6m` / up to `800` JS files |
| `ffuf` VHosts (bundled 110,000 DNS names) | Full wordlist (`3` origins; `15` req/sec; `8` workers) | Full wordlist (`8` origins; `15` req/sec; `8` workers) | Full wordlist (`20` origins; `15` req/sec; `8` workers) |
| `ffuf` Web Paths (bundled directory list) | Full wordlist (`3` hosts; `15` req/sec; `8` workers; `90s`/host) | Full wordlist (`8` hosts; `15` req/sec; `8` workers; `240s`/host) | Full wordlist (`20` hosts; `15` req/sec; `8` workers; `300s`/host) |
| `gau` historical URL fetch | `6` threads | `6` threads | `6` threads |
| `x8` Hidden Params (bundled parameter list) | Full wordlist (up to `5` URLs; `8` concurrent requests; `120s` per URL) | Full wordlist (up to `20` URLs; `8` concurrent requests; `120s` per URL) | Full wordlist (up to `50` URLs; `8` concurrent requests; `180s` per URL) |
| `kr` Kiterunner API Routes (Assetnote `routes-small.kite`) | Full routes list, phased scan (up to `5` hosts; `20` hosts in parallel; 1 connection/host; `120s` cap) | Full routes list, phased scan (up to `15` hosts; `20` in parallel; 1 connection/host; `600s` cap) | Full routes list, phased scan (up to `40` hosts; `20` in parallel; 1 connection/host; `900s` cap) |
| `httpx` Post-Crawl Verification | `150` req/sec; `60` workers; up to `2,000` targets | `150` req/sec; `60` workers; up to `10,000` targets | `150` req/sec; `60` workers; up to `50,000` targets |
| `gowitness` Screenshot Cap | Up to `25` targets; `8` workers; `1s` delay | Up to `75` targets; `8` workers; `1s` delay | Up to `200` targets; `8` workers; `1s` delay |
| `nuclei` Templates & Severity (rate cap) | Exposures/Takeovers (`critical,high`, `60` req/sec, `25` workers, `-ni`, 3 priority URLs; 1 with low-bandwidth) | `http`, `ssl`, `dns` (`critical`..`low`, `60` req/sec, `25` workers, `-etags dos,fuzz`, `-ni`) | All templates (`critical`..`info`, `60` req/sec, `25` workers, `-etags dos`, OAST on) |
| `nikto` & `subzy` | Skipped | Enabled (`5` Nikto hosts) | Enabled (`15` Nikto hosts) |
| `interactsh-client` (OAST) | Skipped | Skipped | **Enabled** |

Cert Spotter fallback results cover unexpired certificate issuances. Without `CERTSPOTTER_API_KEY`, Kartoos uses one result page; with a key, it follows pagination for up to 20 pages, with a 10-minute total cap. If the cap is reached, results already collected are kept and the tool is marked timed out.

The request rates above are per-tool aggregate ceilings, not guaranteed throughput or a separate allowance for every host. Quick, Standard, and Deep share the same normal request-rate and worker ceilings wherever a tool runs; Quick reduces elapsed work mainly through narrower target counts, shorter time budgets, and lighter scan depth. Actual throughput still depends on response times and resolver performance. Use `--low-bandwidth` for stricter request and concurrency caps.

The Kiterunner stage uses the complete bundled `routes-small.kite` dataset with its default phased scan. `--kitebuilder-full-scan` bypasses that phase filtering and can turn a short route check into hundreds of thousands of requests. Timed-out tools keep any partial results; a timeout with usable output or measured progress is shown as partial and does not fail the stage.

With `--low-bandwidth`, the pipeline allows at most two external commands at once, while rate limits constrain DNS and HTTP traffic. DNS wordlist brute force keeps the full `110,000`-name list, runs at `3` DNS requests/sec with one retry and has a `60m` wall-clock cap; it does not use idle-output detection. AlterX-generated candidates are capped by profile (300 quick, 750 standard, 1,500 deep) and checked at `4` DNS requests/sec. DNS mapping and zone-record lookups use five and two workers respectively, with request caps of `4` DNS req/sec; seed DNS lookups use `3` req/sec. HTTP verification uses a `5s` per-request timeout and a `5` requests/sec cap. Port checks use `8` probes/sec and cloud enumeration uses three workers. Katana uses `5` req/sec and two workers; GAU uses two threads. FFUF is capped at `2` requests/sec, Nuclei at `3`, and Gowitness at one worker with a `5s` delay. x8 uses three concurrent requests and Kiterunner one host and one connection at a time. Long-running commands update their live status row with elapsed time and, where the tool supports it, processed-host/request counts. Amass and result-streaming enumeration steps stop when their progress files stop changing (3–8 minutes for Amass, 1 minute for the stats-enabled DNS, HTTP, and crawl steps); finding-only scanners and brute-force jobs use fixed wall-clock caps and report progress without idle termination. Every tool also has a hard wall-clock cap, with a `15m` fallback for commands without a profile-specific limit. crt.sh remains capped at `120s` per attempt.

### Examples

#### Linux / macOS / WSL (`./kartoos`)

```bash
# Default standard scan writing output to ./example.com/<timestamp>/
./kartoos example.com

# Fast surface check to a custom directory without port scan or screenshots
./kartoos example.com --quick --no-portscan --no-screenshots -o ~/recon-runs

# Full deep assessment skipping vulnerability scanning
./kartoos example.com --deep --no-vuln -o ./scans
```

#### Windows PowerShell (`.\kartoos.ps1`)

```powershell
# Standard scan
.\kartoos.ps1 example.com

# Quick scan with custom output path
.\kartoos.ps1 example.com --quick -o C:\ReconOutput

# Deep scan with no vulnerability stage
.\kartoos.ps1 example.com --deep --no-vuln
```

#### Windows Command Prompt (`kartoos.cmd`)

```cmd
kartoos.cmd example.com --quick -o C:\ReconOutput
```

#### Running an Individual Stage Directly Inside Docker

Each stage script (`01_discovery.sh` through `07_vuln.sh`) can also be invoked standalone by mounting `/output`:

```bash
docker run --rm --entrypoint /opt/kartoos/src/04_crawling.sh \
  -v "$(pwd)/runs:/output" \
  --env-file api.env \
  kartoos:latest example.com --quick
```

---

## Output Directory Structure

Every run creates `<output_dir>/<target>/<UTC timestamp>/` with consolidated files at each stage root, per-host subdirectories under `hosts/<host>/`, and tool-specific raw result files under each stage's `logs/` folder. Timestamps include subsecond uniqueness to prevent two runs from sharing a directory. Empty result and log files are omitted:

The parsers keep concise, searchable summaries while the native JSON, JSONL, or XML tool output remains available under `logs/`:

| Stage | Extracted information |
|---|---|
| Discovery | Normalized hostnames from passive sources; DNS-resolving hosts; Amass typed A/AAAA/CNAME/NS/MX/TXT/SRV/PTR/SOA/CAA graph edges. |
| Infrastructure | Per-host A/AAAA/CNAME/CDN mapping; apex NS/MX/TXT/SRV/SOA/CAA records with available TTL, resolver, response, CDN, and ASN metadata; ASN/org/country/CIDR ranges; cloud asset hits. |
| Port and service scans | Naabu open host/port pairs; Nmap protocol, service, product/version, version confidence, CPE identifiers, and NSE script output. |
| Crawling and content discovery | Katana endpoint method/status/source/tag/attribute/content type/size/technologies; forms and parameters; JS endpoints and secret detector/rule/file details; ffuf status/size/word/line counts; Kiterunner methods and response status/length; GraphQL findings tied back to their tested endpoint. |
| HTTP probing | Status, method, content type/length, title, technologies, server/CDN, IP/CNAME/ASN, redirect location, response time, and word/line counts. |
| Screenshots | HTTP response code, page title, and screenshot path, grouped by host. |
| Vulnerability analysis | Nuclei severity/template/matcher/CVE/CWE/CVSS/tags/references/extracted results; Nikto method/path/issue; Subzy provider/CNAME/status/documentation; Interactsh callback protocol/address/time. |

```text
<output_dir>/<target>/<UTC timestamp>/
├── run.log                                   # ANSI-free full pipeline log
├── recon/
│   ├── 01-subdomains/
│   │   ├── all_subdomains.txt                # Deduplicated passive + brute + permuted subdomains
│   │   ├── alive_subdomains_dns.txt          # Wildcard-filtered DNS-resolving subdomains
│   │   ├── alive_subdomains_http.txt         # Hostnames responding to HTTP/HTTPS
│   │   └── logs/                             # Tool outputs, including amass_raw.txt and parsed amass_dns_records.txt graph edges
│   ├── 02-infrastructure/
│   │   ├── ips.txt                           # Unified deduplicated IPv4 + IPv6 addresses
│   │   ├── subdomain_ip_map.txt              # subdomain -> IPs [cname: ...] [cdn: ...]
│   │   ├── dns_records.txt                   # DNS record sets and available resolver/TTL/status/CDN/ASN metadata
│   │   ├── ip_asn_map.txt                    # IP -> ASN / Org / Country / CIDR
│   │   ├── asn_cidrs.txt                     # Unique discovered IP CIDR ranges
│   │   ├── cloud_assets.txt                  # Discovered AWS/Azure/GCP assets
│   │   └── logs/                             # dnsx.jsonl (all queried records), asnmap.jsonl, cloud_enum_raw.txt
│   ├── 03-scans/
│   │   ├── hosts/
│   │   │   └── <ip_or_host>/
│   │   │       ├── open_ports.txt            # Open ports for host (naabu)
│   │   │       ├── services.txt              # Detected services & versions (nmap)
│   │   │       └── subdomains.txt            # Subdomains mapped to this IP (when resolved)
│   │   └── logs/                             # naabu_ports.txt, nmap_services.txt, nmap_services.jsonl, nmap_*.xml, services_map.txt
│   ├── 04-urls/
│   │   ├── all_urls.txt                      # Consolidated deduplicated URLs
│   │   ├── all_js.txt                        # All discovered in-scope JS/MJS URLs
│   │   ├── all_parameters.txt                # Combined URL query, form, link & x8 parameter names
│   │   ├── hosts/
│   │   │   └── <host>/
│   │   │       ├── urls.txt                  # Live & historical URLs for this host
│   │   │       ├── js_urls.txt               # JS URLs belonging to this host
│   │   │       └── parameters.txt            # Parameter names discovered on this host
│   │   └── logs/                             # katana.jsonl, katana_details.txt, gau, jsluice, xnlinkfinder, x8 outputs
│   ├── 05-content-discovery/
│   │   ├── all_vhosts.txt                    # VHosts with ffuf status, response size, word and line counts
│   │   ├── all_paths.txt                      # FFUF web paths with status, response size, word and line counts
│   │   ├── all_api_endpoints.txt             # API paths consolidated from URLs, JS & Kiterunner response metadata
│   │   ├── all_graphql_leads.txt             # Discovered GraphQL / playground endpoints
│   │   ├── all_graphql_issues.txt            # graphql-cop findings attributed to the tested endpoint
│   │   ├── hosts/
│   │   │   └── <host>/
│   │   │       ├── vhosts.txt                # VHosts tied to this host/origin
│   │   │       ├── paths.txt                 # Discovered paths on this host
│   │   │       ├── api_endpoints.txt         # API endpoints on this host
│   │   │       ├── graphql_leads.txt         # GraphQL endpoints on this host
│   │   │       └── graphql_issues.txt        # Findings for GraphQL endpoints on this host
│   │   └── logs/                             # ffuf_vhosts.jsonl, ffuf_directories.jsonl, kr_api.*, graphql_cop.json
│   └── 06-httpx/
│       ├── live_urls.txt                     # Verified live non-404/410 URLs from Stages 1-4
│       ├── httpx_summary.txt                 # HTTP response and host metadata (status, type, IP/ASN, timing, tech, etc.)
│       ├── status_2xx.txt                    # Filtered 2xx responses
│       ├── status_3xx.txt                    # Filtered 3xx redirects
│       ├── status_401_403.txt                # Filtered 401/403 auth-gated endpoints
│       ├── status_5xx.txt                    # Filtered 5xx server error endpoints
│       ├── technologies.txt                  # Detected technologies, servers & CDNs
│       ├── hosts/
│       │   └── <host>/
│       │       ├── overview.txt              # Counts, status, tech, server/CDN, IP/CNAME/ASN, content types & timing
│       │       ├── live_urls.txt             # Verified live URLs for this host
│       │       ├── httpx_summary.txt         # Per-host HTTP probe metadata (sorted by status)
│       │       ├── status_*.txt              # Per-host 2xx / 3xx / 401_403 / 5xx filtered views
│       │       └── technologies.txt          # Per-host detected technologies, servers & CDNs
│       └── logs/                             # httpx.jsonl
├── javascript/
│   ├── all_js_endpoints.txt                  # <source_js_url> -> <endpoint> [metadata] [tool]
│   ├── all_secrets.txt                       # Merged jsluice, xnlinkfinder, gitleaks & trufflehog hits
│   ├── beautified/
│   │   └── <host>/                           # Beautified downloaded JS/MJS files
│   ├── hosts/
│   │   └── <host>/
│   │       ├── js_endpoints.txt              # JS-extracted endpoints attributed to this host
│   │       └── secrets.txt                   # Secret hits attributed to this host
│   └── logs/                                 # js_manifest.tsv, gitleaks.json, trufflehog.jsonl, jsluice/xnlinkfinder secret logs
├── screenshots/                              # Omitted when --no-screenshots is passed
│   ├── all_screenshots.txt                   # [status] url | "title" -> hosts/<host>/<file>.png
│   ├── hosts/
│   │   └── <host>/
│   │       ├── screenshots.txt               # Per-host screenshot index
│   │       └── *.png                         # Headless Chromium captures
│   └── logs/                                 # gowitness.jsonl
└── vuln-analysis/                            # Omitted when --no-vuln is passed
    ├── all_vulnerabilities.txt               # Severity-sorted findings (nuclei, nikto, subzy, OAST)
    ├── hosts/
    │   └── <host>/
    │       └── vulnerabilities.txt           # Severity-sorted findings for this host
    └── logs/                                 # nuclei.jsonl/findings, nikto.json/findings, subzy.json, interactsh.*
```

## Security and responsible use

- Run scans only with explicit authorization and within the agreed scope.
- Port scans, crawling, fuzzing, and vulnerability checks can create noticeable traffic. Select a profile and skip flags that fit the engagement rules.
- API credentials are optional. Keep `api.env` local, never commit real credentials, and rotate a key if it is exposed.
- Treat scan results, screenshots, and JavaScript secret findings as sensitive assessment data. Store and share them only with authorized people.

## Project layout

| Path | Purpose |
|---|---|
| `src/orchestrator.sh` | Parses options and runs the stages in order |
| `src/01_discovery.sh` – `src/07_vuln.sh` | Stage implementations |
| `src/lib/flags.sh` | Shared target validation, flags, output setup, and terminal UI |
| `src/lib/api_env.sh` | API environment handling and temporary config lifecycle |
| `src/lib/render_api_configs.py` | Writes provider-specific temporary tool configs |
| `wordlists/` | Bundled wordlists and DNS resolvers copied into the image (see `wordlists/README.md`) |
| `Dockerfile` | Builds the container image and installs the toolchain |

