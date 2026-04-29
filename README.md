# IronStrike

Advanced Penetration Testing & Reconnaissance CLI — 12 scan modules, interactive shell, and HTML report generation.

> **Legal:** For authorized security testing only. Running against targets without written permission is illegal.

---

## Installation & First-Time Setup

```bash
git clone https://github.com/rootseeker95/IronStrike.git
cd IronStrike
pip install -r requirements.txt
python setup_ironstrike.py   # checks nmap, downloads Exploit-DB, saves NVD API key
```

**nmap** is required for `portscan` and `servicedetect`:
- Linux: `sudo apt install nmap`
- macOS: `brew install nmap`
- Windows: https://nmap.org/download.html

**NVD API key** (optional, boosts vulnscan rate limit 5 → 50 req/30s):  
Get one free at https://nvd.nist.gov/developers/request-an-api-key — the setup script will prompt you, or set it as an env var:

```bash
export IRONSTRIKE_NVD_API_KEY=your-key   # Linux/macOS
$env:IRONSTRIKE_NVD_API_KEY="your-key"   # PowerShell
```

---

## Usage

### Interactive Shell

```bash
python ironstrike.py
```

```
IronStrike> set target example.com
IronStrike@example.com> run portscan
IronStrike@example.com> runall
IronStrike@example.com> report
```

### CLI Mode (Non-Interactive)

```bash
python ironstrike.py --portscan example.com
python ironstrike.py --target example.com --runall --mode aggressive
sudo python ironstrike.py --portscan example.com --sudo --mode stealth
```

---

## Commands

| Command | Description |
|---------|-------------|
| `setup` | Re-run first-time setup (NVD key, nmap check) |
| `set <param> <value>` | Set a config parameter (see below) |
| `show config` | Print current session config |
| `show modules` | List all modules |
| `run <module>` | Run a single module |
| `chain <m1> <m2> ...` | Run modules in sequence, stops on failure |
| `runall` | Run all 12 modules in optimal order |
| `report` | Generate HTML report from scan results |
| `examples` | Show quick-reference examples in shell |
| `clear` / `exit` | Clear screen / quit |

---

## `set` Parameters

| Parameter | Format | Description |
|-----------|--------|-------------|
| `target` | URL, domain, or IP | Scan target — auto-normalized to a full URL |
| `ports` | `80`, `80,443`, `1-1024`, `22,80,8000-9000` | Ports to scan. Defaults to nmap top-1000 |
| `threads` | 1–100 | Concurrent worker threads (default: `20`) |
| `timeout` | 1–60 | Per-request timeout in seconds (default: `5`) |
| `rate` | any int | Max requests per second (default: `10`) |
| `depth` | 1–10 | Max directory recursion depth for dirbuster (default: `3`) |
| `mode` | `stealth` \| `normal` \| `aggressive` | Scan intensity (default: `normal`) |
| `sudo` | `true` / `false` | Run nmap with sudo — required for SYN scans in stealth mode |
| `nmapargs` | nmap flags | Append raw flags to every nmap call (e.g., `-T3 -A`) |

---

## Modules

| Name | Category | Description |
|------|----------|-------------|
| `portscan` | Reconnaissance | TCP/SYN port scanner via nmap |
| `servicedetect` | Reconnaissance | OS & service version detection + exploit search |
| `subdomain` | Reconnaissance | DNS brute-force subdomain enumeration |
| `dirbuster` | Reconnaissance | Directory & file brute-force with smart 404 filtering |
| `waf` | Security Analysis | WAF/CDN detection — 7-method fingerprinting |
| `techdetect` | Security Analysis | Technology stack fingerprinting (CMS, backend, libs) |
| `ssl` | Security Analysis | SSL/TLS protocol, cipher & certificate analysis |
| `vulnscan` | Security Analysis | CVE lookup via NVD API + Exploit-DB fallback |
| `httpmethods` | Security Analysis | Enumerate allowed HTTP methods on endpoints |
| `dns` | Advanced | Full DNS record enumeration & zone transfer test |
| `headers` | Advanced | HTTP security headers audit with remediation advice |
| `cloudenum` | Advanced | Cloud bucket discovery (S3, Azure Blob, GCP) |

---

## Quick Examples

```
# Stealth scan (SYN, requires sudo)
set target 10.10.10.5 → set mode stealth → set sudo true → run portscan

# Chained vuln assessment
set target example.com
chain portscan servicedetect vulnscan

# Full scan + HTML report
set target example.com → set mode aggressive → runall → report
```

---

## License

MIT — see [LICENSE](LICENSE).  
&copy; 2026 Mohammad Ehab Salama
