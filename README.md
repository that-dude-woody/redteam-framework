# Red Team Framework

## Overview
A stdlib-only Python orchestrator for authorized red team operations. It runs a
fixed campaign pipeline — recon → discovery → altdns → ffuf → gobuster_vhost →
wpscan → exploitation → metasploit_integration → searchsploit_enrichment →
exploit_logging → post_exploit → lateral_movement → exfiltration — where each
phase reads the accumulated state of a shared SQLite **Knowledge Base**, builds
its own task list, and the engine executes tasks on a thread pool.

- **Knowledge Base** (`target_db/knowledge_base.db`) — findings and exploit
  logs, deduplicated on the natural key *(phase, target, category, title)*.
- **CredentialStore** — JSON presets (`credentials_default.json`) layered over
  a SQLite runtime store for discovered/verified credentials (with access level).
- **Reporter** — JSON + Markdown campaign reports and an optional MITRE ATT&CK
  JSONL export, both scoped to the operator's authorized targets.

## Requirements
- Python **3.12+** (no third-party packages; run plain `python3`)
- External tools as available per phase (`scripts/install_tools.sh` provisions)
  - Tier `min`: subfinder, nmap, nuclei, searchsploit
  - Tier `plus`: + amass, httpx, gobuster, ffuf, hydra, masscan, massdns, netexec
- Optional wordlists (`SECLISTS_DIR` env var points at a SecLists checkout;
  `core/wordlists.py` resolves locations with safe fallbacks)

## Installation
```sh
git clone https://github.com/that-dude-woody/redteam-framework.git
cd redteam-framework

# Provision the external toolchain (macOS/Linux/Kali layouts)
bash scripts/install_tools.sh min    # or: plus

# Check what the framework currently finds on PATH
python3 -c "import shutil; [print(t, shutil.which(t)) for t in \
 ['subfinder','amass','massdns','masscan','nmap','httpx','gobuster', \
  'ffuf','wpscan','nuclei','hydra','searchsploit','netexec','evil-winrm']]"
```

## Usage

### Pre-flight
```sh
python3 main.py --validate-config          # phases, credential file, scope file, DB
python3 main.py --dry-run -t example.com   # list every task; executes nothing
```

### Scoping
Targets come from (in priority order): `--targets` flag, `--target-file`,
`config.json`, or an interactive prompt. A `scope_file` can add CIDRs and
domains (domain entries cover all subdomains). Phases only touch
operator-scoped targets plus what was legitimately discovered *this run*.

```sh
python3 main.py -t example.com,10.0.0.0/24 --campaign ACME-2026-12
python3 main.py -f scope.txt --throttle 2.0        # 2s between task starts
```

### Running
```sh
python3 main.py -t example.com                     # full pipeline
python3 main.py --phase recon -t example.com       # a single phase
python3 main.py -v -t example.com                  # debug logging
```

Valid `--phase` names:
`recon` · `discovery` · `altdns` · `ffuf` · `gobuster_vhost` · `wpscan` ·
`exploitation` · `metasploit_integration` · `searchsploit_enrichment` ·
`exploit_logging` · `post_exploit` · `lateral_movement` · `exfiltration`

### Reports
Reports (JSON + Markdown per `config.json`) are written to `reports/` at the
end of every run, filtered to the operator scope.
```sh
python3 main.py --report-only -t example.com --export-mitre
```

### Knowledge Base maintenance
```sh
python3 main.py --reset-kb -t example.com          # fresh campaign start
```

## Safety gates
- `post_exploit` acts only on targets with an *established session* — a
  success-status exploit log carrying an `access_level` or `session_id`.
- `exfiltration` refuses to execute: the framework has no remote execution
  channel, and without one its collection can only archive the **operator's
  own machine**. Stage data manually over an established session.
- Credentials are stored plaintext in the SQLite store and
  `credentials_default.json`; restrict file permissions accordingly.

## Testing
```sh
python3 -m pytest tests/ -q
```

## Configuration
`config.json` mirrors `core/config.py` defaults: operator/campaign IDs, target
scope + `scope_file`, per-phase `enabled/timeout/max_threads/options`, report
formats, and `db_path`. Recon subdomain tools are configurable via
`phases.recon.options.subdomain_tools`.

## Contributing
1. Fork the repository and create a feature branch.
2. Add or update regression tests for any behavior change.
3. Run `python3 -m pytest tests/ -q` and keep it green.
4. Open a pull request with a clear description.

## License
MIT — see the [LICENSE](LICENSE) file for details.
