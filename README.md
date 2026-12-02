# PenTool Core

Headless security-assessment engine for authorized penetration testing:
TCP port scanning, network discovery, web vulnerability checks, SSL/TLS
analysis, DNS & subdomain enumeration, local CVE matching and a
nuclei-compatible template engine — all driven from one command-line tool.
Findings are stored in SQLite and exported as **JSON or HTML**.

> **Legal notice.** PenTool may be used **only** on systems you **own** or have
> **explicit written authorization** to test. Unauthorized scanning is a crime
> in most countries. On first use the tool shows this notice and requires you to
> acknowledge your authorization (`--i-am-authorized`); every scan attempt is
> written to a local audit log. All responsibility lies with the user.

This is the open-source core (AGPL-3.0). A separate **Pro** edition adds a
desktop GUI, client-ready PDF/DOCX reports (bilingual, branded) and additional
assessment modules.

## Install

Python 3.11+.

```bash
git clone <repo> pentool-core
cd pentool-core
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

```bash
python cli.py full example.com --save --i-am-authorized   # first-run consent
python cli.py port example.com --ports 1-1000 --json
python cli.py web https://example.com --save
python cli.py ssl example.com --port 443
python cli.py dns example.com
python cli.py net 192.168.1.0/24
python cli.py report --format html          # JSON/HTML report from saved scans
python cli.py audit --limit 20
```

Exit codes: **0** clean, **1** error, **2** at least one finding / open port.

## Scope & audit

The audit log is always on: every scan attempt (time, user, type, target,
allowed) is appended to `audit/audit.log` as JSONL. Scope enforcement is
optional — create `scope.txt` in the data directory and set
`PENTOOL_ENFORCE_SCOPE=1` to refuse out-of-scope targets.

## Accuracy doctrine

A single response (status code, length) is never treated as proof. Directory
scanning and the nuclei engine baseline against WAF/catch-all pages; CVE
matches carry a Confirmed/Probable/Candidate confidence; nuclei DSL expressions
are evaluated by a sandboxed AST walker, not `eval`. The goal: no false
positives, no false claims.

## Tests

```bash
pip install pytest pytest-timeout
python -m pytest -q
```

Tests block real network access and redirect audit/scope/consent files to a
temporary directory, so your real data directory stays clean.

## License

GNU Affero General Public License v3.0 or later — see [LICENSE](LICENSE).
