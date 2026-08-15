# RedLog

Portable local log and authentication anomaly correlator for FastAPI and Python.

![RedLog UI](docs/preview.png)

## Sample Reports

- [English report](docs/export-sample-en.md)
- [Indonesian report](docs/export-sample-id.md)

## Key Features

- Auto-detect parsing for `auth.log`, nginx combined access logs, and UFW/iptables firewall logs.
- Sliding-window brute-force detection for SSH failures and repeated HTTP 401/403 responses.
- Suspicious user-agent and sensitive-path probing detection.
- Cross-source source IP correlation across auth, nginx, and firewall events.
- Responsive dark Web UI with compact `(?)` tooltips.
- JSON and Markdown export in English or Indonesian.

## Quick Start

### Windows (PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000`.

### Linux / Parrot OS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000`.

## Project Structure

```text
redlog/
├── app/
│   ├── static/
│   │   └── index.html
│   ├── __init__.py
│   ├── correlator.py
│   ├── main.py
│   ├── models.py
│   ├── parsers.py
│   ├── reporter.py
│   └── samples.py
├── docs/
│   ├── export-sample-en.md
│   ├── export-sample-id.md
│   └── preview.png
├── tests/
│   ├── test_batch2.py
│   ├── test_batch3.py
│   ├── test_batch4.py
│   └── test_parsers.py
├── requirements.txt
└── README.md
```

## Scope & Notice

RedLog is for local log triage, lab testing, and authorized defensive analysis only.
