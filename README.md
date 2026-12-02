# SafeLink

SafeLink is an educational URL threat-analysis prototype built with Python and Streamlit. It combines lightweight URL-structure signals with bounded HTML inspection and records scan history in SQLite.

> **Security note:** SafeLink is not a malware verdict engine. A low-risk result does not prove that a URL is safe. The DNS preflight in this prototype reduces SSRF exposure but is not a complete defence against DNS rebinding or network-level routing tricks. Run it only in an isolated environment with outbound firewall rules that deny private, loopback, link-local, and metadata networks.

## Features

- HTTP/HTTPS URL normalization and validation
- Rejection of URL credentials and non-standard ports
- Preflight rejection of non-public IPv4/IPv6 destinations
- Manual redirect handling with validation at every hop
- HTML response size cap and HTML-only inspection
- Conservative, explainable risk scoring
- SQLite scan history
- Automated validation tests

## Setup

```bash
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt
streamlit run app.py
```

Open the local URL printed by Streamlit.

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

## Repository hygiene

The local database belongs in `data/` and is ignored by Git. When applying this update to the old repository, preserve the local database but stop tracking generated/runtime files:

```bash
git rm -r --cached __pycache__ 2>/dev/null || true
git rm --cached safelink_history.db 2>/dev/null || true
git add .gitignore app.py scanner.py requirements.txt requirements-dev.txt pyproject.toml README.md SECURITY.md tests .github
```

The updated app imports records from the old root-level `safelink_history.db` into `data/safelink_history.db` once, when the new database is empty.

Tests mock DNS responses and do not make requests to public websites.

## Security limitations

This is a learning project, not a production-grade public scanning service. DNS is checked before each request, but the HTTP client performs its own name resolution when connecting. That creates a DNS time-of-check/time-of-use window. Production deployment must add network-layer egress controls or a fetcher that pins the validated destination IP while preserving correct Host and TLS SNI behavior. Also add authentication, rate limiting, queueing, and resource isolation before exposing the scanner to the internet.

## License

No license has been selected yet. Add a license only after deciding which permissions and obligations are appropriate for this project.
