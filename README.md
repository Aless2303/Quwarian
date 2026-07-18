<div align="center">

# Quwarian — Cryptographic Posture Assessment & Post-Quantum Risk

### Network-wide discovery of *what cryptography is actually running* — and whether it survives a quantum adversary

**An automated platform that scans an infrastructure, extracts the crypto that services really negotiate, classifies its post-quantum risk, and tells you exactly how to fix it — with optional on-host verification of the real library in use.**

</div>

---

## What it does

Migrating to post-quantum cryptography cannot start without an inventory: you must first know **which algorithms run where**. That inventory is hard because cryptography is scattered across many services (SSH, TLS, STARTTLS, VPN, databases, messaging), on standard **and** non-standard ports, in legacy and inherited configurations.

Quwarian automates the whole flow **without touching application source code and without a permanent agent**:

- **Active discovery** of exposed hosts and ports (TCP + UDP), with `nmap` service fingerprinting.
- **Protocol-specific analysis** — it performs the real handshake per service and extracts the **actually negotiated** algorithms across 13 analyzers.
- **Post-quantum classification** through a knowledge base: every finding gets a severity and an explicit **Shor-vulnerable / classically-weak** verdict, plus a concrete remediation.
- **Optional credentialed host inspection** — logs in over SSH and reads the **real cryptographic library** a process loads (`/proc/PID/maps`) down to its exact OS-package version, then validates whether the recommended fix is actually applicable.
- **Remediation reports** in HTML/PDF, ready for an audit dossier.

Everything is **deterministic and reproducible — no AI/LLM in the analysis path.**

## Architecture

<div align="center">
<img src="media/images/architecture.png" width="90%" alt="System architecture"/>
</div>

A **FastAPI** web dashboard and a **CLI** drive an orchestrator built on **Celery + RabbitMQ** (distributed execution across worker nodes) with **PostgreSQL** for results and **Redis** for the task backend/cache. Five specialized modules — Discovery, Crypto Analysis, Knowledge Base, Host Inspection, Report Generator — sit on top of the concrete protocol scanners.

## Highlights

- **Sees what other tools miss.** The scan enumerates SSH/TLS crypto on *every* port, not just `:22` / `:443` — including services relocated to non-standard ports.
- **Post-quantum native.** Findings are classified against NIST **FIPS 203 (ML-KEM) / 204 (ML-DSA) / 205 (SLH-DSA)**; RSA/DH/ECC are flagged as Shor-vulnerable, distinct from classically-weak primitives.
- **From "looks vulnerable" to "confirmed."** Credentialed inspection resolves the real runtime library and exact version, so a remediation is marked *validated*, *prerequisite (needs upgrade)*, or *undeterminable* — never a guess.
- **Classification is decoupled from scanners.** A versionable knowledge base decides severity and advice; scanners only extract — easy to maintain and extend.
- **Distributed.** Scans fan out across a Celery cluster (~2.6× speedup on 3 nodes).

## How it works — credentialed inspection

Network scanning tells you *what is exposed*. Credentialed inspection tells you *what is actually running*:

```
SSH login → ss -tlnp (port → PID) → /proc/PID/maps (loaded .so → runtime)
          → dpkg -S / rpm -qf (exact package version) → capability matrix → verdict
```

The capability matrix covers **11 cryptographic libraries** (OpenSSL, OpenSSH, JDK, GnuTLS, NSS, mbedTLS, wolfSSL, Libgcrypt, Go, Botan, libssh) with version thresholds — e.g. hybrid PQ key-exchange requires OpenSSL 3.5 / OpenSSH 9.9 / Go 1.24, with `sntrup761x25519` flagged as the classical-hybrid interim.

## Results (real OpenStack deployment)

| Metric | Result |
|---|---|
| Hosts discovered / ports evaluated | **20 alive** · ~9,700 ports probed |
| Cryptographic findings | **1,805** — 138 critical · 241 high · 297 medium |
| Protocol coverage | **13 analyzers** across standard + non-standard ports |
| SSH visibility vs `ssh-audit` | **23 findings across 5 SSH instances** (vs 8 algorithms on `:22` only) |
| Runtime resolution (credentialed) | **419 / 445 services (94%)** mapped to exact library + version |
| Remediation validation | **470 validated** · 168 post-quantum prerequisite |
| Post-quantum | **first positive ML-KEM validation** (Go 1.24); `sntrup761` interim flagged on OpenSSH |

## Test environment (OpenStack)

<div align="center">
<img src="media/images/openstack.jpeg" width="88%" alt="OpenStack test infrastructure"/>
</div>

Validation ran on a realistic, multi-site lab: **4 subnets** (interconnected by **IPsec** tunnels) and **22 VMs** — 19 targets running a deliberate mix of modern and legacy services with diverse crypto (weak RSA, MD5-signed, expired certs, Ed448, ECC, post-quantum hybrids) plus a **3-node Quwarian cluster** (1 master + 2 workers) that scanned it distributedly.

## Tech stack

| Layer | Technology |
|---|---|
| **Backend / API** | Python 3, FastAPI, Uvicorn, Starlette |
| **Frontend** | Server-rendered Jinja2 + Tailwind CSS + HTMX |
| **Orchestration** | Celery, RabbitMQ (broker), Redis (result backend / cache) |
| **Database** | PostgreSQL (psycopg 3); SQLite fallback |
| **Scanning** | `nmap`, raw sockets, `paramiko` (SSH), `cryptography` (X.509) |
| **Reports** | Jinja2 → HTML → WeasyPrint → PDF |
| **CLI** | `rich`, `questionary` |
| **Deployment** | Ansible over OpenStack, IPsec-interconnected subnets |

## Getting started

### Prerequisites
- Python 3.10+
- PostgreSQL, RabbitMQ, Redis, `nmap`

### 1. Install
```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env        # adjust DB DSN / broker / backend
```

> **Knowledge base.** This repository ships a small starter base
> (`knowledge_base_0.json`, a few representative entries) so the pipeline runs
> out of the box. The full classification base used in the evaluation is not
> bundled — add or version your own entries in the same schema.

### 2. Web UI
```bash
PYTHONPATH=. .venv/bin/uvicorn web.app:app --host 0.0.0.0 --port 8000
```

### 3. CLI scan
```bash
PYTHONPATH=. .venv/bin/python scripts/run_full_scan.py 10.0.0.0/24 --modules all
```

### 4. Distributed mode (Celery worker)
```bash
PYTHONPATH=. .venv/bin/celery -A celery_app worker --queues=scan,global --concurrency=4
```

## Repository structure

```
├── web/                # FastAPI dashboard (routes, templates, static)
├── discovery_module/   # TCP/UDP discovery + 13 protocol analyzers + nmap
├── crypto_analysis/    # extractor → normalizer → KB lookup → findings
├── host_inspection/    # credentialed SSH inspection + capability matrix
├── report_generator/   # HTML/PDF remediation reports (Jinja2 + WeasyPrint)
├── tasks/              # Celery task definitions
├── scripts/            # run_full_scan · run_host_inspection · generate_report
├── ansible/            # distributed deployment playbooks
├── quwarian.py         # interactive CLI entry point
├── celery_app.py       # Celery app (broker + backend)
└── knowledge_base_*.json
```

## License

Released for academic and research use.

---

<div align="center">
<sub>Know your cryptography before a quantum computer does.</sub>
</div>
