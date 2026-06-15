# Aegis — Agentic AI Firmware Vulnerability Triage Platform

> Aegis ingests server **firmware inventory** (Redfish-style), then for every
> component runs a three-stage AI pipeline — **semantic CVE retrieval (RAG)**,
> a **trained ML exploitability model**, and an **agentic LLM (Claude Opus 4.8)**
> that triages, prioritizes, and drafts remediation. A **Go CLI** drives the whole
> thing, the same way an SRE would in production.

Aegis turns the manual, error-prone work of cross-referencing firmware versions
against vulnerability databases into an automated, explainable triage report —
the kind of task that takes a security engineer hours per rack and that Aegis
does in seconds with a defensible audit trail.

---

## Why this exists

Manual firmware vulnerability auditing means an engineer eyeballing BMC/BIOS/NIC
versions against the NVD. It doesn't scale, it misses things, and it produces no
prioritization. Aegis automates the full loop and — critically — **explains every
decision**, so the output is trustworthy enough to act on.

## Architecture

```
                ┌─────────────────────────────────────────────────────────┐
   Go CLI ──────┤  FastAPI service (ai-service/)                           │
  (Cobra)  REST │                                                          │
                │   1. RAG       sentence-transformer embeddings +         │
                │                persistent vector store over a CVE corpus │
                │                → semantic CVE matches per component       │
                │                                                          │
                │   2. ML        gradient-boosted risk model scores        │
                │                exploitability from CVSS, exploit signals, │
                │                asset criticality, version lag, exposure   │
                │                                                          │
                │   3. Agent     Claude Opus 4.8 + tool use (search_cve,    │
                │                score_risk) triages each finding, assigns  │
                │                a P0–P4 priority, and drafts remediation   │
                │                                                          │
                │   SQLite       normalized, indexed firmware inventory +  │
                │                triage report history                     │
                └─────────────────────────────────────────────────────────┘
```

**Stack:** Python · FastAPI · Anthropic Claude (agentic tool use) · sentence-transformers ·
scikit-learn · NumPy · SQLite · Go · Cobra · Docker.

## The AI pipeline in detail

| Stage | What it does | Why it matters |
|-------|--------------|----------------|
| **Retrieval (RAG)** | Embeds each firmware component description and queries a persistent vector store of CVEs by cosine similarity. | Catches vulnerabilities that exact string-matching on vendor/version misses. |
| **Risk scoring (ML)** | A gradient-boosted classifier predicts an exploitability proxy from a 9-feature vector (CVSS, exploit availability, remote reachability, internet exposure, asset criticality, CVE age, version lag, semantic similarity). | Turns a raw CVSS number into a *context-aware* risk score — a critical CVE on an air-gapped dev box ranks below a medium CVE on an internet-facing mission-critical host. |
| **Triage (Agent)** | Claude Opus 4.8 runs an agentic tool-use loop, calling `search_cve` and `score_risk`, then emits a structured `TriageReport` with per-finding priority, rationale, and remediation. | Produces human-readable, auditable decisions — not just a score, but *why* and *what to do*. |

## Quick start

```bash
# 1. Python service
cd ai-service
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp ../.env.example ../.env          # add your ANTHROPIC_API_KEY (optional — see note)
python scripts/seed_db.py           # seeds inventory, builds vector index, trains risk model
python -m aegis.ml.train            # (re)train the risk model + print AUC/accuracy
uvicorn aegis.api.main:app --port 8088

# 2. Go CLI (new shell)
cd cli
go build -o aegis .
./aegis inventory                   # list managed servers
./aegis scan rack3-node12           # run full AI triage on a node
./aegis triage rack3-node12         # view the latest report
```

Or run the whole stack with Docker:

```bash
docker compose up --build
```

> **No API key?** The agentic layer degrades gracefully to a deterministic
> RAG+ML triage path so the platform is fully runnable offline. With a key, the
> Claude agent produces richer rationales and remediation guidance.

## Evaluation

Aegis ships an eval harness (`ai-service/eval/`) that scores triage quality
against a labeled set — measuring how well predicted priority bands match
analyst-assigned ground truth:

```bash
python eval/eval_triage.py
```

## Repository layout

```
Aegis/
├── ai-service/            # Python: RAG + ML + agent + FastAPI + SQLite
│   ├── aegis/
│   │   ├── schemas.py     # shared Pydantic data contract
│   │   ├── db.py          # indexed SQLite persistence
│   │   ├── rag/           # embeddings + vector store + CVE ingestion
│   │   ├── ml/            # feature engineering + risk model + training
│   │   ├── agent/         # Claude tool-use triage agent
│   │   └── api/           # FastAPI service
│   ├── data/              # seed CVE corpus + firmware inventory
│   ├── eval/              # triage evaluation harness
│   └── tests/
├── cli/                   # Go + Cobra command-line client
└── docs/architecture.md
```

## Notes on the data

The CVE corpus and firmware inventory are synthetic but realistic — modeled on
real BMC/BIOS/NIC vulnerability classes (iLO/iDRAC remote auth bypass, Redfish
API exposure, firmware signature-verification gaps). CVE identifiers are clearly
synthetic and not meant to map to real NVD entries.
