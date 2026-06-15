# Aegis Architecture

Aegis is an AI firmware-vulnerability-triage platform. It ingests a server's
firmware inventory (as scraped from a Redfish `FirmwareInventory`), finds the
CVEs that plausibly affect each component, scores how *exploitable in this
context* each one is, and emits a prioritized, actionable triage report.

The Python service lives in `ai-service/`. Everything below speaks one shared
data contract: `aegis/schemas.py` (Pydantic models). That file is the single
source of truth — every subsystem produces or consumes those models, so changing
a field ripples through the whole platform.

## The three-stage pipeline

Aegis triages a node by chaining three stages. Each stage is independently
useful and independently testable, but composed they turn raw inventory into
ranked findings.

```
   ServerNode (firmware inventory)
        |
        v
  +-----------------------------------------------------------+
  | (1) RAG  — semantic CVE retrieval                          |
  |     CVEVectorStore: brute-force normalized-NumPy index     |
  |     per component -> top-k CVEMatch (cosine similarity)    |
  +-----------------------------------------------------------+
        |  (component, CVE, similarity)
        v
  +-----------------------------------------------------------+
  | (2) ML  — context-aware risk scoring                      |
  |     features.extract_features -> 9-dim RiskFeatures        |
  |     RiskScorer (GradientBoosting | heuristic) -> RiskScore |
  +-----------------------------------------------------------+
        |  risk_score (0..1) + CVE severity + node context
        v
  +-----------------------------------------------------------+
  | (3) Agent — triage + prioritization                       |
  |     derive_priority(...) -> TriagePriority (P0..P4)        |
  |     deterministic RAG+ML  OR  Claude tool-use loop         |
  +-----------------------------------------------------------+
        |
        v
   TriageReport (ranked VulnerabilityFindings + exec summary)
```

**Stage 1 — RAG retrieval (`aegis/rag/`).** Each `FirmwareComponent` is turned
into a query string (vendor, model, name, version) and embedded with a local
sentence-transformer (`all-MiniLM-L6-v2`). The `CVEVectorStore` is deliberately
dependency-light: a single L2-normalized `float32` matrix plus the parallel list
of `CVERecord`s. Because every vector is unit length, one `matrix @ query` dot
product *is* the vector of cosine similarities, and an `argpartition` picks the
top-k. For a few-thousand-row firmware-CVE corpus this loads faster and reasons
clearer than a full vector database. Output: ranked `CVEMatch`es per component.

**Stage 2 — ML risk scoring (`aegis/ml/`).** A CVE's CVSS score is *not* its
risk on *this* host. `extract_features` folds the CVE, the component, the node,
and the RAG similarity into a 9-dimensional `RiskFeatures` vector
(`FEATURE_ORDER`): CVSS, severity ordinal, exploit-available, remote-exploitable,
internet-facing, asset-criticality ordinal, CVE age, version lag, semantic
similarity. `RiskScorer` runs a trained gradient-boosted classifier
(`predict_proba`) when a model artifact exists, and falls back to a transparent
weighted heuristic otherwise. Either way it returns a 0–1 score, a severity
band, and the top contributing factors as plain-language strings.

**Stage 3 — agent + prioritization (`aegis/agent/`).** `derive_priority` is the
canonical, deterministic policy mapping `(risk_score, severity, internet_facing,
asset_criticality)` to a `TriagePriority` (P0_immediate … P4_accept_risk). It is
the single source of truth the evaluation suite scores directly. The
`TriageAgent` runs in one of two modes:

- **Deterministic** — a transparent RAG→ML loop that retrieves, scores, filters
  by minimum similarity/risk, derives a priority, and emits templated
  rationale/remediation. Always available, no network.
- **Agentic** — when a Claude client/API key is present, Claude
  (`claude-opus-4-8`) drives the same `search_cve` / `score_risk` primitives via
  a tool-use loop and submits structured findings through a `submit_triage`
  tool. Any API or parse failure degrades gracefully to the deterministic path,
  so `triage()` never raises.

## Data flow: CLI → API → pipeline → SQLite

```
  CLI / HTTP client
        |  REST (ScanRequest, etc.)
        v
  FastAPI app (aegis/api/main.py)
   - GET  /health                 -> HealthResponse
   - GET  /inventory[/{node_id}]  -> ServerNode(s)
   - POST /scan                   -> TriageReport   (runs the 3-stage pipeline)
   - GET  /triage/{node_id}       -> latest TriageReport
        |
        v
  TriageAgent.triage(node)  ── store (RAG) ── scorer (ML) ── derive_priority
        |
        v
  SQLite (aegis/db.py): nodes + components (+ idx on vendor,model), triage_reports
```

On startup the app initializes the DB, loads or builds the CVE vector index,
loads the risk model, and best-effort seeds inventory if the fleet table is
empty. The store, scorer, and agent live on `app.state`. `POST /scan` looks up
the node, runs the pipeline, persists the `TriageReport`, and returns it;
`GET /triage/{node_id}` reads back the latest persisted report.

## Data contract & persistence

The Pydantic models in `schemas.py` are the contract: `ServerNode` /
`FirmwareComponent` (inventory), `CVERecord` / `CVEMatch` (RAG), `RiskFeatures` /
`RiskScore` (ML), `VulnerabilityFinding` / `TriageReport` (agent output), and the
REST envelopes (`ScanRequest`, `HealthResponse`). Enums (`Severity`,
`AssetCriticality`, `TriagePriority`) keep the ordinal scales stable across
training, scoring, and prioritization.

Persistence (`db.py`) mirrors the real migration story: a JSON datastore
promoted to an indexed relational store. Inventory is normalized into `nodes` +
`components` with an index on `(vendor, model)` so the agent's repeated
vendor/model lookups stay fast as the fleet grows. Triage history is kept in
`triage_reports`, keyed by `(node_id, generated_at)`.

## Why context-aware risk scoring matters

A naïve triage sorts by CVSS. That over-alerts on high-CVSS bugs that aren't
reachable here and under-alerts on medium-CVSS bugs that are exposed on a
mission-critical box. Aegis scores *this CVE on this component on this host*:
exploit availability and remote reachability, whether the host is
internet-facing, how business-critical the asset is, how strong the semantic
match is, and how far behind the installed firmware version sits. The result is
a priority that reflects real-world impact, not just a raw score — and the
`derive_priority` severity floor explicitly caps low/none-severity CVEs at
"monitor" so feature interactions can't manufacture false urgency.

## Offline-fallback design

Every stage has a no-network fallback so the platform is always usable — fresh
checkout, air-gapped lab, or model not yet trained:

- **RAG** — corpus loaders (`load_seed_cves`) touch only JSON + Pydantic; the
  `sentence_transformers` import is lazy, so anything that doesn't actually
  embed runs without the embedding stack installed.
- **ML** — `RiskScorer` uses the trained classifier when its artifact exists and
  otherwise a transparent weighted heuristic, so scores (and explanations) are
  always produced.
- **Agent** — the deterministic RAG+ML path needs no LLM; the agentic path is a
  strict enhancement that falls back on any failure.
- **Evaluation** — `eval/eval_triage.py` scores `derive_priority` against a
  labeled set with zero network and zero model dependencies.

## Bootstrapping

`aegis/scripts/seed.py::seed_inventory()` is the idempotent "prepare everything"
routine: init the DB, load `data/firmware_inventory.json` into it, ensure the
CVE vector index exists, and ensure a risk model is trained — each step skipped
if its artifact is already present. `scripts/seed_db.py` is a thin launcher so
`python scripts/seed_db.py` works from `ai-service/`, and the API calls
`seed_inventory()` on first startup when the inventory table is empty.
