> **Team project: IntelHawks (ESPRIT, 2025–2026), 6 members.**
> Originally published at [bichiouyahya/wazuh-banking-cti](https://github.com/bichiouyahya/wazuh-banking-cti), re-shared here with the team's agreement.
>
> **My contribution:** configuration of the servers of the lab environment, and contribution to the development of the platform.

# Banking Sector Threat Intelligence Platform

A SOC (Security Operations Center) platform for ingesting, enriching, scoring, and
responding to security alerts in a banking environment. It sits between a SIEM
(Wazuh) and an analyst: alerts come in, get cross-referenced against live threat
intel and internal asset context, scored with a mix of a rule-based formula and
trained ML models, explained in plain language by an LLM, and — above a score
threshold — pushed out to a SOAR webhook for automated response.

Built around a fictional "banking sector, MENA region" deployment, since that
gives concrete asset types (branches, ATMs, core banking servers) and a concrete
sector-relevance filter to design around, instead of reasoning about threat
scoring in the abstract.

![CTI Intelligence Center](docs/screenshots/cti-intelligence.png)

## How data moves through it

```
Wazuh alert ──► correlation/enrichment ──► scoring ──► LLM explanation ──► SOAR
   (SIEM)          (IOC/CVE/MISP/           (XGBoost +      (Groq            (Shuffle,
                     asset context)          rule engine)    Llama 3.3)       score ≥ 75)
                                                  │
                                                  ▼
                                            incidents table ──► React dashboard (SSE/WS)
```

In parallel, a scheduler (APScheduler, 16 jobs) independently pulls CVE data
(NVD, CISA KEV), MITRE ATT&CK technique mappings, security news RSS, and IOC
blocklists (URLhaus, blocklist.de, OTX, AbuseIPDB) on fixed intervals, filters
them for sector relevance, and surfaces them as a separate "threat landscape"
feed — independent of whatever Wazuh is reporting.

## Stack

| Layer | Tech |
|---|---|
| API | FastAPI (async), asyncpg, Redis |
| DB | PostgreSQL 15 |
| ML | XGBoost + SHAP (IOC scoring), scikit-learn RandomForest (vuln scoring), DBSCAN (campaign clustering) |
| LLM | Groq (Llama 3.3 70B), OpenAI-compatible endpoint |
| Frontend | React 18 + Vite, TanStack Query, Recharts, Tailwind |
| Real-time | Server-Sent Events + WebSocket |
| Infra | Docker Compose (Postgres, Redis, API) |

## Screenshots

**Incidents** — scored, MITRE-tagged, correlated from raw Wazuh alerts:
![Incidents](docs/screenshots/incidents.png)

**IOC enrichment** — a live lookup, with the SHAP factor breakdown behind the score:
![IOC Enrichment](docs/screenshots/ioc-enrichment.png)

**Threat landscape** — sector-filtered CVEs plus tracked threat actors/TTPs targeting banking:
![Threat Landscape](docs/screenshots/threat-landscape.png)

**Campaigns** — DBSCAN-clustered incidents grouped by shared TTPs:
![Campaigns](docs/screenshots/campaigns.png)

**ML status** — which models are live, their training data, and per-component score weights:
![ML Status](docs/screenshots/ml-status.png)

## Running it

```bash
cp .env.example .env        # fill in whatever API keys you have — see below
docker compose up -d --build
cd tip-dashboard && npm install && npm run dev
```

- Dashboard: `http://localhost:5173`
- API + docs: `http://localhost:8000/docs`
- Health check: `http://localhost:8000/health`

`docker-compose.yml` maps Postgres to host port `5433` and Redis to `6380`
(not the defaults) to avoid clashing with anything else you might already have
running locally — the containers still talk to each other over the internal
Docker network on the standard ports, so this only matters if you're
connecting a DB client from the host.

On first boot, Postgres runs `db/schema.sql`, `db/migrations.sql`, and
`db/cti_migration.sql` in order (mounted into
`docker-entrypoint-initdb.d/`) to build the full schema. Both migration files
are idempotent (`IF NOT EXISTS` everywhere) — safe to re-run against an
already-migrated database.

### No live Wazuh instance?

`scripts/inject_test_alerts.py` sends 65 alerts across 5 realistic attack
scenarios (brute force, lateral movement, data exfiltration, etc.) through the
same webhook endpoint a real Wazuh SIEM would use, then verifies incidents,
scoring, and recommendations came out the other end:

```bash
python scripts/inject_test_alerts.py --host http://localhost:8000
```

Everything downstream of that webhook — enrichment, scoring, incident
creation — runs exactly as it would against a real SIEM.

## Environment variables

See `.env.example` for the full list with defaults. Nothing beyond
`DATABASE_URL`/`REDIS_URL` (already set correctly for Docker Compose) is
required to boot — the platform degrades gracefully without them:

| Missing | Effect |
|---|---|
| `WAZUH_*` | No live SIEM ingestion — use the injection script instead |
| `GROQ_API_KEY` | No LLM-generated analyst notes/recommendations |
| `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `VIRUSTOTAL_API_KEY` | Fewer IOC enrichment sources (URLhaus/blocklist.de need no key and still run) |
| `MISP_URL`/`MISP_API_KEY` | No MISP cross-matching |
| `SHUFFLE_WEBHOOK_URL` | High-score incidents won't auto-escalate to SOAR |

## ML models

Four models back the scoring/clustering pipeline, trained on real data:

| Model | Purpose | Training data |
|---|---|---|
| `unified_ioc_scorer` (XGBoost + SHAP) | IOC reputation scoring, explainable | `ml/datasets/real/combined_dataset.npz` |
| `ioc_reputation_model` | Malicious/clean classification | Same real IP/URL/hash datasets |
| `alert_clusterer` (DBSCAN) | Groups related alerts into campaigns | Live alert feature vectors |
| `vuln_rf_model` (RandomForest) | CVE severity/priority scoring | Retrained periodically from live CVE feed |

`vuln_rf_model` ships in `models/` and loads out of the box. The other three
live under `ml/saved/*.joblib` and are **not committed** (they're multi-MB
binaries and regenerate deterministically from `ml/datasets/real/`) — without
them the platform falls back to a heuristic scorer and reports
`cluster_id = -1`. Retrain locally:

```bash
python ml/training/train_all.py
python ml/training/train_unified_scorer.py
```

Evaluation numbers from the last training run are in
`ml/saved/evaluation_report.json` and `ml/plots/` (confusion matrix, PCA
cluster visualization, feature importances).

## API

Routers under `/api/v1/`: `incidents`, `wazuh`, `ioc`, `campaigns`, `cti`,
`landscape`, `kpi`, `ml`, `dashboard`, `feeds`. Full interactive schema at
`/docs` once the API is running. Real-time incident/alert updates stream over
`GET /api/v1/events` (SSE) and `/ws`.

## Project layout

```
api/                 FastAPI routers
core/                SSE + WebSocket connection managers
enrichment/          IOC enrichment pipeline, MISP client
intelligence/        Asset inventory, vuln/threat scoring engines
llm/                 Groq client for analyst recommendations
ml/                  Models, training scripts, datasets, evaluation plots
threat_landscape/    Independent CVE/IOC/news feed scheduler + sector relevance filter
db/                  Schema + migrations
tip-dashboard/       React frontend
scripts/             Test/seed utilities (alert injection, SSE/WS smoke tests)
```

## Known limitations

- No live Wazuh connection out of the box — the injection script is the
  practical way to exercise the full pipeline without standing up a real
  SIEM.
- The three larger ML models were trained with scikit-learn 1.8; running them
  under a newer scikit-learn (per `requirements.txt`'s unpinned
  `scikit-learn>=1.4.0`) throws `InconsistentVersionWarning` on load. Works,
  but worth pinning if you retrain or upgrade dependencies.
- LLM analyst notes and SOAR auto-escalation are both feature-flagged off by
  the absence of an API key/webhook — there's no mock mode, they simply don't
  run.
