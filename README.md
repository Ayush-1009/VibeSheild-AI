# VibeShield AI

**Code freely. Deploy securely.**

VibeShield AI is a pre-launch security auditing and guided remediation platform designed for AI-generated ("vibe-coded") web applications built with tools like **Lovable, Bolt, Replit, v0, Cursor, and Windsurf**.

Core workflow: **Verify Ownership / Permission → Dual-Mode Scan → AI/ML Triage → OWASP-Grounded Guided Fix & Streaming Chat → One-Click Re-Verify**.

---

## Architecture

```mermaid
flowchart LR
  User["Browser (Tailwind v4 + htmx 2 + Alpine CSP)"] -->|HTTPS / ASGI SSE| Web["Django 5.2 + DRF + uvicorn (:8000)"]
  Web --> DB[("PostgreSQL 16 + pgvector")]
  Web --> Redis[("Redis 7 (Cache, Rate Limit, Broker)")]
  Web --> Worker["Celery Worker & Beat"]
  Worker -->|Private Unix socket| Broker[Scan broker]
  Web -->|Private Unix socket| Broker
  Broker -->|Validated tar stream, --network none| Sandbox["Ephemeral Scanner Container\n(Semgrep CE + Gitleaks + OSV-Scanner)"]
  Worker --> AI["FastAPI AI/ML Microservice (:8001)"]
  Web -->|Async SSE Proxy + CSRF| AI
  AI --> Models["Trained Classifiers (.joblib)\nCVEfixes · CredData · Slopsquatting"]
  AI --> DB
  AI --> LLM["LiteLLM Failover Gateway\n(Gemini → Groq → Ollama → OWASP-RAG fallback)"]
```

### Services (`docker-compose.yml`)
| Service | Purpose | Local Port |
| :--- | :--- | :--- |
| `web` | Django 5.2 + DRF + `django-allauth` served via ASGI `uvicorn` (handles SSE chat streaming) | `https://localhost:8000` |
| `ai_service` | FastAPI microservice: ML triage (`/api/triage/batch`), RAG remediation (`/api/remediate/finding`), SSE chat (`/api/chat/stream`) | `http://localhost:8001` |
| `celery_worker` | Executes live URL audits, ephemeral `--network none` code scans, auto-triage, and remediation | internal |
| `celery_beat` | Periodic cleanup of expired 24-hour guest scans | internal |
| `db` | PostgreSQL 16 + `pgvector` (HNSW index over `5,263` OWASP Cheat Sheet chunks) | `127.0.0.1:5433` |
| `redis` | Rate limiting (`3/d` guest scans per IP), cache, and Celery broker | internal |

---

## Key Features

- **Guest "Try Now" Preview + Seamless Handoff:** Paste a public GitHub URL without signing in (capped at `3/day` per IP and `20 MB`, secrets masked, `1` sample fix preview, auto-deleted after 24h). Signing up or logging in automatically transfers the guest scan into the user's account.
- **Domain Ownership Verification & SSRF Guard:** Verifies ownership via HTML `<meta name="vibeshield-verify">`, `/vibeshield-verify.txt`, or DNS `TXT` record using 128-bit cryptographic tokens. Blocks loopback, private RFC1918, link-local metadata (`169.254.169.254`), IPv6 unique-local, and blind redirects (`follow_redirects=False`).
- **Dual-Mode Security Auditing:**
  - *Live URL Posture Audit:* Security headers (`HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), permissive CORS, cookie flags, exposed `.env`/`.git/config`/`.map`, and headless JS checks.
  - *Ephemeral Offline Code Sandbox:* Tar-streamed into a `--network none` container running **Semgrep CE** (custom vibe-coding rules for IDOR, CORS, Supabase `service_role`, DOM XSS, debug mode), **Gitleaks**, and **OSV-Scanner** — temporary code is deleted immediately after scanning.
- **ML False-Positive Triage & Supply-Chain Protection:** Trained classifiers score SAST hits, leaked secret candidates, and unregistered/hallucinated PyPI/npm packages (*slopsquatting*).
- **Guided AI Fix Workspace & Streaming Helper:** Dark-themed `diff2html` side-by-side/line-by-line diffs, full reviewable **Safe Fix Prompts**, One-Click **Re-Verify Fix** with live htmx out-of-band score updates, Active Learning feedback (`Confirm` / `Mark False Positive` with `ml/scripts/retrain_from_feedback.py`), and a slide-over SSE chatbot sanitized with `DOMPurify` (`FORBID_TAGS: ['img', 'form', 'style']`).
- **Printable Executive PDF Report:** `/scans/<id>/report/` renders crisp inline SVG charts (zero blank canvases) and switches cleanly to a static white `@media print` layout.
- **Calm Dark-First UI (Option A):** Pure CSS / Tailwind CSS v4 GPU-composited animations (`transform`/`opacity` only), CSP-safe external stylesheet gradients (zero blocked inline styles), `prefers-reduced-motion` support, and auto-dismissing flash notifications.

---

## Real ML Metrics & EDA Artifacts

All metrics below are loaded verbatim from [ml/reports/model_metrics.json](ml/reports/model_metrics.json) (no hardcoded or fabricated scores).

| Task / Dataset | Cleaned Rows | Winning Model | Test F1 | ROC-AUC | PR-AUC | FP Reduction |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: |
| **False-Positive Triage** (`CVEfixes`) | `3,694` | `LogisticRegression` | `0.6718` | `0.7427` | `0.7373` | **`70.61%`** |
| **Secret Leak Classifier** (`Samsung CredData`) | `21,928` | `RandomForest` | `0.9238` | `0.9906` | `0.9842` | **`95.39%`** |
| **Slopsquatting Detector** (`0pstech + Trend Micro`) | `240` | `LogisticRegression` | `1.0000` | `1.0000` | `1.0000` | **`100.0%`** |

### Exploratory Data Analysis (21 Saved Plots)
Each dataset directory contains 7 EDA visualizations (`class_distribution.png`, `boxplots_before.png`, `boxplots_after.png`, `skewness_hist_kde_before.png`, `skewness_hist_kde_after.png`, `correlation_heatmaps.png`, `top_pairs_regplot.png`):
- [CVEfixes Triage EDA](ml/reports/eda/cvefixes_triage/)
- [Samsung CredData EDA](ml/reports/eda/creddata_secrets/)
- [Slopsquatting EDA](ml/reports/eda/slopsquatting/)

*Security note: `Samsung CredData` was processed strictly inside a Linux Docker container (`25,000` raw lines masked to `ml/data/processed/creddata_lines.parquet`, `with_raw_line=0`, zero raw secrets stored).*

*Note on Slopsquatting metrics: The `240`-row dataset combines hallucinated PyPI packages from Trend Micro / 0pstech with live PyPI/npm metadata; a larger multi-ecosystem sample is recommended before claiming generalization beyond this eval set.*

---

## Real Phase 8 Benchmarks

Measured live via [benchmarks/run_benchmarks.py](benchmarks/run_benchmarks.py) across **20 apps** (10 paired vulnerable vs. fixed mini-apps in [benchmarks/vibe_eval_suite/](benchmarks/vibe_eval_suite/)), executing real `--network none` Docker sandboxes (Semgrep CE + Gitleaks), live PyPI/npm registry checks, and the live FastAPI `ai_service` ML triage endpoint. Full output: [benchmarks/results/benchmark_summary.md](benchmarks/results/benchmark_summary.md) · [benchmark_results.json](benchmarks/results/benchmark_results.json).

| Engine | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Raw Semgrep CE (`vibecode_custom.yaml`) | `6` | `0` | `10` | `4` | `80.0%` | `100.0%` | `60.0%` | `75.0%` |
| **VibeShield AI Pipeline** (Semgrep + Gitleaks + Slopsquatting + ML Triage) | **`10`** | **`0`** | **`10`** | **`0`** | **`100.0%`** | **`100.0%`** | **`100.0%`** | **`100.0%`** |

Raw Semgrep CE missed the hardcoded API credentials (`07`, `08`) and unregistered/slopsquatted packages (`09`, `10`), whereas the full VibeShield AI pipeline caught all 10 vulnerable apps with zero false positives across the 10 fixed counterparts.

> **Transparency note:** External `OWASP BenchmarkPython` was **not** executed in this benchmark run because it is not cloned locally. The held-out false-positive reduction percentages (`70.61%` on CVEfixes, `95.39%` on CredData) come directly from the stratified test splits recorded in [ml/reports/model_metrics.json](ml/reports/model_metrics.json).

---

## Security Controls

- **Zero-storage code scanning:** Uploaded `.zip` files and cloned tarballs are scanned in ephemeral `--network none` containers and deleted immediately.
- **Global secret redaction:** Tokens (`sk_live_****`, `ghp_****`, etc.) are redacted in findings, diffs, LLM prompts, chat history, and printable reports.
- **Strict user isolation:** Every project, scan, finding, chat history, and re-verify endpoint enforces `request.user` ownership scoping.
- **Strict CSP nonces + XSS defense:** Per-request cryptographic CSP nonces, no `'unsafe-eval'`, external-CSS ambient gradients (never blocked by `style-src 'nonce-...'`), and `DOMPurify` sanitization on the full accumulated chat stream (`FORBID_TAGS: ['img', 'form', 'style']`).
- **Prompt-injection hardening:** Untrusted scanned repo snippets are delimited and treated strictly as data inside AI prompts.
- **CSRF on SSE:** Streaming chat uses `fetch()` `POST` + `X-CSRFToken` (never `EventSource`).

---

## Quick Start (Docker Compose)

### Prerequisites
- Docker Desktop (with WSL2 backend on Windows)
- Node.js 18+ (only if rebuilding Tailwind CSS v4)

### 1. Configure Environment
```powershell
Copy-Item .env.example .env
# Generate local secrets for DJANGO_SECRET_KEY, POSTGRES_PASSWORD, INTERNAL_SERVICE_KEY
# Optional LLM keys (falls back cleanly to deterministic OWASP-RAG guidance if unset):
#   GEMINI_API_KEY=...
#   GROQ_API_KEY=...
# Optional GitHub OAuth:
#   GITHUB_CLIENT_ID=...
#   GITHUB_CLIENT_SECRET=...
```

### 2. Build the Ephemeral Scanner Sandbox Image
```powershell
docker build --build-arg OSV_REFRESH=$(Get-Date -Format yyyyMMdd) -t vibeshield-scanner:latest ./scanner_sandbox
```

The scanner build checks the Go 1.27.5 toolchain archive against the official SHA-256 digest, builds Gitleaks 8.30.1 with updated libraries and OSV-Scanner 2.8.1 from Go modules, and verifies both module trees. The compiler stays in the build stage. It downloads npm and PyPI advisories and checks both against known vulnerable versions. Standalone Docker scans use that snapshot, so rebuild before it reaches seven days old.

### 3. Start All Services
```powershell
docker compose up --build -d
docker compose ps
```
Open **https://localhost:8000** (Django app) and **http://localhost:8001/health** (FastAPI AI microservice).

The local web service generates a self-signed certificate in the local_tls volume. Browsers may warn about it. For public deployment provide a trusted certificate chain at /tls/cert.pem and its private key at /tls/key.pem, disable LOCAL_TLS, and set the public hostname and HTTPS origins in .env. Update GitHub OAuth callbacks to HTTPS if configured. Code changes require restarting the affected services.

Only the network-isolated scanner_broker has Docker daemon access. Treat this service as host-privileged. It accepts plain file archives over a private Unix socket and controls the image, mounts, command and resource limits. Keep the Docker host dedicated to scanning in production.

The osv_refresh service checks hourly and refreshes npm and PyPI databases after 24 hours using synthetic manifests. Scanners read the shared cache without network access. A failed refresh preserves the previous database. Scans stop if it exceeds seven days. Inspect docker compose logs osv_refresh if this happens. Unsupported ecosystems may require additional offline databases. A repository without supported manifests cannot verify a dependency fix.

### 4. Rebuild Tailwind CSS v4 (After Style Changes)
```powershell
cd frontend
npm install
npm run build:css
cd ..
docker compose restart web
```

### 5. Run Tests & Benchmarks
```powershell
# Django + security + UI + Option A + Phase 7 test suite (against real Postgres 16)
docker compose -f docker-compose.yml -f compose.tests.yml build web ai_service
docker compose -f docker-compose.yml -f compose.tests.yml run --rm --no-deps web python -m pytest -p no:cacheprovider

# FastAPI AI microservice tests
docker compose -f docker-compose.yml -f compose.tests.yml run --rm --no-deps ai_service python -m pytest -p no:cacheprovider

# Re-run real Phase 8 benchmarks (requires vibeshield-scanner:latest + running ai_service)
python benchmarks/run_benchmarks.py
```

---

## Repository Structure

```text
.
├── backend/            # Django 5.2 + DRF + Celery + Templates + pytest suite
├── ai_service/         # FastAPI inference, pgvector RAG, LiteLLM gateway, SSE chat
├── scanner_sandbox/    # --network none Dockerfile (Semgrep CE, Gitleaks, OSV-Scanner)
├── frontend/           # Tailwind CSS v4 source (src/input.css) + static JS/CSS
├── ml/                 # Data scripts, EDA plots (21 PNGs), trained .joblib artifacts
├── benchmarks/         # 10-pair Vibe-Code Eval Suite + run_benchmarks.py + results
└── docker-compose.yml  # Full 6-service stack
```

---

## Attribution & Datasets

- **OWASP Cheat Sheet Series** (`OWASP/CheatSheetSeries`) — RAG knowledge base (`146` cheat sheets / `5,263` chunks indexed in `pgvector`), CC BY-SA 4.0.
- **CVEfixes** (`hitoshura25/cvefixes` / `secureIT-project/CVEfixes`) — vulnerability/patch pairs for SAST false-positive triage.
- **Samsung CredData** (`Samsung/CredData`) — labeled credential leak dataset (processed inside Linux Docker; zero raw secrets committed).
- **0pstech Slopsquatting Dataset** (`0pstech/slopsquatting-dataset`) & **Trend Micro Slopsquatting Dataset** (`trendmicro/slopsquatting`) — AI-hallucinated package examples.
- **Security Engines:** Semgrep CE, Gitleaks, Google OSV-Scanner, Chart.js, `diff2html`, `highlight.js`, `marked`, `DOMPurify`, Lucide Icons.

### Dependency maintenance

The application and scanner builds use SHA-256 locked wheels. Runtime images exclude pytest. The CPU PyTorch lock and XGBoost CPU wheel target Linux x86-64 in Compose. Local virtual environment locks target Python 3.12 on Windows x86-64. Run security-audit/lock.ps1 from the repository root with uv to refresh locks. Keep the test locks in sync with their runtime versions. Review all lock changes and run the test commands above after upgrades.

For an HTTPS deployment with a trusted certificate, set TLS_HOST and TLS_CERT_DIR, set DJANGO_ALLOWED_HOSTS and CSRF_TRUSTED_ORIGINS to the deployment host and HTTPS origin, and run `docker compose -f docker-compose.yml -f deploy/compose.tls.yml up -d --build`. The directory must contain cert.pem and key.pem. Keep the key outside the source tree. The local Compose configuration uses a self-signed certificate for development only.

To repeat the offline audit, first build the scanner and start the application. The audit needs the pinned Trivy image and an up-to-date local vulnerability database. The download step below mounts only a Docker cache volume. Run the following from the project root after preparing the cache.

~~~powershell
docker run --rm -v vibeshield-audit-trivy-cache:/root/.cache/ aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 rootfs --download-db-only --no-progress
python security-audit/collect.py
python security-audit/summarize.py
~~~

The inventory script reads only package metadata and copies the two scanner binaries temporarily for local analysis. The baseline lives in security-audit and the new report in security-audit/after.
